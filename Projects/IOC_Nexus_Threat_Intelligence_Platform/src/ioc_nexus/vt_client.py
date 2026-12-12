from __future__ import annotations

import os
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from .models import IOCClassification, VTReport

PLACEHOLDER_API_KEYS = {"", "replace_with_your_key", "your_api_key_here"}
DEMO_MALICIOUS_IPS = {
    "45.155.205.233",
}


def has_real_api_key(value: str | None) -> bool:
    key = (value or "").strip()
    return bool(key and key not in PLACEHOLDER_API_KEYS)


class VTCache:
    """Persistent cache of VirusTotal answers, so each IP is looked up once per TTL
    across monitor/collector restarts. Only real answers (a report or "not found")
    are cached; failures are never cached so they get retried."""

    def __init__(self, path: str | Path = "data/vt_cache.db", ttl_hours: float | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl = timedelta(hours=ttl_hours if ttl_hours is not None else float(os.getenv("VT_CACHE_TTL_HOURS", "24")))
        with sqlite3.connect(self.path) as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS vt_reports (ip TEXT PRIMARY KEY, report TEXT NOT NULL, fetched_at TEXT NOT NULL)"
            )

    def get(self, ip: str) -> VTReport | None:
        with sqlite3.connect(self.path) as c:
            row = c.execute("SELECT report, fetched_at FROM vt_reports WHERE ip=?", (ip,)).fetchone()
        if not row:
            return None
        fetched_at = datetime.fromisoformat(row[1])
        if datetime.now(timezone.utc) - fetched_at > self.ttl:
            return None
        return VTReport.model_validate_json(row[0]).model_copy(update={"cached": True})

    def put(self, report: VTReport) -> None:
        with sqlite3.connect(self.path) as c:
            c.execute(
                "INSERT OR REPLACE INTO vt_reports VALUES (?, ?, ?)",
                (report.indicator, report.model_dump_json(), (report.looked_up_at or datetime.now(timezone.utc)).isoformat()),
            )


class RateBudget:
    """Local request budget (sliding 60-second window). The free VirusTotal API
    allows 4 requests per minute; set VT_REQUESTS_PER_MINUTE for other plans."""

    def __init__(self, per_minute: int | None = None):
        self.per_minute = per_minute if per_minute is not None else int(os.getenv("VT_REQUESTS_PER_MINUTE", "4"))
        self._calls: deque[float] = deque()
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        if self.per_minute <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            while self._calls and now - self._calls[0] >= 60:
                self._calls.popleft()
            if len(self._calls) >= self.per_minute:
                return False
            self._calls.append(now)
            return True


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(
        self,
        api_key: str | None = None,
        mock: bool = False,
        cache: VTCache | None = None,
        budget: RateBudget | None = None,
    ) -> None:
        self.api_key = (api_key or os.getenv("VT_API_KEY") or "").strip()
        self.mock = mock
        self.cache = cache
        self.budget = budget or RateBudget()

    def is_cached(self, ip: str) -> bool:
        return self.mock or (self.cache is not None and self.cache.get(ip) is not None)

    def lookup(self, ioc: IOCClassification) -> VTReport:
        report = self._lookup(ioc)
        if report.looked_up_at is None and report.queried:
            report = report.model_copy(update={"looked_up_at": datetime.now(timezone.utc)})
        if self.cache is not None and not self.mock and report.queried and not report.error and not report.cached:
            self.cache.put(report)
        return report

    def _lookup(self, ioc: IOCClassification) -> VTReport:
        if ioc.indicator_type != "ip":
            return VTReport(
                queried=False,
                indicator=ioc.indicator,
                error="VirusTotal integration is restricted to IP addresses only.",
            )
        if not ioc.globally_queryable:
            return VTReport(
                queried=False,
                indicator=ioc.indicator,
                error=ioc.reason,
            )

        if self.mock:
            return self._mock_report(ioc.indicator)

        if not has_real_api_key(self.api_key):
            return VTReport(
                queried=False,
                indicator=ioc.indicator,
                error="VT_API_KEY is not configured.",
            )

        if self.cache is not None:
            cached = self.cache.get(ioc.indicator)
            if cached is not None:
                return cached

        if not self.budget.try_acquire():
            return VTReport(
                queried=False,
                indicator=ioc.indicator,
                error="Local VirusTotal request budget is used up for this minute; lookup deferred.",
            )

        return self._fetch(ioc)

    def _fetch(self, ioc: IOCClassification) -> VTReport:
        """The actual HTTP request to VirusTotal."""
        headers = {"x-apikey": self.api_key, "accept": "application/json"}
        try:
            with httpx.Client(timeout=20.0) as client:
                response = client.get(
                    f"{self.BASE_URL}/ip_addresses/{ioc.indicator}",
                    headers=headers,
                )
            if response.status_code == 404:
                return VTReport(queried=True, indicator=ioc.indicator, found=False)
            if response.status_code == 429:
                return VTReport(
                    queried=True,
                    indicator=ioc.indicator,
                    error="VirusTotal rate limit reached.",
                )
            response.raise_for_status()
            return self._parse_report(ioc.indicator, response.json())
        except httpx.TimeoutException:
            return VTReport(
                queried=True,
                indicator=ioc.indicator,
                error="VirusTotal request timed out.",
            )
        except httpx.HTTPStatusError as exc:
            return VTReport(
                queried=True,
                indicator=ioc.indicator,
                error=f"VirusTotal returned HTTP {exc.response.status_code}.",
            )
        except httpx.HTTPError as exc:
            return VTReport(
                queried=True,
                indicator=ioc.indicator,
                error=f"VirusTotal request failed: {exc.__class__.__name__}.",
            )

    @staticmethod
    def _parse_report(ip: str, payload: dict[str, Any]) -> VTReport:
        data = payload.get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {}) or {}
        categories_value = attributes.get("categories", {}) or {}
        categories = (
            sorted(set(str(value) for value in categories_value.values()))
            if isinstance(categories_value, dict)
            else []
        )
        return VTReport(
            queried=True,
            indicator=ip,
            found=bool(data),
            malicious=int(stats.get("malicious", 0)),
            suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)),
            undetected=int(stats.get("undetected", 0)),
            reputation=int(attributes.get("reputation", 0) or 0),
            categories=categories,
            last_analysis_date=attributes.get("last_analysis_date"),
            raw_summary={
                "type": data.get("type"),
                "id": data.get("id"),
                "network": attributes.get("network"),
                "country": attributes.get("country"),
                "as_owner": attributes.get("as_owner"),
            },
        )

    @staticmethod
    def _mock_report(ip: str) -> VTReport:
        if ip not in DEMO_MALICIOUS_IPS:
            return VTReport(
                queried=True,
                source="mock_virustotal",
                indicator=ip,
                found=True,
                malicious=0,
                suspicious=0,
                harmless=60,
                undetected=8,
                reputation=0,
                categories=["mock-clean"],
                last_analysis_date=int(time.time()),
                raw_summary={
                    "note": (
                        "Synthetic clean response. Use a known demo-malicious "
                        "IP only when you intentionally need a mock alert."
                    )
                },
            )

        return VTReport(
            queried=True,
            source="mock_virustotal",
            indicator=ip,
            found=True,
            malicious=5,
            suspicious=2,
            harmless=58,
            undetected=7,
            reputation=-8,
            categories=["demo-ip-reputation"],
            last_analysis_date=int(time.time()),
            raw_summary={"note": "Synthetic IP-only VirusTotal response"},
        )
