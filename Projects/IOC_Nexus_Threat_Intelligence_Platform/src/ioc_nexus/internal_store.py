"""Internal context: asset inventory plus the history of observed connections.

History comes from two places:
* ``internal_events.json`` - a read-only seed of past events (demo data or an export).
* ``observations.db``       - every connection IOC Nexus analyzes is recorded here, so
                              history grows over time and "first seen" stops being true
                              after the first sighting.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .models import IncidentInput, InternalAsset, InternalContext
from .timeutil import as_utc


class InternalStore:
    def __init__(
        self,
        assets_path: str | Path = "data/internal_assets.json",
        events_path: str | Path = "data/internal_events.json",
        observations_path: str | Path = "data/observations.db",
    ) -> None:
        self.assets_path = Path(assets_path)
        self.events_path = Path(events_path)
        self.observations_path = Path(observations_path)
        self.observations_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as c:
            c.execute(
                """CREATE TABLE IF NOT EXISTS observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_at TEXT NOT NULL,
                    internal_ip TEXT NOT NULL,
                    external_ip TEXT NOT NULL,
                    process_name TEXT,
                    username TEXT,
                    bytes_sent INTEGER NOT NULL DEFAULT 0,
                    source TEXT
                )"""
            )
            c.execute("CREATE INDEX IF NOT EXISTS idx_obs_external ON observations(external_ip)")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.observations_path)
        connection.row_factory = sqlite3.Row
        return connection

    @staticmethod
    def _read_json(path: Path, default):
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return default

    def _history(self, external_ip: str) -> list[dict]:
        seed = [
            event for event in self._read_json(self.events_path, [])
            if str(event.get("external_ip", event.get("external_indicator", ""))).lower()
            == external_ip.lower()
        ]
        with self._connect() as c:
            rows = c.execute(
                "SELECT observed_at AS timestamp, internal_ip, username, bytes_sent "
                "FROM observations WHERE external_ip=?",
                (external_ip,),
            ).fetchall()
        return seed + [dict(row) for row in rows]

    def get_context(self, internal_ip: str, external_ip: str) -> InternalContext:
        assets = self._read_json(self.assets_path, [])
        asset_data = next(
            (item for item in assets if item.get("ip") == internal_ip),
            {"ip": internal_ip, "hostname": "unregistered"},
        )
        matches = self._history(external_ip)
        times = []
        for event in matches:
            try:
                times.append(as_utc(datetime.fromisoformat(str(event.get("timestamp")).replace("Z", "+00:00"))))
            except (TypeError, ValueError):
                continue
        return InternalContext(
            asset=InternalAsset.model_validate(asset_data),
            previous_contacts=len(matches),
            affected_internal_hosts=len({e.get("internal_ip") for e in matches if e.get("internal_ip")}),
            affected_internal_users=len({e.get("username") for e in matches if e.get("username")}),
            first_seen_in_company=len(matches) == 0,
            total_historical_bytes_sent=sum(int(e.get("bytes_sent") or 0) for e in matches),
            first_seen=min(times) if times else None,
            last_seen=max(times) if times else None,
        )

    def record_observation(self, incident: IncidentInput) -> None:
        with self._connect() as c:
            c.execute(
                "INSERT INTO observations (observed_at, internal_ip, external_ip, process_name, "
                "username, bytes_sent, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    as_utc(incident.timestamp).isoformat(), incident.internal_ip,
                    incident.external_ip, incident.process_name, incident.username,
                    incident.bytes_sent, incident.observation_source,
                ),
            )
