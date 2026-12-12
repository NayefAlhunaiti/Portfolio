from datetime import datetime
from pathlib import Path

from ioc_nexus.models import IOCClassification, IncidentInput, VTReport
from ioc_nexus.normalizer import normalize_security_event
from ioc_nexus.service import IOCNexusService
from ioc_nexus.vt_client import RateBudget, VirusTotalClient, VTCache
from ioc_nexus.windows_monitor import ConnectionWindow, sysmon_row_to_connection


def _incident(internal="10.20.5.14", external="45.155.205.233"):
    return IncidentInput(
        internal_ip=internal, external_ip=external, process_name="chrome.exe",
        parent_process="explorer.exe", timestamp=datetime.fromisoformat("2026-07-15T10:00:00Z"),
    )


def test_history_grows_after_each_analysis(tmp_path: Path):
    service = IOCNexusService(mock_vt=True, data_dir=tmp_path)
    first = service.analyze(_incident())
    assert first.internal_context.first_seen_in_company is True
    second = service.analyze(_incident(internal="10.20.5.20"))
    assert second.internal_context.first_seen_in_company is False
    assert second.internal_context.previous_contacts == 1
    assert second.correlation.previous_observations == 1
    assert second.correlation.first_seen is not None


def _public(ip="1.1.1.1"):
    return IOCClassification(indicator=ip, indicator_type="ip", globally_queryable=True, reason="public")


def test_vt_cache_avoids_repeat_lookups(tmp_path: Path):
    calls = []
    client = VirusTotalClient(api_key="real-looking-key", cache=VTCache(tmp_path / "vt.db"))

    def fake_fetch(ioc):
        calls.append(ioc.indicator)
        return VTReport(queried=True, indicator=ioc.indicator, found=True, harmless=70)

    client._fetch = fake_fetch
    first = client.lookup(_public())
    second = client.lookup(_public())
    # A new client (e.g. after a restart) still uses the persistent cache.
    third = VirusTotalClient(api_key="real-looking-key", cache=VTCache(tmp_path / "vt.db")).lookup(_public())
    assert calls == ["1.1.1.1"]
    assert first.cached is False and second.cached is True and third.cached is True
    assert second.looked_up_at is not None


def test_budget_exhaustion_defers_lookup(tmp_path: Path):
    client = VirusTotalClient(api_key="real-looking-key", cache=VTCache(tmp_path / "vt.db"), budget=RateBudget(per_minute=1))
    client._fetch = lambda ioc: VTReport(queried=True, indicator=ioc.indicator, found=True)
    assert client.lookup(_public("1.1.1.1")).error is None
    deferred = client.lookup(_public("8.8.8.8"))
    assert deferred.queried is False and "deferred" in deferred.error


def test_failures_are_not_cached(tmp_path: Path):
    cache = VTCache(tmp_path / "vt.db")
    client = VirusTotalClient(api_key="real-looking-key", cache=cache)
    client._fetch = lambda ioc: VTReport(queried=True, indicator=ioc.indicator, error="VirusTotal rate limit reached.")
    client.lookup(_public())
    assert cache.get("1.1.1.1") is None


def test_rate_budget():
    budget = RateBudget(per_minute=2)
    assert budget.try_acquire() and budget.try_acquire()
    assert not budget.try_acquire()


def test_connection_window_counts_per_process():
    window = ConnectionWindow(seconds=600)
    window.observe((1, 50000, "1.1.1.1", 443), "powershell.exe", "1.1.1.1", now=1000)
    window.observe((1, 50001, "8.8.8.8", 443), "powershell.exe", "8.8.8.8", now=1001)
    window.observe((1, 50001, "8.8.8.8", 443), "powershell.exe", "8.8.8.8", now=1002)  # same connection again
    window.observe((2, 50002, "9.9.9.9", 443), "chrome.exe", "9.9.9.9", now=100)
    window.prune(now=1003)
    stats = window.stats()
    assert stats["powershell.exe"] == (2, 2)
    assert "chrome.exe" not in stats  # older than 10 minutes


def test_sysmon_event_maps_to_incident():
    row = sysmon_row_to_connection({
        "RecordId": 42, "Initiated": "true", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "User": r"CORP\finance.user", "SourceIp": "10.20.5.14", "SourcePort": "51515",
        "DestinationIp": "45.155.205.233", "DestinationPort": "443", "UtcTime": "2026-07-15 23:10:05.123",
    })
    row["_unmeasured"] = ["bytes_sent"]
    incident = normalize_security_event(row, source="windows_sysmon")
    assert incident.external_ip == "45.155.205.233"
    assert incident.destination_port == 443
    assert incident.process_name == "powershell.exe"
    assert incident.whitelisted_process is False  # LOLBins are no longer whitelisted by default
    assert incident.timestamp.tzinfo is not None
    assert incident.observation_source == "windows_sysmon"
    assert incident.unmeasured_fields == ["bytes_sent"]
