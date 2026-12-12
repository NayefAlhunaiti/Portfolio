from datetime import datetime, timedelta
from pathlib import Path

from ioc_nexus.models import (
    AnalysisResult,
    IOCClassification,
    IncidentInput,
    InternalAsset,
    InternalContext,
    RiskResult,
    VTReport,
)
from ioc_nexus.normalizer import normalize_security_event
from ioc_nexus.smart_service import SmartAnalysisService
from ioc_nexus.technique_rules import MIN_SCANNED_PORTS, ProbeTracker, match_techniques

T0 = datetime.fromisoformat("2026-07-19T10:00:00+00:00")
FLAGGED = dict(malicious=19, reputation=-39)


def _incident(**overrides):
    values = dict(
        internal_ip="10.20.5.14", external_ip="45.155.205.233", process_name="msedge.exe",
        parent_process="explorer.exe", timestamp=T0, destination_port=443,
    )
    values.update(overrides)
    return IncidentInput(**values)


def _analysis(incident, **vt):
    return AnalysisResult(
        incident=incident,
        ioc=IOCClassification(indicator=incident.external_ip, indicator_type="ip", globally_queryable=True, reason="public"),
        virustotal=VTReport(queried=True, indicator=incident.external_ip, found=True, **vt),
        internal_context=InternalContext(asset=InternalAsset(ip=incident.internal_ip)),
        risk=RiskResult(risk_score=10, severity="low", whitelist_collision=False, reasons=[], recommended_action="-"),
        analyzed_at=T0,
    )


def _ids(analysis, scan=None):
    return {t.id for t in match_techniques(analysis, scan=scan)}


def _probe(port, *, ts=T0, internal="10.20.5.14", external="45.155.205.233", local_orig=True, state="S0"):
    origin, target = (internal, external) if local_orig else (external, internal)
    record = {
        "ts": ts.timestamp(), "id.orig_h": origin, "id.resp_h": target, "id.resp_p": port, "proto": "tcp",
        "conn_state": state, "history": "S", "duration": 0.0001, "orig_bytes": 0, "resp_bytes": 0,
        "orig_pkts": 1, "resp_pkts": 0, "local_orig": local_orig, "local_resp": not local_orig,
    }
    return normalize_security_event(record, source="test")


def test_exfiltration_simulation_maps_to_execution_and_exfiltration():
    incident = _incident(process_name="powershell.exe", parent_process="winword.exe",
                         bytes_sent=30_000_000, outbound_bytes_ratio=18.5)
    assert _ids(_analysis(incident, **FLAGGED)) == {"T1204.002", "T1059.001", "T1071.001", "T1041"}


def test_large_upload_to_clean_ip_is_not_called_exfiltration():
    incident = _incident(bytes_sent=30_000_000, outbound_bytes_ratio=18.5)
    assert "T1041" not in _ids(_analysis(incident, harmless=70))


def test_ordinary_browser_traffic_matches_nothing():
    assert _ids(_analysis(_incident(), harmless=70)) == set()


def test_powershell_alone_to_clean_ip_is_not_flagged():
    incident = _incident(process_name="powershell.exe", parent_process="explorer.exe")
    assert _ids(_analysis(incident, harmless=70)) == set()


def test_proxy_binaries_and_download_tools():
    assert _ids(_analysis(_incident(process_name="rundll32.exe"), harmless=1)) == {"T1218.011"}
    assert _ids(_analysis(_incident(process_name="certutil.exe"), harmless=1)) == {"T1105"}
    assert _ids(_analysis(_incident(process_name="bitsadmin.exe"), harmless=1)) == {"T1197", "T1105"}


def test_failed_logins_map_to_brute_force():
    assert "T1110" in _ids(_analysis(_incident(failed_logins_10m=25), harmless=1))


def test_matches_carry_kb_names_tactics_and_evidence():
    incident = _incident(process_name="powershell.exe", parent_process="winword.exe")
    match = next(t for t in match_techniques(_analysis(incident, harmless=1)) if t.id == "T1204.002")
    assert match.name == "Malicious File"
    assert match.tactic_ids == ["TA0002"] and match.tactic_names == ["Execution"]
    assert match.url == "https://attack.mitre.org/techniques/T1204/002"
    assert "winword.exe" in match.evidence


def test_outbound_port_scan_becomes_network_service_discovery_at_threshold():
    tracker = ProbeTracker()
    results = [tracker.observe(_probe(port)) for port in (21, 22, 23, 25, 80, 443)]
    assert results[: MIN_SCANNED_PORTS - 1] == [None] * (MIN_SCANNED_PORTS - 1)
    assert results[MIN_SCANNED_PORTS - 1].technique_id == "T1046"
    assert "5 ports" in results[MIN_SCANNED_PORTS - 1].evidence


def test_inbound_scans_become_active_scanning():
    ports = ProbeTracker()
    found = [ports.observe(_probe(p, local_orig=False)) for p in range(20, 26)]
    assert found[-1].technique_id == "T1595"
    sweep = ProbeTracker()
    found = [sweep.observe(_probe(445, internal=f"10.0.0.{i}", local_orig=False)) for i in range(1, 7)]
    assert found[-1].technique_id == "T1595.001"


def test_answered_connections_and_old_probes_do_not_count():
    tracker = ProbeTracker()
    assert all(tracker.observe(_probe(p, state="SF")) is None for p in range(20, 30))
    old = [tracker.observe(_probe(p, ts=T0 + timedelta(minutes=11 * i))) for i, p in enumerate(range(40, 50))]
    assert old == [None] * 10


def test_service_attaches_techniques_and_stores_them_on_the_candidate(tmp_path: Path):
    service = SmartAnalysisService(mock_vt=True, model_path=tmp_path / "missing.joblib", data_dir=tmp_path)
    incident = _incident(process_name="powershell.exe", parent_process="winword.exe", whitelisted_process=True,
                         bytes_sent=30_000_000, outbound_bytes_ratio=18.5, connection_count_10m=120)
    result = service.analyze(incident)
    ids = {t.id for t in result.techniques}
    assert ids == {"T1204.002", "T1059.001", "T1071.001", "T1041"}
    assert any("labels only, score unchanged" in r for r in result.hybrid_decision.reasons)
    assert result.candidate_ioc is not None
    assert {t.id for t in result.candidate_ioc.techniques} == ids
    assert {t.id for t in service.ioc_store.list()[0].techniques} == ids


def test_scan_techniques_accumulate_on_one_candidate(tmp_path: Path):
    service = SmartAnalysisService(mock_vt=True, model_path=tmp_path / "missing.joblib", data_dir=tmp_path)
    for port in (21, 22, 23, 25, 80, 110):
        incident = _probe(port).model_copy(update={"process_name": "powershell.exe", "parent_process": "winword.exe"})
        service.analyze(incident)
    stored = {t.id for t in service.ioc_store.list()[0].techniques}
    assert "T1046" in stored
