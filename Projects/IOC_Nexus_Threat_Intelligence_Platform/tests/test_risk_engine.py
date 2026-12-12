import time
from datetime import datetime

import pytest

from ioc_nexus.models import IncidentInput, InternalAsset, InternalContext, VTReport
from ioc_nexus.risk_engine import (
    DEFAULT_POLICY,
    ScoringPolicy,
    calculate_risk,
    load_policy,
    weighted_score,
)


def _incident(**overrides):
    values = dict(
        internal_ip="10.20.5.14",
        external_ip="1.1.1.1",
        process_name="powershell.exe",
        parent_process="winword.exe",
        username="finance.user",
        timestamp=datetime.fromisoformat("2026-07-15T02:34:00+03:00"),
        destination_port=443,
        bytes_sent=9_500_000,
        whitelisted_process=True,
    )
    values.update(overrides)
    return IncidentInput(**values)


def _context():
    return InternalContext(
        asset=InternalAsset(
            ip="10.20.5.14",
            hostname="FIN-PC-014",
            department="Finance",
            asset_criticality="high",
            expected_work_hours={"start": 7, "end": 18},
            timezone="Asia/Riyadh",
        ),
        first_seen_in_company=True,
    )


def test_overview_example_calculation():
    # Worked example from the technical overview, section 7:
    # 27 + 17 + 16 + 14.25 + 7 + 3 = 84.25 (the first PDF draft printed 83.25).
    factors = {"D": 90, "P": 85, "C": 80, "T": 95, "H": 70, "L": 60}
    assert weighted_score(factors) == 84.25
    assert DEFAULT_POLICY.severity(84.25) == "critical"


@pytest.mark.parametrize(
    "score, band",
    [(0, "low"), (24.99, "low"), (25, "medium"), (49.99, "medium"), (50, "high"), (74.99, "high"), (75, "critical"), (100, "critical")],
)
def test_score_bands(score, band):
    assert DEFAULT_POLICY.severity(score) == band


def test_policy_weights_must_sum_to_one():
    with pytest.raises(ValueError):
        ScoringPolicy(weights={"D": 0.5, "P": 0.5, "C": 0.5, "T": 0, "H": 0, "L": 0})


def test_policy_loads_from_json(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text('{"version": "test", "thresholds": [20, 40, 60]}')
    policy = load_policy(path)
    assert policy.version == "test" and policy.severity(61) == "critical"


def test_fresh_malicious_intel_with_local_evidence_is_critical():
    vt = VTReport(
        # Same VirusTotal values as the record example in the technical overview.
        queried=True, indicator="1.1.1.1", found=True, malicious=12, suspicious=3,
        harmless=20, undetected=5, reputation=-25, last_analysis_date=int(time.time()),
    )
    result = calculate_risk(_incident(), vt, _context())
    assert result.severity == "critical"
    assert result.intel_state == "malicious_detections"
    assert result.whitelist_collision is True
    assert set(result.factors) == {"D", "P", "C", "T", "H", "L"}
    assert round(sum(result.contributions.values()), 1) == round(result.risk_score, 1)


def test_missing_intel_timestamp_is_reported_not_guessed():
    vt = VTReport(queried=True, indicator="1.1.1.1", found=True, malicious=8, suspicious=2, reputation=-10)
    result = calculate_risk(_incident(), vt, _context())
    assert result.factors["T"] == 0
    assert "intel_timestamp" in result.missing_data


def test_no_data_and_clean_and_failed_are_different_states():
    clean = VTReport(queried=True, indicator="1.1.1.1", found=True, harmless=70)
    no_data = VTReport(queried=True, indicator="1.1.1.1", found=False)
    failed = VTReport(queried=True, indicator="1.1.1.1", error="VirusTotal request timed out.")
    quiet = _incident(process_name="chrome.exe", parent_process="explorer.exe", bytes_sent=0,
                      timestamp=datetime.fromisoformat("2026-07-15T10:00:00+03:00"))
    states = {calculate_risk(quiet, vt, _context()).intel_state for vt in (clean, no_data, failed)}
    assert states == {"no_malicious_detections", "no_data", "request_failed"}
    assert "virustotal_report" in calculate_risk(quiet, no_data, _context()).missing_data
    assert calculate_risk(quiet, clean, _context()).severity == "low"


def test_after_hours_uses_asset_local_time():
    vt = VTReport(queried=True, indicator="1.1.1.1", found=True, harmless=70)
    # 04:30 UTC is 07:30 in Riyadh: inside working hours there, even though 04:30 is not.
    inside = calculate_risk(_incident(timestamp=datetime.fromisoformat("2026-07-15T04:30:00Z")), vt, _context())
    outside = calculate_risk(_incident(timestamp=datetime.fromisoformat("2026-07-15T03:30:00Z")), vt, _context())
    assert not any("outside working hours" in r for r in inside.reasons)
    assert any("outside working hours" in r for r in outside.reasons)
