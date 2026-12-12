from datetime import datetime
from pathlib import Path

import pytest

from ioc_nexus.models import (
    AnalysisResult,
    IOCClassification,
    IOCDecisionInput,
    IncidentInput,
    InternalAsset,
    InternalContext,
    MLAttackPrediction,
    RiskResult,
    VTReport,
)
from ioc_nexus.smart_service import SmartAnalysisService, build_hybrid_decision, calibrate_attack_prediction

from test_ml_pipeline import SCAN
from uwf_fixture import write_fixture


def _incident(**overrides):
    values = dict(
        internal_ip="10.20.5.14", external_ip="45.155.205.233", process_name="powershell.exe",
        parent_process="winword.exe", username="finance.user",
        timestamp=datetime.fromisoformat("2026-07-15T02:34:00"), destination_port=443,
        bytes_sent=9500000, whitelisted_process=True, failed_logins_10m=2, connection_count_10m=85,
        unique_destinations_10m=2, outbound_bytes_ratio=12.5,
    )
    values.update(overrides)
    return IncidentInput(**values)


def _analysis(rule_score=20.0, severity="low", vt=None, incident=None):
    incident = incident or _incident(process_name="msedge.exe", parent_process="explorer.exe", bytes_sent=0,
                                     connection_count_10m=1, unique_destinations_10m=1, outbound_bytes_ratio=1.0,
                                     timestamp=datetime.fromisoformat("2026-07-19T10:00:00"))
    return AnalysisResult(
        incident=incident,
        ioc=IOCClassification(indicator=incident.external_ip, indicator_type="ip", globally_queryable=True, reason="public"),
        virustotal=vt or VTReport(queried=True, indicator=incident.external_ip, found=True, harmless=70),
        internal_context=InternalContext(asset=InternalAsset(ip=incident.internal_ip)),
        risk=RiskResult(risk_score=rule_score, severity=severity, whitelist_collision=False, reasons=[],
                        recommended_action="Record and monitor"),
        analyzed_at=datetime.fromisoformat("2026-07-19T10:00:01"),
    )


def _prediction(label, probability):
    probabilities = {"benign": round(1 - probability, 4), label: probability} if label != "benign" else {"benign": probability}
    return MLAttackPrediction(
        status="available", predicted_attack=label, tactic_id=label if label != "benign" else None,
        tactic_name={"TA0043": "Reconnaissance", "TA0010": "Exfiltration", "benign": "Benign"}[label],
        confidence=probability if label != "benign" else probability,
        detection_confidence=probability if label != "benign" else 1 - probability,
        probabilities=probabilities, model_path="model.joblib",
    )


def test_missing_model_falls_back_to_rule_score(tmp_path: Path):
    result = SmartAnalysisService(mock_vt=True, model_path=tmp_path / "missing.joblib", data_dir=tmp_path).analyze(_incident())
    assert result.attack_prediction.status == "unavailable"
    assert "No network-flow features" in result.attack_prediction.error
    assert result.hybrid_decision.combined_risk_score == result.analysis.risk.risk_score
    assert result.candidate_ioc is not None
    assert result.candidate_ioc.attack_type == "unclassified"
    assert result.candidate_ioc.source == "rule_engine"


def test_model_cannot_lower_rule_score():
    vt = VTReport(queried=True, indicator="45.155.205.233", found=True, malicious=9, suspicious=2, harmless=50)
    decision = build_hybrid_decision(_analysis(70.0, "high", vt=vt), _prediction("benign", 0.99))
    assert decision.combined_risk_score == 70.0
    assert decision.rule_ml_agreement is False


def test_late_stage_tactic_raises_score_and_clean_vt_caps_it():
    decision = build_hybrid_decision(_analysis(20.0, "low"), _prediction("TA0010", 0.95))
    assert 20.0 < decision.combined_risk_score < 75  # raised, but VT is clean so below critical
    assert any("Exfiltration (TA0010)" in r for r in decision.reasons)


def test_low_confidence_tactic_is_calibrated_to_benign():
    calibrated = calibrate_attack_prediction(_analysis(), _prediction("TA0043", 0.55))
    assert calibrated.predicted_attack == "benign" and calibrated.tactic_id is None


def test_clean_virustotal_caps_low_signal_traffic_below_high():
    decision = build_hybrid_decision(_analysis(45.0, "medium"), _prediction("TA0043", 0.99))
    assert decision.final_severity in {"low", "medium"}
    assert decision.combined_risk_score < 50


def test_flow_event_uses_trained_model_and_records_tactic(tmp_path: Path):
    from ioc_nexus.attack_dataset import prepare
    from ioc_nexus.ml_pipeline import train_models

    write_fixture(tmp_path / "raw" / "UWF-ZeekData22" / "csv" / "part.csv")
    prepare(tmp_path / "raw", tmp_path / "prepared.csv.gz", max_per_class=250)
    train_models(tmp_path / "prepared.csv.gz", tmp_path / "ml")
    service = SmartAnalysisService(mock_vt=True, model_path=tmp_path / "ml" / "model_bundle.joblib", data_dir=tmp_path)
    result = service.analyze(_incident(flow=SCAN))
    assert result.attack_prediction.status == "available"
    assert result.attack_prediction.tactic_id == "TA0043"
    assert result.candidate_ioc is not None
    assert result.candidate_ioc.attack_type == "TA0043"
    assert result.candidate_ioc.attack_name == "Reconnaissance"


def test_approved_ioc_is_not_recreated(tmp_path: Path):
    service = SmartAnalysisService(mock_vt=True, model_path=tmp_path / "missing.joblib", data_dir=tmp_path)
    first = service.analyze(_incident())
    assert first.candidate_ioc is not None
    service.ioc_store.decide(first.candidate_ioc.ioc_id, IOCDecisionInput(decision="approved", analyst="t2"))
    second = service.analyze(_incident())
    assert second.candidate_ioc is None
    assert any("already an approved IOC" in r for r in second.hybrid_decision.reasons)
    assert second.analysis.correlation.prior_ioc_status == "approved"
    assert second.analysis.risk.factors["H"] == 100.0


def test_vt_failure_does_not_record_history(tmp_path: Path):
    service = SmartAnalysisService(mock_vt=False, model_path=tmp_path / "missing.joblib", data_dir=tmp_path)
    service.base_service.vt.api_key = ""
    with pytest.raises(RuntimeError):
        service.analyze(_incident())
    context = service.base_service.store.get_context("10.20.5.14", "45.155.205.233")
    assert context.previous_contacts == 0
