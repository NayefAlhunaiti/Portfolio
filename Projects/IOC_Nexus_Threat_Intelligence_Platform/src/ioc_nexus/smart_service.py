"""Rule pipeline + ATT&CK tactic model + candidate IOC creation.

The ATT&CK model (trained on UWF-ZeekData, see ``ml_pipeline``) reads Zeek conn flow
features. When an event has no flow features - Sysmon and TCP snapshots do not record
bytes, packets or connection state - the model is reported as unavailable and the
decision rests on the weighted rule score alone.

How the final score is formed
* The rule score R (``risk_engine``) is the base.
* The model's probabilities are turned into an expected severity using
  ``attack_kb.TACTIC_SEVERITY`` (how far along the attack lifecycle each tactic is).
* The model can raise the score toward that expected severity
  (final = R + 0.4 * max(0, expected - R)) but never lower it: it was trained on a
  different network, so a confident "benign" is not allowed to cancel external
  threat intelligence. Disagreement is reported for analyst review instead.
* When VirusTotal is clean, the score is capped below high, or below critical when
  strong local evidence exists.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .attack_kb import TACTIC_SEVERITY
from .ioc_store import IOCStore
from .ml_score import score_flow
from .models import AnalysisResult, HybridDecision, IncidentInput, MLAttackPrediction, SmartAnalysisResult
from .process_lists import LOLBINS, SUSPICIOUS_CHAINS
from .risk_engine import ACTIONS, DEFAULT_POLICY, behaviour_flags, load_policy
from .service import IOCNexusService
from .technique_rules import ProbeTracker, match_techniques

ML_RAISE_WEIGHT = 0.4
# Below this attack probability a tactic prediction is treated as benign.
MIN_DETECTION_CONFIDENCE = 0.6
NO_FLOW_MESSAGE = (
    "No network-flow features for this event (this telemetry source does not record bytes, "
    "packets or connection state). The ATT&CK model scores Zeek conn records."
)


def _prediction(model_path: Path, incident: IncidentInput) -> MLAttackPrediction:
    if not incident.flow:
        return MLAttackPrediction(status="unavailable", model_path=str(model_path), error=NO_FLOW_MESSAGE)
    try:
        result = score_flow(model_path, incident.flow)
    except (FileNotFoundError, ValueError, KeyError, OSError) as exc:
        return MLAttackPrediction(status="unavailable", model_path=str(model_path), error=str(exc))
    return MLAttackPrediction(
        status="available",
        predicted_attack=result["predicted_label"],
        tactic_id=result["tactic_id"],
        tactic_name=result["tactic_name"],
        tactic_url=result["tactic_url"],
        confidence=result["confidence"],
        detection_confidence=result["detection_confidence"],
        probabilities=result["probabilities"],
        tactic_names=result["tactic_names"],
        selected_model=result["selected_model"],
        attack_version=result["attack_version"],
        trained_at=result["trained_at"],
        model_path=str(model_path),
    )


def calibrate_attack_prediction(analysis: AnalysisResult, prediction: MLAttackPrediction) -> MLAttackPrediction:
    """Treat low-confidence tactic predictions as benign."""
    if prediction.status != "available" or prediction.predicted_attack in (None, "benign"):
        return prediction
    if (prediction.detection_confidence or 0.0) >= MIN_DETECTION_CONFIDENCE:
        return prediction
    return prediction.model_copy(update={
        "predicted_attack": "benign",
        "tactic_id": None,
        "tactic_name": "Benign",
        "tactic_url": None,
        "warning": (
            f"{prediction.warning} Calibrated to benign: attack probability "
            f"{prediction.detection_confidence:.0%} is below {MIN_DETECTION_CONFIDENCE:.0%}."
        ),
    })


def _evidence_signals(analysis: AnalysisResult) -> dict[str, Any]:
    incident = analysis.incident
    vt = analysis.virustotal
    chain = ((incident.parent_process or "").lower(), incident.process_name.lower())
    return {
        "clean_vt": vt.queried and not vt.error and vt.malicious == 0 and vt.suspicious == 0 and vt.reputation >= 0,
        "vt_signal": vt.malicious > 0 or vt.suspicious > 0 or vt.reputation < 0,
        "suspicious_chain": chain in SUSPICIOUS_CHAINS,
        "process_is_lolbin": incident.process_name.lower() in LOLBINS,
        "behavior_count": sum(behaviour_flags(incident).values()),
    }


def expected_severity(prediction: MLAttackPrediction) -> float:
    """Probability-weighted ATT&CK lifecycle severity (0-100)."""
    return sum(p * TACTIC_SEVERITY.get(label, 50) for label, p in prediction.probabilities.items())


def build_hybrid_decision(analysis: AnalysisResult, prediction: MLAttackPrediction, policy=None) -> HybridDecision:
    policy = policy or DEFAULT_POLICY
    _, high_at, critical_at = policy.thresholds
    rule = analysis.risk.risk_score
    reasons = [f"Weighted rule score {rule}/100 ({analysis.risk.severity})."]
    signals = _evidence_signals(analysis)
    combined = rule
    agreement = None
    ml_attack = False

    if prediction.status != "available":
        reasons.append(f"ATT&CK model not used: {prediction.error}")
    else:
        expected = expected_severity(prediction)
        combined = rule + ML_RAISE_WEIGHT * max(0.0, expected - rule)
        agreement = policy.severity(expected) == analysis.risk.severity
        name = prediction.tactic_name or "Benign"
        tactic_ref = f" ({prediction.tactic_id})" if prediction.tactic_id else ""
        reasons.append(
            f"ATT&CK model: {name}{tactic_ref} with {prediction.confidence:.0%} confidence; "
            f"attack probability {prediction.detection_confidence:.0%}; expected lifecycle severity {expected:.0f}."
        )
        if not agreement:
            reasons.append("Rule score and ATT&CK model disagree; analyst review is required.")
        anchor = TACTIC_SEVERITY.get(prediction.predicted_attack or "benign", 0)
        ml_attack = prediction.predicted_attack not in (None, "benign")
        if ml_attack and anchor >= 75 and (prediction.confidence or 0) >= 0.75 and (
            signals["vt_signal"] or signals["suspicious_chain"]
        ):
            combined = max(combined, critical_at)
            reasons.append("Late-stage ATT&CK tactic corroborated by threat intelligence or process evidence.")

    if signals["clean_vt"]:
        strong_local = (
            signals["behavior_count"] >= 2 and (signals["suspicious_chain"] or signals["process_is_lolbin"])
        ) or (
            ml_attack
            and TACTIC_SEVERITY.get(prediction.predicted_attack, 0) >= 65
            and (prediction.detection_confidence or 0) >= 0.85
        )
        if strong_local:
            if combined >= critical_at:
                reasons.append("VirusTotal is clean; severity is capped below critical.")
            combined = min(combined, critical_at - 0.01)
        else:
            if combined >= high_at:
                reasons.append("VirusTotal is clean and local evidence is weak; severity is capped below high.")
            combined = min(combined, high_at - 0.01)

    combined = round(max(0.0, min(combined, 100.0)), 2)
    final = policy.severity(combined)
    return HybridDecision(
        combined_risk_score=combined, final_severity=final, rule_ml_agreement=agreement,
        reasons=reasons, recommended_action=ACTIONS[final],
    )


class SmartAnalysisService:
    """Create one instance and reuse it: it keeps the VT cache, rate budget and loaded model."""

    def __init__(self, *, mock_vt=False, model_path="artifacts/ml/model_bundle.joblib", ioc_db_path=None,
                 records_path=None, data_dir="data", policy=None, vt_client=None):
        data_dir = Path(data_dir)
        self.policy = policy or load_policy()
        self.ioc_store = IOCStore(ioc_db_path or data_dir / "ioc_registry.db")
        self.base_service = IOCNexusService(
            mock_vt=mock_vt, data_dir=data_dir, records_path=records_path,
            ioc_store=self.ioc_store, policy=self.policy, vt_client=vt_client,
        )
        self.model_path = Path(model_path)
        self.probe_tracker = ProbeTracker()

    @property
    def vt(self):
        return self.base_service.vt

    def analyze(self, incident: IncidentInput) -> SmartAnalysisResult:
        analysis = self.base_service.analyze(incident, record_observation=False)
        if not analysis.virustotal.queried:
            raise RuntimeError(
                f"VirusTotal did not check public IP {incident.external_ip}: "
                f"{analysis.virustotal.error or 'unknown error'}"
            )
        if analysis.virustotal.error:
            raise RuntimeError(f"VirusTotal lookup failed for {incident.external_ip}: {analysis.virustotal.error}")
        # Only successful analyses become history, so a retried event is not counted twice.
        self.base_service.store.record_observation(incident)

        prediction = calibrate_attack_prediction(analysis, _prediction(self.model_path, incident))
        decision = build_hybrid_decision(analysis, prediction, self.policy)
        techniques = match_techniques(analysis, scan=self.probe_tracker.observe(incident))
        if techniques:
            decision.reasons.append(
                "ATT&CK techniques matched by rules (labels only, score unchanged): "
                + "; ".join(f"{t.id} {t.name}" for t in techniques) + "."
            )
        candidate = None
        prior = analysis.correlation.prior_ioc_status if analysis.correlation else None
        if analysis.ioc.globally_queryable and decision.final_severity in {"high", "critical"}:
            if prior == "approved":
                decision.reasons.append("IP is already an approved IOC; no new candidate created.")
            elif prior == "rejected" and analysis.virustotal.malicious == 0:
                decision.reasons.append(
                    "An analyst rejected this IP before and VirusTotal still has no malicious verdicts; "
                    "no new candidate created."
                )
            else:
                ml_attack = prediction.status == "available" and prediction.predicted_attack not in (None, "benign")
                attack_type = prediction.predicted_attack if ml_attack else "unclassified"
                attack_name = prediction.tactic_name if ml_attack else "Not classified (no ATT&CK model result)"
                evidence = list(dict.fromkeys(decision.reasons + analysis.risk.reasons + [
                    "Candidate IOC created automatically because the public IP reached high/critical severity.",
                    f"ATT&CK tactic: {attack_name}" + (f" ({attack_type})" if ml_attack else "") + ".",
                ]))
                candidate = self.ioc_store.create_or_update(
                    value=incident.external_ip, attack_type=attack_type, attack_name=attack_name,
                    attack_confidence=(prediction.detection_confidence or 0.0) if ml_attack else 0.0,
                    severity=decision.final_severity, internal_host=incident.internal_ip, evidence=evidence,
                    vt_malicious=analysis.virustotal.malicious, vt_suspicious=analysis.virustotal.suspicious,
                    source="hybrid_rule_ml" if prediction.status == "available" else "rule_engine",
                    network=(analysis.virustotal.raw_summary or {}).get("network"),
                    techniques=techniques,
                )
        return SmartAnalysisResult(analysis=analysis, attack_prediction=prediction, hybrid_decision=decision,
                                   candidate_ioc=candidate, techniques=techniques)
