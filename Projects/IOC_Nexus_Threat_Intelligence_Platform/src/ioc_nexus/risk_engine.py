"""Weighted, explainable risk scoring (technical overview, section 7).

    R = wD*D + wP*P + wC*C + wT*T + wH*H + wL*L

Each factor is normalized to 0-100 and the weights sum to 1. The default policy
uses the weights from the technical overview (0.30 / 0.20 / 0.20 / 0.15 / 0.10 / 0.05)
and the score bands 0-24 low, 25-49 medium, 50-74 high, 75-100 critical.

Factors
  D  Detection evidence    VirusTotal malicious + suspicious engine verdicts.
  P  Reputation            VirusTotal community reputation (only negative values add risk).
  C  Source confidence     How strongly independent sources agree the indicator is
                           malicious: engine consensus inside VirusTotal plus local
                           endpoint telemetry (process chain, LOLBin, behaviour, timing).
  T  Intelligence recency  How fresh the malicious intelligence is (half-life decay).
                           Zero when there are no detections to be fresh about.
  H  Historical activity   Earlier analyst decisions and whether the destination is new.
  L  Relationship evidence Links to approved IOCs in the same network and spread
                           across internal hosts.

The weights and thresholds are a starting policy. They can be replaced with a JSON
file (see ``load_policy``) and must be calibrated and documented before being
treated as final.
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import (
    CorrelationResult,
    IncidentInput,
    IntelState,
    InternalContext,
    RiskResult,
    VTReport,
)
from .process_lists import LOLBINS, SUSPICIOUS_CHAINS  # noqa: F401  (re-exported)

FACTOR_NAMES = {
    "D": "Detection evidence",
    "P": "Reputation",
    "C": "Source confidence",
    "T": "Intelligence recency",
    "H": "Historical activity",
    "L": "Relationship evidence",
}

# Behaviour thresholds shared with ML calibration.
HIGH_BYTES_SENT = 5_000_000
HIGH_FAILED_LOGINS = 10
HIGH_CONNECTION_COUNT = 50
HIGH_UNIQUE_DESTINATIONS = 10
HIGH_OUTBOUND_RATIO = 4.0

ACTIONS = {
    "critical": "Immediately escalate to Tier 2 and preserve endpoint and network evidence",
    "high": "Escalate to Tier 2 for prioritized investigation",
    "medium": "Tier 1 should validate the user, process, and business purpose",
    "low": "Record the enrichment and monitor for additional related activity",
}


@dataclass(frozen=True)
class ScoringPolicy:
    version: str = "overview-v1"
    weights: dict[str, float] = field(
        default_factory=lambda: {"D": 0.30, "P": 0.20, "C": 0.20, "T": 0.15, "H": 0.10, "L": 0.05}
    )
    # Lower bounds of the medium, high and critical bands.
    thresholds: tuple[float, float, float] = (25.0, 50.0, 75.0)
    # Factor tuning
    detection_scale: float = 5.0        # weighted detections giving ~63 points for D
    reputation_scale: float = 15.0      # negative reputation giving ~63 points for P
    consensus_full_at: float = 0.10     # share of flagging engines that gives full VT consensus
    recency_half_life_days: float = 30.0

    def __post_init__(self) -> None:
        if set(self.weights) != set(FACTOR_NAMES):
            raise ValueError(f"Policy weights must define exactly {sorted(FACTOR_NAMES)}")
        if any(w < 0 for w in self.weights.values()):
            raise ValueError("Policy weights must not be negative")
        if not math.isclose(sum(self.weights.values()), 1.0, abs_tol=1e-6):
            raise ValueError("Policy weights must sum to 1.0")
        medium, high, critical = self.thresholds
        if not (0 < medium < high < critical <= 100):
            raise ValueError("Thresholds must be increasing values between 0 and 100")

    def severity(self, score: float) -> str:
        medium, high, critical = self.thresholds
        if score >= critical:
            return "critical"
        if score >= high:
            return "high"
        if score >= medium:
            return "medium"
        return "low"


DEFAULT_POLICY = ScoringPolicy()


def load_policy(path: str | Path | None = None) -> ScoringPolicy:
    """Load a scoring policy JSON file, or the default when none is configured.

    The file may contain ``version``, ``weights`` and ``thresholds``; any key it
    leaves out keeps its default. Set ``IOC_NEXUS_SCORING_POLICY`` to use a file
    without changing code.
    """
    location = path or os.getenv("IOC_NEXUS_SCORING_POLICY")
    if not location:
        return DEFAULT_POLICY
    data: dict[str, Any] = json.loads(Path(location).read_text(encoding="utf-8"))
    if "thresholds" in data:
        data["thresholds"] = tuple(float(x) for x in data["thresholds"])
    return ScoringPolicy(**data)


def weighted_score(factors: dict[str, float], policy: ScoringPolicy = DEFAULT_POLICY) -> float:
    return round(sum(policy.weights[name] * factors.get(name, 0.0) for name in FACTOR_NAMES), 2)


def _saturate(value: float, scale: float) -> float:
    return 100.0 * (1.0 - math.exp(-max(0.0, value) / scale))


def intel_state(vt: VTReport) -> IntelState:
    if vt.error and vt.queried:
        return "request_failed"
    if not vt.queried:
        return "not_queried"
    if not vt.found:
        return "no_data"
    if vt.malicious > 0 or vt.suspicious > 0:
        return "malicious_detections"
    return "no_malicious_detections"


def behaviour_flags(incident: IncidentInput) -> dict[str, bool]:
    return {
        "high outbound volume": incident.bytes_sent >= HIGH_BYTES_SENT,
        "many failed logins": incident.failed_logins_10m >= HIGH_FAILED_LOGINS,
        "high connection count": incident.connection_count_10m >= HIGH_CONNECTION_COUNT,
        "many unique destinations": incident.unique_destinations_10m >= HIGH_UNIQUE_DESTINATIONS,
        "high outbound ratio": incident.outbound_bytes_ratio >= HIGH_OUTBOUND_RATIO,
    }


def local_signal_points(
    incident: IncidentInput, vt: VTReport, correlation: CorrelationResult
) -> tuple[float, list[str], bool]:
    """Score local endpoint telemetry (0-100) and list the signals found."""
    signals: list[str] = []
    points = 0.0
    chain = ((incident.parent_process or "").lower(), incident.process_name.lower())
    if chain in SUSPICIOUS_CHAINS:
        points += 40
        signals.append(f"suspicious process chain {chain[0]} -> {chain[1]}")
    if incident.process_name.lower() in LOLBINS:
        points += 20
        signals.append(f"{incident.process_name} is a commonly abused system binary")
    collision = incident.whitelisted_process and vt.malicious > 0
    if collision:
        points += 25
        signals.append("whitelisted process contacted an externally flagged IP")
    for label, hit in behaviour_flags(incident).items():
        if hit:
            points += 15
            signals.append(label)
    if correlation.after_hours:
        points += 15
        signals.append(f"activity at {correlation.local_event_hour:02d}:00 local time, outside working hours")
    return min(points, 100.0), signals, collision


def calculate_risk(
    incident: IncidentInput,
    vt: VTReport,
    context: InternalContext,
    correlation: CorrelationResult | None = None,
    policy: ScoringPolicy | None = None,
) -> RiskResult:
    from .correlation import correlate  # local import avoids a cycle

    policy = policy or load_policy()
    correlation = correlation or correlate(incident, vt, context)
    state = intel_state(vt)
    reasons: list[str] = []
    missing: list[str] = []

    have_report = vt.queried and vt.found and not vt.error
    if not have_report:
        missing.append("virustotal_report")
        if state == "no_data":
            reasons.append("VirusTotal has no report for this IP; missing data is not evidence of safety")
        elif vt.error:
            reasons.append(f"External enrichment unavailable: {vt.error}")

    # D - detection evidence
    weighted_detections = vt.malicious + 0.5 * vt.suspicious
    d = _saturate(weighted_detections, policy.detection_scale) if have_report else 0.0
    if vt.malicious or vt.suspicious:
        reasons.append(
            f"VirusTotal reported {vt.malicious} malicious and {vt.suspicious} suspicious verdicts"
        )
    elif have_report:
        reasons.append("VirusTotal reported no malicious verdicts (not proof that the IP is safe)")

    # P - reputation
    p = _saturate(-vt.reputation, policy.reputation_scale) if have_report and vt.reputation < 0 else 0.0
    if p:
        reasons.append(f"VirusTotal community reputation is negative ({vt.reputation})")

    # C - source confidence / corroboration
    vt_part = 0.0
    if correlation.vt_consensus is not None:
        vt_part = min(1.0, correlation.vt_consensus / policy.consensus_full_at) * 100.0
    local_part, local_signals, collision = local_signal_points(incident, vt, correlation)
    c = 0.6 * vt_part + 0.4 * local_part
    if local_signals:
        reasons.append("Local telemetry: " + "; ".join(local_signals))
    if vt_part and local_part:
        reasons.append("External intelligence and local telemetry independently point to risk")

    # T - intelligence recency
    t = 0.0
    if vt.malicious or vt.suspicious:
        if correlation.intel_age_days is None:
            missing.append("intel_timestamp")
        else:
            t = 100.0 * 0.5 ** (correlation.intel_age_days / policy.recency_half_life_days)
            reasons.append(f"Threat intelligence is {correlation.intel_age_days:.0f} day(s) old")

    # H - historical activity
    if correlation.prior_ioc_status == "approved":
        h = 100.0
        reasons.append("An analyst previously approved this IP as an IOC")
    elif correlation.prior_ioc_status == "candidate":
        h = 70.0
        reasons.append("This IP is already a candidate IOC awaiting review")
    elif correlation.prior_ioc_status == "rejected":
        h = 0.0
        reasons.append("An analyst previously rejected this IP as an IOC")
    elif correlation.previous_observations == 0:
        h = 50.0
        reasons.append("The destination is new to the internal environment")
    else:
        h = 15.0

    # L - relationship evidence
    l = 0.0
    if correlation.related_known_iocs:
        l = 80.0
        reasons.append(
            f"Shares network {correlation.vt_network} with approved IOC(s): "
            + ", ".join(correlation.related_known_iocs[:5])
        )
    threat_present = d > 0 or local_part > 0
    if threat_present and correlation.related_internal_hosts >= 2:
        spread = min(60.0, 10.0 * correlation.related_internal_hosts)
        l = max(l, spread)
        reasons.append(f"The indicator has been seen on {correlation.related_internal_hosts} internal hosts")

    factors = {k: round(v, 2) for k, v in {"D": d, "P": p, "C": c, "T": t, "H": h, "L": l}.items()}
    score = min(100.0, weighted_score(factors, policy))
    contributions = {k: round(policy.weights[k] * factors[k], 2) for k in FACTOR_NAMES}
    severity = policy.severity(score)

    asset = context.asset
    if asset.asset_criticality in {"high", "critical"}:
        reasons.append(f"Context: the internal asset has {asset.asset_criticality} criticality")

    return RiskResult(
        risk_score=score,
        severity=severity,
        whitelist_collision=collision,
        reasons=reasons or ["No significant risk signals were identified"],
        recommended_action=ACTIONS[severity],
        factors=factors,
        weights=dict(policy.weights),
        contributions=contributions,
        missing_data=missing,
        intel_state=state,
        policy_version=policy.version,
    )
