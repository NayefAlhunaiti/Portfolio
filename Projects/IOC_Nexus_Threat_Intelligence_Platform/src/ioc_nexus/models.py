from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from .timeutil import as_utc

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator


Severity = Literal["low", "medium", "high", "critical"]
# What the external intelligence lookup actually produced. These states mean
# different things and must never be collapsed into "clean".
IntelState = Literal[
    "malicious_detections",     # provider answered and at least one engine flagged it
    "no_malicious_detections",  # provider answered, nothing flagged (not proof of safety)
    "no_data",                  # provider has no report for this indicator
    "request_failed",           # timeout, HTTP error, rate limit
    "not_queried",              # not eligible or not configured
]
# Attack labels are "benign" or a MITRE ATT&CK tactic ID such as "TA0043".
AttackLabel = str


class IncidentInput(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    internal_ip: str
    external_ip: str = Field(
        validation_alias=AliasChoices("external_ip", "external_indicator")
    )
    process_name: str = Field(min_length=1)
    parent_process: str | None = None
    username: str | None = None
    timestamp: datetime
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    bytes_sent: int = Field(default=0, ge=0)
    whitelisted_process: bool = False
    known_business_service: bool = False
    failed_logins_10m: int = Field(default=0, ge=0)
    connection_count_10m: int = Field(default=1, ge=0)
    unique_destinations_10m: int = Field(default=1, ge=0)
    outbound_bytes_ratio: float = Field(default=1.0, ge=0)
    # Provenance: where this observation came from (sysmon, windows_connections,
    # log file name, api, cli ...) and which behaviour fields were not measured.
    observation_source: str = "manual"
    unmeasured_fields: list[str] = []
    # True when the internal host opened the connection, False when the external
    # side did, None when the source does not say (endpoint telemetry is outbound).
    internal_is_origin: bool | None = None
    # Zeek conn fields (protocol, service, conn_state, duration, bytes, packets ...)
    # when the source provides them. The ATT&CK tactic model needs these.
    flow: dict[str, Any] | None = None

    @field_validator("timestamp")
    @classmethod
    def timestamp_to_utc(cls, value: datetime) -> datetime:
        return as_utc(value)

    @field_validator("process_name", "parent_process")
    @classmethod
    def normalize_process_name(cls, value: str | None) -> str | None:
        return value.lower().strip() if value else value


class IOCClassification(BaseModel):
    indicator: str
    indicator_type: Literal["ip", "unknown"]
    globally_queryable: bool
    reason: str


class VTReport(BaseModel):
    queried: bool
    source: str = "virustotal"
    indicator_type: str = "ip"
    indicator: str
    found: bool = False
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    categories: list[str] = []
    last_analysis_date: int | None = None
    cached: bool = False
    error: str | None = None
    raw_summary: dict[str, Any] = {}
    looked_up_at: datetime | None = None


class InternalAsset(BaseModel):
    ip: str
    hostname: str = "unknown"
    department: str = "unknown"
    asset_criticality: Severity = "medium"
    owner: str = "unknown"
    operating_system: str = "unknown"
    expected_work_hours: dict[str, int] = {"start": 7, "end": 18}
    timezone: str | None = None


class InternalContext(BaseModel):
    asset: InternalAsset
    previous_contacts: int = 0
    affected_internal_hosts: int = 0
    affected_internal_users: int = 0
    first_seen_in_company: bool = True
    total_historical_bytes_sent: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class CorrelationResult(BaseModel):
    """Evidence gathered by comparing the indicator against other sources and history."""

    # Source correlation
    sources_consulted: list[str] = []
    vt_engines_total: int = 0
    vt_engines_flagging: int = 0
    vt_consensus: float | None = None
    local_signals: list[str] = []
    # Historical correlation
    previous_observations: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    prior_ioc_status: Literal["approved", "candidate", "rejected"] | None = None
    # Temporal correlation
    intel_age_days: float | None = None
    local_event_hour: int | None = None
    after_hours: bool = False
    # Relationship correlation
    related_internal_hosts: int = 0
    related_internal_users: int = 0
    vt_network: str | None = None
    related_known_iocs: list[str] = []
    notes: list[str] = []


class RiskResult(BaseModel):
    risk_score: float = Field(ge=0, le=100)
    severity: Severity
    whitelist_collision: bool
    reasons: list[str]
    recommended_action: str
    # Explainability: the normalized factor values (0-100), their weights,
    # each factor's contribution to the score, and what data was missing.
    factors: dict[str, float] = {}
    weights: dict[str, float] = {}
    contributions: dict[str, float] = {}
    missing_data: list[str] = []
    intel_state: IntelState = "not_queried"
    policy_version: str = ""


class AnalysisResult(BaseModel):
    incident: IncidentInput
    ioc: IOCClassification
    virustotal: VTReport
    internal_context: InternalContext
    risk: RiskResult
    analyzed_at: datetime
    correlation: CorrelationResult | None = None


class MLAttackPrediction(BaseModel):
    """Prediction of the ATT&CK tactic model trained on UWF-ZeekData flows."""

    status: Literal["available", "unavailable"]
    predicted_attack: AttackLabel | None = None  # "benign" or a tactic ID
    tactic_id: str | None = None
    tactic_name: str | None = None
    tactic_url: str | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    detection_confidence: float | None = Field(default=None, ge=0, le=1)
    probabilities: dict[str, float] = {}
    tactic_names: dict[str, str] = {}
    selected_model: str | None = None
    attack_version: str | None = None
    trained_at: str | None = None
    model_path: str
    error: str | None = None
    warning: str = (
        "Trained on the UWF-ZeekData cyber range (MITRE ATT&CK labelled). "
        "Decision support only; analyst review is required."
    )


class HybridDecision(BaseModel):
    combined_risk_score: float = Field(ge=0, le=100)
    final_severity: Severity
    rule_ml_agreement: bool | None
    requires_human_review: bool = True
    reasons: list[str]
    recommended_action: str


class TechniqueRef(BaseModel):
    """An ATT&CK technique as stored on a candidate IOC."""

    id: str
    name: str
    url: str | None = None


class TechniqueMatch(TechniqueRef):
    """An ATT&CK technique matched by an explicit rule (see ``technique_rules``)."""

    tactic_ids: list[str] = []
    tactic_names: list[str] = []
    rule: str
    evidence: str


class CandidateIOC(BaseModel):
    ioc_id: str
    ioc_type: Literal["ipv4", "ipv6"]
    value: str
    status: Literal["candidate", "approved", "rejected"] = "candidate"
    source: str = "hybrid_rule_ml"
    attack_type: AttackLabel  # ATT&CK tactic ID, or "unclassified"
    attack_name: str | None = None
    attack_confidence: float = Field(ge=0, le=1)
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int = 1
    internal_hosts: list[str]
    evidence: list[str]
    vt_malicious: int = 0
    vt_suspicious: int = 0
    analyst_approval_required: bool = True
    analyst: str | None = None
    analyst_notes: str | None = None
    techniques: list[TechniqueRef] = []


class IOCDecisionInput(BaseModel):
    decision: Literal["approved", "rejected"]
    analyst: str = Field(min_length=1)
    notes: str = Field(default="", max_length=2000)


class SmartAnalysisResult(BaseModel):
    analysis: AnalysisResult
    attack_prediction: MLAttackPrediction
    hybrid_decision: HybridDecision
    candidate_ioc: CandidateIOC | None = None
    # Rule-based ATT&CK techniques. Labels for the analyst; they do not change the score.
    techniques: list[TechniqueMatch] = []
