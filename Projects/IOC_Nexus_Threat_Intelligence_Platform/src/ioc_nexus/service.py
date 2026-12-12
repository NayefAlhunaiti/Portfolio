from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .correlation import correlate
from .internal_store import InternalStore
from .ioc_store import IOCStore
from .models import AnalysisResult, IncidentInput
from .risk_engine import ScoringPolicy, calculate_risk, load_policy
from .validator import classify_indicator
from .vt_client import VirusTotalClient, VTCache


class IOCNexusService:
    """Rule pipeline: validate -> enrich -> correlate -> score -> record.

    All runtime state lives under ``data_dir`` (default ``data``)."""

    def __init__(
        self,
        *,
        mock_vt: bool = False,
        data_dir: str | Path = "data",
        records_path: str | Path | None = None,
        ioc_store: IOCStore | None = None,
        policy: ScoringPolicy | None = None,
        vt_client: VirusTotalClient | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.store = InternalStore(
            assets_path=self.data_dir / "internal_assets.json",
            events_path=self.data_dir / "internal_events.json",
            observations_path=self.data_dir / "observations.db",
        )
        self.ioc_store = ioc_store or IOCStore(self.data_dir / "ioc_registry.db")
        self.vt = vt_client or VirusTotalClient(mock=mock_vt, cache=VTCache(self.data_dir / "vt_cache.db"))
        self.policy = policy or load_policy()
        self.records_path = Path(records_path) if records_path else self.data_dir / "enrichment_records.jsonl"

    def analyze(self, incident: IncidentInput, *, record_observation: bool = True) -> AnalysisResult:
        ioc = classify_indicator(incident.external_ip)
        vt_report = self.vt.lookup(ioc)
        # Context is read before this observation is stored, so history means "previous".
        context = self.store.get_context(incident.internal_ip, incident.external_ip)
        correlation = correlate(incident, vt_report, context, self.ioc_store)
        risk = calculate_risk(incident, vt_report, context, correlation, self.policy)

        result = AnalysisResult(
            incident=incident,
            ioc=ioc,
            virustotal=vt_report,
            internal_context=context,
            risk=risk,
            analyzed_at=datetime.now(timezone.utc),
            correlation=correlation,
        )
        if record_observation and ioc.globally_queryable:
            self.store.record_observation(incident)
        self._save_record(result)
        return result

    def _save_record(self, result: AnalysisResult) -> None:
        self.records_path.parent.mkdir(parents=True, exist_ok=True)
        with self.records_path.open("a", encoding="utf-8") as handle:
            handle.write(result.model_dump_json() + "\n")
