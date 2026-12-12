"""Intelligence correlation (technical overview, section 6).

Enrichment says what one provider knows about an IP. Correlation relates that to
everything else the platform knows:

* Source correlation        engine consensus inside VirusTotal and agreement with
                            local endpoint telemetry. Only one external provider is
                            integrated, so VirusTotal counts as one source; its engines
                            are not treated as independent confirmations.
* Historical correlation    earlier observations of the IP and earlier analyst
                            decisions about it.
* Temporal correlation      age of the intelligence and the local time of the event.
* Relationship correlation  approved IOCs in the same network block, and how many
                            internal hosts and users contacted the IP.
"""
from __future__ import annotations

import time
from typing import TYPE_CHECKING

from .models import CorrelationResult, IncidentInput, InternalContext, VTReport
from .timeutil import is_after_hours, local_hour

if TYPE_CHECKING:
    from .ioc_store import IOCStore


def correlate(
    incident: IncidentInput,
    vt: VTReport,
    context: InternalContext,
    ioc_store: "IOCStore | None" = None,
    *,
    now: float | None = None,
) -> CorrelationResult:
    from .risk_engine import local_signal_points

    notes: list[str] = []
    sources = ["local_telemetry", "internal_history"]

    # Source correlation
    engines_total = vt.malicious + vt.suspicious + vt.harmless + vt.undetected
    engines_flagging = vt.malicious + vt.suspicious
    consensus = None
    if vt.queried and vt.found and not vt.error:
        sources.append(vt.source)
        if engines_total:
            consensus = round(engines_flagging / engines_total, 4)
        notes.append(
            "VirusTotal aggregates many engines, but its verdicts are counted as one "
            "provider; repeated reports are not independent confirmations."
        )

    # Temporal correlation
    age_days = None
    if vt.last_analysis_date:
        reference = now if now is not None else time.time()
        age_days = round(max(0.0, (reference - float(vt.last_analysis_date)) / 86400.0), 2)
    asset = context.asset
    hour = local_hour(incident.timestamp, asset.timezone)
    after_hours = is_after_hours(incident.timestamp, asset.expected_work_hours, asset.timezone)

    # Historical and relationship correlation against analyst decisions
    prior_status = None
    vt_network = (vt.raw_summary or {}).get("network")
    related: list[str] = []
    if ioc_store is not None:
        sources.append("ioc_registry")
        prior_status = ioc_store.status_for(incident.external_ip)
        if vt_network:
            related = [
                value for value in ioc_store.approved_in_network(vt_network)
                if value != incident.external_ip
            ]

    result = CorrelationResult(
        sources_consulted=sources,
        vt_engines_total=engines_total,
        vt_engines_flagging=engines_flagging,
        vt_consensus=consensus,
        previous_observations=context.previous_contacts,
        first_seen=context.first_seen,
        last_seen=context.last_seen,
        prior_ioc_status=prior_status,
        intel_age_days=age_days,
        local_event_hour=hour,
        after_hours=after_hours,
        related_internal_hosts=context.affected_internal_hosts,
        related_internal_users=context.affected_internal_users,
        vt_network=vt_network,
        related_known_iocs=related,
        notes=notes,
    )
    _, signals, _ = local_signal_points(incident, vt, result)
    result.local_signals = signals
    if incident.unmeasured_fields:
        result.notes.append(
            "Not measured by this telemetry source: " + ", ".join(incident.unmeasured_fields)
        )
    return result
