"""Rule-based MITRE ATT&CK technique mapping.

The tactic model (``ml_pipeline``) only predicts tactics, and only for Zeek flows. This
module adds techniques from explicit, readable rules over what the event shows: the
process chain, the binary that made the connection, transfer volume, failed logins, and
scan patterns across flows. Every match carries the rule name and the evidence that
triggered it.

The matches are labels for the analyst. They do not change the risk score.

Rules
* Office application starting a script host or system binary -> T1204.002 Malicious File
* PowerShell / cmd / script host with a suspicious parent or a flagged destination
  -> T1059.001 PowerShell, T1059.003 Windows Command Shell, T1059 (script hosts)
* mshta / rundll32 / regsvr32 connecting to a public IP -> T1218.005 / .011 / .010
* certutil connecting to a public IP -> T1105 Ingress Tool Transfer
* bitsadmin connecting to a public IP -> T1197 BITS Jobs, T1105 Ingress Tool Transfer
* script host or suspicious chain talking HTTP(S) to a flagged IP -> T1071.001 Web Protocols
* large, outbound-heavy transfer to a flagged IP -> T1041 Exfiltration Over C2 Channel
* many failed logins -> T1110 Brute Force
* unanswered probes to many ports or hosts within 10 minutes (Zeek flows)
  - from an internal host -> T1046 Network Service Discovery
  - from an external host, many ports on one host -> T1595 Active Scanning
  - from an external host, one port on many hosts -> T1595.001 Scanning IP Blocks
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from .attack_kb import AttackKB, load_kb
from .models import AnalysisResult, IncidentInput, TechniqueMatch
from .process_lists import LOLBINS, SUSPICIOUS_CHAINS
from .risk_engine import HIGH_BYTES_SENT, HIGH_FAILED_LOGINS, HIGH_OUTBOUND_RATIO

OFFICE_PROCESSES = frozenset({
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
    "mspub.exe", "onenote.exe", "visio.exe",
})
SCRIPT_HOSTS = frozenset({"wscript.exe", "cscript.exe"})
POWERSHELL = frozenset({"powershell.exe", "pwsh.exe"})
PROXY_BINARIES = {"mshta.exe": "T1218.005", "rundll32.exe": "T1218.011", "regsvr32.exe": "T1218.010"}
WEB_PORTS = frozenset({80, 443, 8080, 8443})

# Scan detection. A probe is a connection attempt that carried no payload and was not
# answered normally (no reply, refused, or reset).
PROBE_STATES = frozenset({"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"})
SCAN_WINDOW = timedelta(minutes=10)
MIN_SCANNED_PORTS = 5   # distinct ports probed on one host
MIN_SWEPT_HOSTS = 10    # distinct hosts probed on one port (internal source)
MIN_SWEPT_INTERNAL_HOSTS = 5  # distinct internal hosts probed on one port (external source)


@dataclass(frozen=True)
class ScanEvidence:
    technique_id: str
    rule: str
    evidence: str


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _truthy(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"t", "true", "1", "yes"}:
        return True
    if text in {"f", "false", "0", "no"}:
        return False
    return None


def internal_is_origin(incident: IncidentInput) -> bool:
    """Who opened the connection. Endpoint telemetry without a flow is outbound."""
    if incident.internal_is_origin is not None:
        return incident.internal_is_origin
    if incident.flow:
        local_orig = _truthy(incident.flow.get("local_orig"))
        if local_orig is not None:
            return local_orig
    return True


def is_probe(incident: IncidentInput) -> bool:
    flow = incident.flow or {}
    state = str(flow.get("conn_state") or "").upper()
    return (
        state in PROBE_STATES
        and _number(flow.get("orig_bytes")) == 0
        and _number(flow.get("resp_bytes")) == 0
    )


class ProbeTracker:
    """Remembers recent probe flows so a scan can be recognised across many events.

    Keep one tracker per service instance: the collector and the Windows monitor each
    reuse a single service, so the probes of one log file or one monitor run add up.
    """

    def __init__(self, window: timedelta = SCAN_WINDOW):
        self.window = window
        # (scanner, target) -> {port: last seen}
        self._ports: dict[tuple[str, str], dict[int, datetime]] = defaultdict(dict)
        # (scanner, port) -> {target: last seen}
        self._hosts: dict[tuple[str, int], dict[str, datetime]] = defaultdict(dict)

    @staticmethod
    def _prune(entries: dict, now: datetime, window: timedelta) -> None:
        for key in [k for k, seen in entries.items() if now - seen > window]:
            del entries[key]

    def observe(self, incident: IncidentInput) -> ScanEvidence | None:
        if not is_probe(incident) or incident.destination_port is None:
            return None
        outbound = internal_is_origin(incident)
        scanner, target = (
            (incident.internal_ip, incident.external_ip) if outbound
            else (incident.external_ip, incident.internal_ip)
        )
        port, now = incident.destination_port, incident.timestamp
        ports = self._ports[(scanner, target)]
        ports[port] = now
        self._prune(ports, now, self.window)
        hosts = self._hosts[(scanner, port)]
        hosts[target] = now
        self._prune(hosts, now, self.window)

        minutes = int(self.window.total_seconds() // 60)
        if outbound:
            if len(ports) >= MIN_SCANNED_PORTS:
                return ScanEvidence("T1046", "internal_port_scan",
                                    f"{scanner} probed {len(ports)} ports on {target} within {minutes} minutes "
                                    "without a normal reply")
            if len(hosts) >= MIN_SWEPT_HOSTS:
                return ScanEvidence("T1046", "internal_host_sweep",
                                    f"{scanner} probed port {port} on {len(hosts)} hosts within {minutes} minutes "
                                    "without a normal reply")
            return None
        if len(ports) >= MIN_SCANNED_PORTS:
            return ScanEvidence("T1595", "external_port_scan",
                                f"{scanner} probed {len(ports)} ports on {target} within {minutes} minutes")
        if len(hosts) >= MIN_SWEPT_INTERNAL_HOSTS:
            return ScanEvidence("T1595.001", "external_host_sweep",
                                f"{scanner} probed port {port} on {len(hosts)} internal hosts within {minutes} minutes")
        return None


def _match(kb: AttackKB, technique_id: str, rule: str, evidence: str) -> TechniqueMatch:
    technique = kb.techniques.get(technique_id)
    if technique is None:
        raise KeyError(f"ATT&CK technique {technique_id} is not in the bundled knowledge base")
    tactic_ids = list(technique.get("tactics", []))
    return TechniqueMatch(
        id=technique_id, name=technique["name"], url=technique.get("url"),
        tactic_ids=tactic_ids,
        tactic_names=[(kb.tactic(t) or {}).get("name", t) for t in tactic_ids],
        rule=rule, evidence=evidence,
    )


def match_techniques(
    analysis: AnalysisResult, scan: ScanEvidence | None = None, kb: AttackKB | None = None
) -> list[TechniqueMatch]:
    """Techniques supported by this event's evidence, one entry per technique."""
    kb = kb or load_kb()
    incident = analysis.incident
    vt = analysis.virustotal
    process = incident.process_name.lower()
    parent = (incident.parent_process or "").lower()
    outbound = internal_is_origin(incident)
    flagged = vt.malicious > 0 or vt.suspicious > 0 or vt.reputation < 0
    chain = (parent, process) in SUSPICIOUS_CHAINS
    office_parent = parent in OFFICE_PROCESSES
    dest = f"{incident.external_ip}" + (f":{incident.destination_port}" if incident.destination_port else "")
    found: list[tuple[str, str, str]] = []

    if office_parent and (process in LOLBINS or process in SCRIPT_HOSTS):
        found.append(("T1204.002", "office_spawns_interpreter",
                      f"{parent} started {process}, typical of a malicious document being opened"))

    interpreter_context = office_parent or chain or flagged
    why = f"started by {parent}" if (office_parent or chain) else "contacted a VirusTotal-flagged IP"
    if process in POWERSHELL and interpreter_context:
        found.append(("T1059.001", "powershell_suspicious_context", f"{process} {why} ({dest})"))
    if process == "cmd.exe" and interpreter_context:
        found.append(("T1059.003", "cmd_suspicious_context", f"{process} {why} ({dest})"))
    if process in SCRIPT_HOSTS and interpreter_context:
        found.append(("T1059", "script_host_suspicious_context", f"{process} {why} ({dest})"))

    if outbound:
        if process in PROXY_BINARIES:
            found.append((PROXY_BINARIES[process], "proxy_binary_network",
                          f"{process} made a network connection to public IP {dest}"))
        if process == "certutil.exe":
            found.append(("T1105", "certutil_network",
                          f"certutil.exe connected to public IP {dest}, a common way to download tools"))
        if process == "bitsadmin.exe":
            found.append(("T1197", "bitsadmin_network", f"bitsadmin.exe connected to public IP {dest}"))
            found.append(("T1105", "bitsadmin_network",
                          f"bitsadmin.exe connected to public IP {dest}, a common way to download tools"))
        if flagged and (process in LOLBINS or process in SCRIPT_HOSTS or chain) \
                and incident.destination_port in WEB_PORTS:
            found.append(("T1071.001", "flagged_web_channel",
                          f"{process} used HTTP(S) port {incident.destination_port} to VirusTotal-flagged "
                          f"{incident.external_ip}"))
        if flagged and incident.bytes_sent >= HIGH_BYTES_SENT \
                and incident.outbound_bytes_ratio >= HIGH_OUTBOUND_RATIO:
            found.append(("T1041", "large_upload_to_flagged_ip",
                          f"{incident.bytes_sent / 1_000_000:.1f} MB sent (outbound ratio "
                          f"{incident.outbound_bytes_ratio:g}) to VirusTotal-flagged {incident.external_ip}"))

    if incident.failed_logins_10m >= HIGH_FAILED_LOGINS:
        found.append(("T1110", "many_failed_logins",
                      f"{incident.failed_logins_10m} failed logins in 10 minutes"))

    if scan is not None:
        found.append((scan.technique_id, scan.rule, scan.evidence))

    matches: dict[str, TechniqueMatch] = {}
    for technique_id, rule, evidence in found:
        if technique_id not in matches:
            matches[technique_id] = _match(kb, technique_id, rule, evidence)
    return list(matches.values())
