from __future__ import annotations

import ipaddress
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .models import CandidateIOC, IOCDecisionInput, TechniqueRef

COLUMNS = (
    "ioc_id", "ioc_type", "value", "status", "source", "attack_type", "attack_confidence",
    "severity", "first_seen", "last_seen", "occurrence_count", "internal_hosts", "evidence",
    "vt_malicious", "vt_suspicious", "analyst_approval_required", "analyst", "analyst_notes",
    "network", "attack_name", "techniques",
)


def _technique_refs(techniques) -> list[dict]:
    refs = []
    for t in techniques or []:
        data = t if isinstance(t, dict) else t.model_dump(mode="json")
        refs.append(TechniqueRef(id=data["id"], name=data["name"], url=data.get("url")).model_dump(mode="json"))
    return refs


def _merge_techniques(existing: list[dict], new: list[dict]) -> list[dict]:
    merged = {t["id"]: t for t in existing}
    for t in new:
        merged.setdefault(t["id"], t)
    return sorted(merged.values(), key=lambda t: t["id"])


class IOCStore:
    def __init__(self, path: str | Path = "data/ioc_registry.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init(self) -> None:
        with self._connect() as c:
            c.execute(
                """CREATE TABLE IF NOT EXISTS candidate_iocs (
                    ioc_id TEXT PRIMARY KEY, ioc_type TEXT NOT NULL, value TEXT NOT NULL,
                    status TEXT NOT NULL, source TEXT NOT NULL, attack_type TEXT NOT NULL,
                    attack_confidence REAL NOT NULL, severity TEXT NOT NULL,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL, internal_hosts TEXT NOT NULL,
                    evidence TEXT NOT NULL, vt_malicious INTEGER NOT NULL,
                    vt_suspicious INTEGER NOT NULL, analyst_approval_required INTEGER NOT NULL,
                    analyst TEXT, analyst_notes TEXT, network TEXT, attack_name TEXT,
                    techniques TEXT
                )"""
            )
            # Migrate registries created before these columns existed.
            existing = {row["name"] for row in c.execute("PRAGMA table_info(candidate_iocs)")}
            for column in ("network", "attack_name", "techniques"):
                if column not in existing:
                    c.execute(f"ALTER TABLE candidate_iocs ADD COLUMN {column} TEXT")
            c.execute("CREATE INDEX IF NOT EXISTS idx_ioc_value ON candidate_iocs(value, status)")

    @staticmethod
    def _row(row: sqlite3.Row) -> CandidateIOC:
        return CandidateIOC(
            ioc_id=row["ioc_id"], ioc_type=row["ioc_type"], value=row["value"],
            status=row["status"], source=row["source"], attack_type=row["attack_type"],
            attack_name=row["attack_name"],
            attack_confidence=row["attack_confidence"], severity=row["severity"],
            first_seen=datetime.fromisoformat(row["first_seen"]),
            last_seen=datetime.fromisoformat(row["last_seen"]),
            occurrence_count=row["occurrence_count"],
            internal_hosts=json.loads(row["internal_hosts"]),
            evidence=json.loads(row["evidence"]),
            vt_malicious=row["vt_malicious"], vt_suspicious=row["vt_suspicious"],
            analyst_approval_required=bool(row["analyst_approval_required"]),
            analyst=row["analyst"], analyst_notes=row["analyst_notes"],
            techniques=json.loads(row["techniques"] or "[]"),
        )

    def create_or_update(
        self, *, value, attack_type, attack_confidence, severity, internal_host, evidence,
        vt_malicious, vt_suspicious, source: str = "hybrid_rule_ml", network: str | None = None,
        attack_name: str | None = None, techniques=(),
    ) -> CandidateIOC:
        ip = ipaddress.ip_address(value)
        technique_refs = _technique_refs(techniques)
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as c:
            row = c.execute(
                "SELECT * FROM candidate_iocs WHERE value=? AND attack_type=? AND status='candidate' "
                "ORDER BY last_seen DESC LIMIT 1",
                (value, attack_type),
            ).fetchone()
            if row:
                hosts = sorted(set(json.loads(row["internal_hosts"]) + [internal_host]))
                merged = list(dict.fromkeys(json.loads(row["evidence"]) + list(evidence)))
                merged_techniques = _merge_techniques(json.loads(row["techniques"] or "[]"), technique_refs)
                c.execute(
                    "UPDATE candidate_iocs SET last_seen=?, occurrence_count=?, internal_hosts=?, "
                    "evidence=?, attack_confidence=?, severity=?, vt_malicious=?, vt_suspicious=?, "
                    "network=COALESCE(?, network), attack_name=COALESCE(?, attack_name), techniques=? "
                    "WHERE ioc_id=?",
                    (
                        now, row["occurrence_count"] + 1, json.dumps(hosts), json.dumps(merged),
                        max(row["attack_confidence"], attack_confidence), severity,
                        max(row["vt_malicious"], vt_malicious), max(row["vt_suspicious"], vt_suspicious),
                        network, attack_name, json.dumps(merged_techniques), row["ioc_id"],
                    ),
                )
                ioc_id = row["ioc_id"]
            else:
                ioc_id = str(uuid.uuid4())
                c.execute(
                    f"INSERT INTO candidate_iocs ({', '.join(COLUMNS)}) "
                    f"VALUES ({', '.join('?' * len(COLUMNS))})",
                    (
                        ioc_id, "ipv4" if ip.version == 4 else "ipv6", value, "candidate", source,
                        attack_type, attack_confidence, severity, now, now, 1,
                        json.dumps([internal_host]), json.dumps(list(evidence)),
                        vt_malicious, vt_suspicious, 1, None, None, network, attack_name,
                        json.dumps(_merge_techniques([], technique_refs)),
                    ),
                )
            return self._row(c.execute("SELECT * FROM candidate_iocs WHERE ioc_id=?", (ioc_id,)).fetchone())

    def list(self, status: str = "candidate", limit: int = 100) -> list[CandidateIOC]:
        with self._connect() as c:
            rows = c.execute(
                "SELECT * FROM candidate_iocs WHERE status=? ORDER BY last_seen DESC LIMIT ?",
                (status, max(1, min(limit, 500))),
            ).fetchall()
        return [self._row(r) for r in rows]

    def status_for(self, value: str) -> str | None:
        """Strongest analyst status recorded for an IP: approved > candidate > rejected."""
        with self._connect() as c:
            statuses = {r["status"] for r in c.execute("SELECT status FROM candidate_iocs WHERE value=?", (value,))}
        for status in ("approved", "candidate", "rejected"):
            if status in statuses:
                return status
        return None

    def approved_in_network(self, network: str) -> list[str]:
        with self._connect() as c:
            rows = c.execute(
                "SELECT DISTINCT value FROM candidate_iocs WHERE status='approved' AND network=?",
                (network,),
            ).fetchall()
        return [r["value"] for r in rows]

    def decide(self, ioc_id: str, decision: IOCDecisionInput) -> CandidateIOC:
        with self._connect() as c:
            c.execute(
                "UPDATE candidate_iocs SET status=?, analyst_approval_required=0, analyst=?, "
                "analyst_notes=? WHERE ioc_id=?",
                (decision.decision, decision.analyst, decision.notes, ioc_id),
            )
            row = c.execute("SELECT * FROM candidate_iocs WHERE ioc_id=?", (ioc_id,)).fetchone()
        if not row:
            raise KeyError(f"IOC not found: {ioc_id}")
        return self._row(row)
