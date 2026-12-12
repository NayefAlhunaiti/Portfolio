"""MITRE ATT&CK Enterprise knowledge base (tactics and techniques).

IOC Nexus ships a compact extract of the official ATT&CK STIX bundle in
``data/mitre_attack/enterprise_attack_min.json``. Rebuild it from a newer release with:

    python -m ioc_nexus.attack_kb build --stix path/to/enterprise-attack.json

The STIX bundle is published by MITRE at
https://github.com/mitre-attack/attack-stix-data (enterprise-attack/enterprise-attack.json).
"""
from __future__ import annotations

import argparse
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

DEFAULT_KB_PATH = Path(__file__).resolve().parent / "data" / "enterprise_attack_min.json"

# Tactic names used by older ATT&CK versions (and by datasets labelled with them).
LEGACY_TACTIC_NAMES = {
    "defense evasion": "TA0005",  # renamed "Stealth" in ATT&CK v19+
}

# How far along the attack lifecycle a tactic is, as a 0-100 severity anchor.
# Used by the hybrid decision: early-stage activity (reconnaissance) matters less
# than late-stage activity (exfiltration, impact). This is a documented policy
# choice, not something ATT&CK itself defines.
TACTIC_SEVERITY = {
    "benign": 0,
    "TA0043": 30,  # Reconnaissance
    "TA0042": 35,  # Resource Development
    "TA0007": 40,  # Discovery
    "TA0001": 65,  # Initial Access
    "TA0002": 65,  # Execution
    "TA0003": 65,  # Persistence
    "TA0005": 65,  # Stealth (formerly Defense Evasion)
    "TA0112": 70,  # Defense Impairment
    "TA0004": 70,  # Privilege Escalation
    "TA0009": 70,  # Collection
    "TA0006": 75,  # Credential Access
    "TA0008": 80,  # Lateral Movement
    "TA0011": 80,  # Command and Control
    "TA0010": 90,  # Exfiltration
    "TA0040": 95,  # Impact
}


def _key(text: str) -> str:
    return re.sub(r"[\s_\-]+", " ", str(text).strip().lower())


def _external_id(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def build_from_stix(stix_path: str | Path) -> dict[str, Any]:
    bundle = json.loads(Path(stix_path).read_text(encoding="utf-8"))
    objects = bundle["objects"]
    active = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    collection = next((o for o in objects if o["type"] == "x-mitre-collection"), {})
    tactics = []
    for obj in active:
        if obj["type"] != "x-mitre-tactic":
            continue
        tid, url = _external_id(obj)
        tactics.append({
            "id": tid, "name": obj["name"], "shortname": obj["x_mitre_shortname"], "url": url,
            "description": obj.get("description", "").split("\n")[0][:400],
        })
    shortname_to_id = {t["shortname"]: t["id"] for t in tactics}
    techniques = []
    for obj in active:
        if obj["type"] != "attack-pattern":
            continue
        tid, url = _external_id(obj)
        phases = [
            shortname_to_id[p["phase_name"]] for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name") in shortname_to_id
        ]
        techniques.append({"id": tid, "name": obj["name"], "tactics": phases, "url": url})
    return {
        "source": "MITRE ATT&CK Enterprise (STIX 2.1, mitre-attack/attack-stix-data)",
        "attack_version": collection.get("x_mitre_version"),
        "modified": collection.get("modified"),
        "tactics": sorted(tactics, key=lambda t: t["id"]),
        "techniques": sorted(techniques, key=lambda t: t["id"]),
    }


class AttackKB:
    def __init__(self, data: dict[str, Any]):
        self.version = data.get("attack_version")
        self.tactics = {t["id"]: t for t in data["tactics"]}
        self.techniques = {t["id"]: t for t in data["techniques"]}
        self._lookup: dict[str, str] = dict(LEGACY_TACTIC_NAMES)
        for t in data["tactics"]:
            for alias in (t["id"], t["name"], t["shortname"]):
                self._lookup[_key(alias)] = t["id"]

    def tactic_id(self, label: Any) -> str | None:
        """Resolve a tactic name, short name, legacy name or ID. Benign labels give None."""
        if label is None:
            return None
        text = _key(label)
        if text in {"", "none", "benign", "nan", "normal", "-"}:
            return None
        return self._lookup.get(text)

    def tactic(self, tactic_id: str | None) -> dict[str, Any] | None:
        return self.tactics.get(tactic_id) if tactic_id else None

    def describe(self, label: Any) -> dict[str, Any]:
        """Display information for a model label (a tactic ID or "benign")."""
        tid = self.tactic_id(label)
        tactic = self.tactic(tid)
        if not tactic:
            return {"id": None, "name": "Benign", "url": None, "severity_anchor": 0}
        return {
            "id": tactic["id"], "name": tactic["name"], "url": tactic["url"],
            "severity_anchor": TACTIC_SEVERITY.get(tactic["id"], 50),
        }


@lru_cache(maxsize=4)
def load_kb(path: str | Path = DEFAULT_KB_PATH) -> AttackKB:
    return AttackKB(json.loads(Path(path).read_text(encoding="utf-8")))


def main() -> None:
    parser = argparse.ArgumentParser(description="MITRE ATT&CK knowledge base utilities.")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="Rebuild the bundled extract from an ATT&CK STIX bundle.")
    build.add_argument("--stix", required=True)
    build.add_argument("--output", default=str(DEFAULT_KB_PATH))
    sub.add_parser("tactics", help="List the tactics in the bundled extract.")
    args = parser.parse_args()
    if args.command == "build":
        data = build_from_stix(args.stix)
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(json.dumps(data, indent=1), encoding="utf-8")
        print(f"ATT&CK v{data['attack_version']}: {len(data['tactics'])} tactics, {len(data['techniques'])} techniques")
    else:
        kb = load_kb()
        print(f"ATT&CK v{kb.version}")
        for t in kb.tactics.values():
            print(f"{t['id']}  {t['name']}")


if __name__ == "__main__":
    main()
