"""Small UWF-ZeekData-format fixture for tests (test data only, not training data).

Rows follow the real UWF CSV schema and label column, including duplicated uids,
"none" for benign traffic and the legacy "Defense Evasion" tactic name.
"""
from __future__ import annotations

import csv
import random
from pathlib import Path

COLUMNS = [
    "resp_pkts", "service", "orig_ip_bytes", "local_resp", "missed_bytes", "protocol", "duration",
    "conn_state", "dest_ip", "orig_pkts", "community_id", "resp_ip_bytes", "dest_port", "orig_bytes",
    "local_orig", "datetime", "history", "resp_bytes", "uid", "src_port", "ts", "src_ip", "label_tactic",
]


def _row(rng, i, label, *, protocol, service, state, history, port, duration, ob, rb, op, rp, src, dst):
    ts = 1644465509.0 + i
    return {
        "resp_pkts": rp, "service": service, "orig_ip_bytes": ob + 40 * op, "local_resp": "false",
        "missed_bytes": 0, "protocol": protocol, "duration": duration, "conn_state": state,
        "dest_ip": dst, "orig_pkts": op, "community_id": f"1:{src}-{dst}-{port}-{i % 7}",
        "resp_ip_bytes": rb + 40 * rp, "dest_port": port, "orig_bytes": ob, "local_orig": "false",
        "datetime": "2022-02-10T03:58:29.979Z", "history": history, "resp_bytes": rb,
        "uid": f"C{label[:3]}{i:06d}", "src_port": rng.randint(1024, 65535), "ts": ts, "src_ip": src,
        "label_tactic": label,
    }


def write_fixture(path: Path, seed: int = 7, scale: int = 1) -> Path:
    rng = random.Random(seed)
    rows = []
    i = 0
    for _ in range(400 * scale):  # benign: DNS and HTTPS
        i += 1
        if rng.random() < 0.5:
            rows.append(_row(rng, i, "none", protocol="udp", service="dns", state="SF", history="Dd", port=53,
                             duration=rng.uniform(0.001, 0.05), ob=rng.randint(30, 80), rb=rng.randint(60, 300),
                             op=1, rp=1, src=f"143.88.2.{rng.randint(2, 200)}", dst="143.88.5.1"))
        else:
            rows.append(_row(rng, i, "none", protocol="tcp", service="ssl", state="SF", history="ShADadFf", port=443,
                             duration=rng.uniform(1, 60), ob=rng.randint(500, 5000), rb=rng.randint(5000, 200000),
                             op=rng.randint(8, 40), rp=rng.randint(10, 160), src=f"143.88.2.{rng.randint(2, 200)}",
                             dst=f"52.1.{rng.randint(0, 255)}.{rng.randint(1, 254)}"))
    for _ in range(300 * scale):  # Reconnaissance: unanswered or rejected probes over many ports
        i += 1
        state = rng.choice(["S0", "REJ"])
        rows.append(_row(rng, i, "Reconnaissance", protocol="tcp", service="-", state=state,
                         history="S" if state == "S0" else "Sr", port=rng.randint(1, 10000),
                         duration=rng.uniform(0, 0.001), ob=0, rb=0, op=1, rp=0 if state == "S0" else 1,
                         src="143.88.11.13", dst=f"143.88.5.{rng.randint(2, 60)}"))
    for _ in range(150 * scale):  # Discovery: short SMB / LDAP / RPC exchanges
        i += 1
        port = rng.choice([445, 389, 135, 139])
        rows.append(_row(rng, i, "Discovery", protocol="tcp", service=rng.choice(["smb", "ldap", "dce_rpc", "-"]),
                         state=rng.choice(["RSTO", "SF", "RSTR"]), history="ShADadR", port=port,
                         duration=rng.uniform(0.01, 0.6), ob=rng.randint(200, 1500), rb=rng.randint(150, 2500),
                         op=rng.randint(4, 12), rp=rng.randint(3, 10), src="143.88.11.13",
                         dst=f"143.88.5.{rng.randint(2, 60)}"))
    for _ in range(30):  # Credential Access: too few rows to train on
        i += 1
        rows.append(_row(rng, i, "Credential Access", protocol="tcp", service="ssh", state="SF", history="ShAdDaFf",
                         port=22, duration=rng.uniform(1, 4), ob=rng.randint(1000, 2500), rb=rng.randint(1500, 3000),
                         op=rng.randint(12, 25), rp=rng.randint(10, 20), src="143.88.11.13", dst="143.88.5.20"))
    for _ in range(5):  # legacy tactic name
        i += 1
        rows.append(_row(rng, i, "Defense Evasion", protocol="tcp", service="-", state="SF", history="ShADadFf",
                         port=4444, duration=2.0, ob=900, rb=900, op=9, rp=9, src="143.88.11.13", dst="143.88.5.21"))
    for _ in range(3):  # label that does not exist in ATT&CK
        i += 1
        rows.append(_row(rng, i, "Bogus Tactic", protocol="tcp", service="-", state="SF", history="S",
                         port=1, duration=0, ob=0, rb=0, op=1, rp=0, src="1.1.1.1", dst="2.2.2.2"))
    duplicates = [dict(r) for r in rng.sample(rows, 60)]  # UWF repeats records with the same uid
    rows += duplicates
    rng.shuffle(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return path
