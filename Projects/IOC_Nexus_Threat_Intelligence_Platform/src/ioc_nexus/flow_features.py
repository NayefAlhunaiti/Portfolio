"""Network-flow features shared by dataset preparation, training and scoring.

The ATT&CK tactic model is trained on Zeek ``conn.log`` records (UWF-ZeekData).
Only behaviour of the connection is used. IP addresses, source ports, timestamps
and connection IDs are deliberately excluded: in a cyber-range dataset the attacker
machines have fixed addresses, and a model that sees them learns "who" instead of
"what the traffic looks like".
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping

import numpy as np
import pandas as pd

# Raw Zeek conn fields the model reads (UWF column names).
RAW_FLOW_FIELDS = [
    "protocol", "service", "conn_state", "history", "dest_port",
    "duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
    "orig_ip_bytes", "resp_ip_bytes", "missed_bytes", "local_orig", "local_resp",
]

# Zeek's native field names -> UWF column names.
ZEEK_ALIASES = {
    "proto": "protocol",
    "id.resp_p": "dest_port",
    "id.orig_p": "src_port",
    "id.orig_h": "src_ip",
    "id.resp_h": "dest_ip",
}

CATEGORICAL_FEATURES = ["protocol", "service", "conn_state", "history", "port_class", "dest_port_cat"]
NUMERIC_FEATURES = [
    "log_duration", "log_orig_bytes", "log_resp_bytes", "log_orig_pkts", "log_resp_pkts",
    "log_orig_ip_bytes", "log_resp_ip_bytes", "log_missed_bytes",
    "log_bytes_ratio", "orig_bytes_per_pkt", "resp_bytes_per_pkt",
]
BOOLEAN_FEATURES = ["local_orig", "local_resp", "zero_response"]
MODEL_FEATURES = CATEGORICAL_FEATURES + NUMERIC_FEATURES + BOOLEAN_FEATURES

# Fields that must be present for a record to count as a flow record.
REQUIRED_FOR_FLOW = ("conn_state", "duration")


def _bool(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) and not (isinstance(value, float) and math.isnan(value)):
        return int(value != 0)
    return int(str(value).strip().lower() in {"true", "t", "1", "yes"})


def _port_class(port: float) -> str:
    if port is None or (isinstance(port, float) and math.isnan(port)):
        return "unknown"
    port = int(port)
    if port < 1024:
        return "well_known"
    if port < 49152:
        return "registered"
    return "dynamic"


def extract_flow(record: Mapping[str, Any]) -> dict[str, Any] | None:
    """Pull the raw flow fields out of a log record (UWF CSV or Zeek JSON)."""
    data = {ZEEK_ALIASES.get(k, k): v for k, v in record.items()}
    if not all(data.get(name) not in (None, "") for name in REQUIRED_FOR_FLOW):
        return None
    return {name: data.get(name) for name in RAW_FLOW_FIELDS}


def to_frame(rows: Iterable[Mapping[str, Any]] | pd.DataFrame) -> pd.DataFrame:
    """Turn raw flow fields into the model's feature frame."""
    raw = rows.copy() if isinstance(rows, pd.DataFrame) else pd.DataFrame(list(rows))
    raw = raw.rename(columns=ZEEK_ALIASES)
    for name in RAW_FLOW_FIELDS:
        if name not in raw:
            raw[name] = np.nan
    out = pd.DataFrame(index=raw.index)

    def text(column: str) -> pd.Series:
        return raw[column].fillna("-").astype(str).str.strip().str.lower().replace({"": "-", "nan": "-", "none": "-"})

    out["protocol"] = text("protocol")
    out["service"] = text("service")
    out["conn_state"] = text("conn_state")
    out["history"] = text("history").str.slice(0, 12)
    port = pd.to_numeric(raw["dest_port"], errors="coerce")
    out["port_class"] = port.map(_port_class)
    out["dest_port_cat"] = port.fillna(-1).astype(int).astype(str)

    numbers = {
        name: pd.to_numeric(raw[name], errors="coerce").fillna(0).clip(lower=0)
        for name in ("duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
                     "orig_ip_bytes", "resp_ip_bytes", "missed_bytes")
    }
    for name, series in numbers.items():
        out[f"log_{name}"] = np.log1p(series)
    out["log_bytes_ratio"] = np.log1p(numbers["orig_bytes"]) - np.log1p(numbers["resp_bytes"])
    out["orig_bytes_per_pkt"] = numbers["orig_ip_bytes"] / numbers["orig_pkts"].where(numbers["orig_pkts"] > 0, 1)
    out["resp_bytes_per_pkt"] = numbers["resp_ip_bytes"] / numbers["resp_pkts"].where(numbers["resp_pkts"] > 0, 1)
    out["local_orig"] = raw["local_orig"].map(_bool)
    out["local_resp"] = raw["local_resp"].map(_bool)
    out["zero_response"] = ((numbers["resp_pkts"] == 0) & (numbers["resp_bytes"] == 0)).astype(int)
    return out[MODEL_FEATURES]
