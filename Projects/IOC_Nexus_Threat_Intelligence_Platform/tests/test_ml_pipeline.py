import json
from pathlib import Path

import pytest

from ioc_nexus.attack_dataset import prepare
from ioc_nexus.attack_kb import load_kb
from ioc_nexus.ml_pipeline import train_models
from ioc_nexus.ml_score import load_bundle, score_flow

from uwf_fixture import write_fixture

SCAN = {
    "id.resp_p": 445, "proto": "tcp", "duration": 0.0001, "orig_bytes": 0, "resp_bytes": 0,
    "conn_state": "S0", "history": "S", "orig_pkts": 1, "orig_ip_bytes": 44, "resp_pkts": 0,
    "resp_ip_bytes": 0, "missed_bytes": 0, "local_orig": False, "local_resp": False,
}


def test_attack_kb_is_current_and_maps_legacy_names():
    kb = load_kb()
    assert kb.version and float(kb.version) >= 17
    assert kb.tactic_id("Reconnaissance") == "TA0043"
    assert kb.tactic_id("Defense Evasion") == "TA0005"  # renamed "Stealth" in newer ATT&CK
    assert kb.tactic_id("none") is None
    assert kb.describe("TA0010")["name"] == "Exfiltration"
    assert len(kb.techniques) > 500


@pytest.fixture()
def prepared(tmp_path: Path):
    raw = tmp_path / "raw" / "UWF-ZeekData22" / "csv"
    write_fixture(raw / "part-00000.csv")
    output = tmp_path / "prepared.csv.gz"
    summary = prepare(tmp_path / "raw", output, max_per_class=250)
    return output, summary


def test_prepare_deduplicates_maps_and_caps(prepared):
    output, summary = prepared
    import pandas as pd
    frame = pd.read_csv(output)
    assert frame["uid"].is_unique
    assert set(frame["label"]) == {"benign", "TA0043", "TA0007", "TA0006", "TA0005"}
    assert summary["unknown_labels_dropped"] == {"Bogus Tactic": 3}
    assert summary["classes"]["benign"]["unique_rows_kept"] == 250  # capped
    assert "src_ip" not in frame.columns  # IPs are not carried into training data


def test_training_drops_rare_tactics_and_scores_flows(prepared, tmp_path: Path):
    output, _ = prepared
    metrics = train_models(output, tmp_path / "ml", min_class_rows=50)
    labels = {c["label"] for c in metrics["classes"]}
    assert labels == {"benign", "TA0043", "TA0007"}
    assert set(metrics["dropped_classes"]) == {"TA0006", "TA0005"}
    assert metrics["test"]["attack_detection"]["recall"] > 0.8
    saved = json.loads((tmp_path / "ml" / "metrics.json").read_text())
    assert saved["split"]["method"].startswith("StratifiedGroupKFold")

    result = score_flow(tmp_path / "ml" / "model_bundle.joblib", SCAN)
    assert result["tactic_id"] == "TA0043"
    assert result["tactic_name"] == "Reconnaissance"
    assert result["tactic_url"].startswith("https://attack.mitre.org/tactics/TA0043")
    assert load_bundle(tmp_path / "ml" / "model_bundle.joblib") is load_bundle(tmp_path / "ml" / "model_bundle.joblib")
