"""Score a network flow with the trained ATT&CK tactic model.

    python -m ioc_nexus.ml_score --input examples/zeek_conn_flow.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping

import joblib

from .attack_kb import load_kb
from .flow_features import to_frame

_BUNDLE_CACHE: dict[str, tuple[float, Any]] = {}


def load_bundle(model_path: str | Path):
    """Load the model bundle once and reuse it until the file changes on disk."""
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(f"Trained model not found: {path}")
    key = str(path.resolve())
    mtime = path.stat().st_mtime
    cached = _BUNDLE_CACHE.get(key)
    if cached and cached[0] == mtime:
        return cached[1]
    bundle = joblib.load(path)
    if bundle.get("kind") != "attack_tactic_flow_model":
        raise ValueError(
            f"{path} is not an ATT&CK tactic model. Retrain with: python -m ioc_nexus.ml_pipeline"
        )
    _BUNDLE_CACHE[key] = (mtime, bundle)
    return bundle


def score_flow(model_path: str | Path, flow: Mapping[str, Any]) -> dict[str, Any]:
    bundle = load_bundle(model_path)
    kb = load_kb()
    model, encoder = bundle["model"], bundle["label_encoder"]
    frame = to_frame([flow])
    probabilities = model.predict_proba(frame)[0]
    labels = [str(c) for c in encoder.classes_]
    probs = {label: round(float(p), 6) for label, p in zip(labels, probabilities)}
    best = max(probs, key=probs.get)
    info = kb.describe(best)
    return {
        "predicted_label": best,
        "tactic_id": info["id"],
        "tactic_name": info["name"],
        "tactic_url": info["url"],
        "confidence": probs[best],
        "detection_confidence": round(1.0 - probs.get("benign", 0.0), 6),
        "probabilities": probs,
        "tactic_names": {label: kb.describe(label)["name"] for label in labels},
        "selected_model": bundle["selected_model"],
        "trained_at": bundle["trained_at"],
        "attack_version": bundle.get("attack_version"),
        "supported_tactics": [c["label"] for c in bundle["classes"] if c["label"] != "benign"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Predict the ATT&CK tactic of one Zeek conn record.")
    parser.add_argument("--model", default="artifacts/ml/model_bundle.joblib")
    parser.add_argument("--input", required=True, help="JSON file with one Zeek conn record")
    args = parser.parse_args()
    record = json.loads(Path(args.input).read_text(encoding="utf-8"))
    print(json.dumps(score_flow(args.model, record), indent=2))


if __name__ == "__main__":
    main()
