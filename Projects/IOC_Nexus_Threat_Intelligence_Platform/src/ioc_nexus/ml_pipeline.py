"""Train the MITRE ATT&CK tactic classifier on UWF-ZeekData flows.

    python -m ioc_nexus.ml_pipeline --dataset data/attack/uwf_prepared.csv.gz

Design choices (worth stating in the report):
* Labels are real: each flow carries the ATT&CK tactic recorded in the cyber-range
  mission logs, or "benign".
* Features describe the connection only (protocol, service, state, ports, sizes,
  durations). IPs, source ports, timestamps and IDs are excluded so the model cannot
  memorise the attacker machines.
* Train / validation / test splits are grouped by Zeek ``community_id`` (the flow's
  5-tuple hash), so repeated flows between the same endpoints never sit on both sides
  of a split.
* Tactics with fewer than ``--min-class-rows`` unique flows are dropped and listed in
  the metrics. In UWF-ZeekData22 most tactics have only a handful of flows; a model
  cannot learn them and reporting them as "supported" would be misleading.
* Two candidates are compared on the validation split (balanced logistic regression
  and XGBoost with balanced sample weights); the better one is refit on train +
  validation and scored once on the untouched test split.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from .attack_kb import load_kb
from .flow_features import BOOLEAN_FEATURES, CATEGORICAL_FEATURES, MODEL_FEATURES, NUMERIC_FEATURES, to_frame

TARGET = "label"
BENIGN = "benign"
MODEL_KIND = "attack_tactic_flow_model"


def build_preprocessor() -> ColumnTransformer:
    # Sparse one-hot output keeps memory low on hundreds of thousands of flows.
    categorical = OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=20, sparse_output=True)
    return ColumnTransformer(
        [
            ("categorical", categorical, CATEGORICAL_FEATURES),
            ("numeric", StandardScaler(), NUMERIC_FEATURES),
            ("boolean", "passthrough", BOOLEAN_FEATURES),
        ],
        remainder="drop",
        sparse_threshold=1.0,
        verbose_feature_names_out=False,
    )


def _candidates(num_classes: int, seed: int) -> dict[str, Pipeline]:
    return {
        "logistic_regression": Pipeline([
            ("preprocessor", build_preprocessor()),
            ("classifier", LogisticRegression(max_iter=3000, class_weight="balanced", random_state=seed)),
        ]),
        "xgboost": Pipeline([
            ("preprocessor", build_preprocessor()),
            ("classifier", XGBClassifier(
                objective="multi:softprob" if num_classes > 2 else "binary:logistic",
                n_estimators=200, max_depth=6, learning_rate=0.1, min_child_weight=2,
                subsample=0.9, colsample_bytree=0.9, reg_lambda=1.0,
                eval_metric="mlogloss" if num_classes > 2 else "logloss",
                random_state=seed, n_jobs=2, tree_method="hist",
            )),
        ]),
    }


def _fit(name: str, model: Pipeline, X: pd.DataFrame, y: np.ndarray) -> Pipeline:
    kwargs = {"classifier__sample_weight": compute_sample_weight("balanced", y)} if name == "xgboost" else {}
    return model.fit(X, y, **kwargs)


def _metrics(y_true: np.ndarray, y_pred: np.ndarray, encoder: LabelEncoder) -> dict[str, Any]:
    labels = list(range(len(encoder.classes_)))
    names = [str(c) for c in encoder.classes_]
    benign = int(encoder.transform([BENIGN])[0]) if BENIGN in encoder.classes_ else -1
    true_attack = y_true != benign
    pred_attack = y_pred != benign
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "attack_detection": {
            "precision": float(precision_score(true_attack, pred_attack, zero_division=0)),
            "recall": float(recall_score(true_attack, pred_attack, zero_division=0)),
            "f1": float(f1_score(true_attack, pred_attack, zero_division=0)),
        },
        "classification_report": classification_report(
            y_true, y_pred, labels=labels, target_names=names, output_dict=True, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        "labels": names,
    }


def _group_split(frame: pd.DataFrame, y: np.ndarray, groups: pd.Series, seed: int, n_splits: int):
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    return next(splitter.split(frame, y, groups))


def _importance(model: Pipeline) -> list[dict[str, Any]]:
    names = model.named_steps["preprocessor"].get_feature_names_out().tolist()
    classifier = model.named_steps["classifier"]
    if hasattr(classifier, "coef_"):
        values = np.abs(classifier.coef_).mean(axis=0)
    else:
        values = getattr(classifier, "feature_importances_", np.zeros(len(names)))
    pairs = [{"feature": n, "importance": float(v)} for n, v in zip(names, values)]
    return sorted(pairs, key=lambda x: x["importance"], reverse=True)


def train_models(
    dataset_path: str | Path,
    output_dir: str | Path,
    *,
    min_class_rows: int = 50,
    seed: int = 42,
) -> dict[str, Any]:
    kb = load_kb()
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    frame = pd.read_csv(dataset_path, low_memory=False)
    if TARGET not in frame:
        raise ValueError(f"Dataset has no '{TARGET}' column. Prepare it with ioc_nexus.attack_dataset first.")
    frame[TARGET] = frame[TARGET].astype(str)

    counts = frame[TARGET].value_counts()
    dropped = {label: int(n) for label, n in counts.items() if n < min_class_rows}
    frame = frame[~frame[TARGET].isin(dropped)].reset_index(drop=True)
    if BENIGN not in set(frame[TARGET]) or frame[TARGET].nunique() < 2:
        raise ValueError("Need benign flows and at least one ATT&CK tactic with enough rows to train.")

    encoder = LabelEncoder().fit(frame[TARGET])
    y = encoder.transform(frame[TARGET])
    X = to_frame(frame)
    groups = frame["community_id"].fillna(frame["uid"]).astype(str) if "community_id" in frame else frame["uid"].astype(str)

    # 80% development / 20% test, then 75/25 of development -> 60/20/20 overall.
    dev_idx, test_idx = _group_split(X, y, groups, seed, n_splits=5)
    dev_X, dev_y, dev_groups = X.iloc[dev_idx], y[dev_idx], groups.iloc[dev_idx]
    train_rel, val_rel = _group_split(dev_X, dev_y, dev_groups, seed + 1, n_splits=4)

    num_classes = len(encoder.classes_)
    validation: dict[str, Any] = {}
    for name, model in _candidates(num_classes, seed).items():
        _fit(name, model, dev_X.iloc[train_rel], dev_y[train_rel])
        validation[name] = _metrics(dev_y[val_rel], model.predict(dev_X.iloc[val_rel]), encoder)
    selected = max(
        validation,
        key=lambda n: (0.7 * validation[n]["macro_f1"] + 0.3 * validation[n]["attack_detection"]["recall"]),
    )
    model = _fit(selected, _candidates(num_classes, seed)[selected], dev_X, dev_y)
    test_pred = model.predict(X.iloc[test_idx])
    test_metrics = _metrics(y[test_idx], test_pred, encoder)

    classes = [
        {"label": str(c), **kb.describe(c), "rows": int(counts.get(c, 0))} for c in encoder.classes_
    ]
    bundle = {
        "kind": MODEL_KIND,
        "model": model,
        "label_encoder": encoder,
        "selected_model": selected,
        "model_features": MODEL_FEATURES,
        "classes": classes,
        "dropped_classes": dropped,
        "attack_version": kb.version,
        "training_data": str(dataset_path),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    joblib.dump(bundle, output / "model_bundle.joblib")
    pd.DataFrame(_importance(model)).to_csv(output / "feature_importance.csv", index=False)
    metrics = {
        "dataset": str(dataset_path),
        "generated_at": bundle["trained_at"],
        "attack_version": kb.version,
        "rows_used": int(len(frame)),
        "split": {
            "method": "StratifiedGroupKFold on community_id, 60/20/20",
            "train_rows": int(len(train_rel)),
            "validation_rows": int(len(val_rel)),
            "test_rows": int(len(test_idx)),
        },
        "classes": classes,
        "dropped_classes": {
            label: {"rows": n, "name": kb.describe(label)["name"], "reason": f"fewer than {min_class_rows} unique flows"}
            for label, n in dropped.items()
        },
        "selected_model": selected,
        "validation": validation,
        "test": test_metrics,
        "warning": (
            "Trained on a university cyber range (UWF-ZeekData). Performance on other networks "
            "is unknown; predictions are decision support and need analyst review."
        ),
    }
    (output / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the ATT&CK tactic classifier on prepared UWF-ZeekData flows.")
    parser.add_argument("--dataset", default="data/attack/uwf_prepared.csv.gz")
    parser.add_argument("--output-dir", default="artifacts/ml")
    parser.add_argument("--min-class-rows", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    metrics = train_models(args.dataset, args.output_dir, min_class_rows=args.min_class_rows, seed=args.seed)
    test = metrics["test"]
    print(json.dumps({
        "selected_model": metrics["selected_model"],
        "classes": [f"{c['label']} {c['name']} ({c['rows']} rows)" for c in metrics["classes"]],
        "dropped_classes": metrics["dropped_classes"],
        "test_macro_f1": round(test["macro_f1"], 4),
        "test_attack_detection": test["attack_detection"],
        "metrics_file": str(Path(args.output_dir) / "metrics.json"),
    }, indent=2))


if __name__ == "__main__":
    main()
