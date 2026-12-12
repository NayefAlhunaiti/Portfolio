"""Download and prepare the UWF-ZeekData training data (MITRE ATT&CK labelled).

The University of West Florida datasets are Zeek conn logs from a cyber range,
where each connection is labelled with the MITRE ATT&CK tactic it belonged to, or
"none" for benign traffic. Source: https://datasets.uwf.edu

Step 1 - download (run on your PC, needs internet):
    python -m ioc_nexus.attack_dataset download --dataset UWF-ZeekData22

Step 2 - prepare a deduplicated, size-limited training file:
    python -m ioc_nexus.attack_dataset prepare

What preparation does, and why:
* Removes duplicate records (same Zeek ``uid``). UWF repeats many flows, and copies of
  one flow in both the training and the test set would inflate the scores.
* Maps every label to an official ATT&CK tactic ID using the bundled ATT&CK
  catalogue (``attack_kb``), including the old "Defense Evasion" name.
* Keeps at most ``--max-per-class`` rows per tactic and for benign traffic, using a
  uniform random sample, so the file fits in memory and is not swamped by the
  millions of Reconnaissance flows.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urljoin

import numpy as np
import pandas as pd

from .attack_kb import load_kb
from .flow_features import RAW_FLOW_FIELDS, ZEEK_ALIASES

BASE_URL = "https://datasets.uwf.edu/data/"
KNOWN_DATASETS = [
    "UWF-ZeekData22",
    "UWF-ZeekDataFall22",
    "UWF-ZeekData24",
    "UWF-ZeekDataFall24-2",
    "UWF-ZeekDataSum25-1",
    "UWF-ZeekDataSum25-2",
]
LABEL_COLUMNS = ("label_tactic", "mitre_attack_tactics", "mitre_attack", "label")
KEEP_COLUMNS = RAW_FLOW_FIELDS + ["uid", "community_id", "ts"]
DEFAULT_RAW_DIR = Path("data/attack/raw")
DEFAULT_PREPARED = Path("data/attack/uwf_prepared.csv.gz")


# --------------------------------------------------------------------------- download
def _links(html: str, base: str) -> list[str]:
    links = []
    for href in re.findall(r'href="([^"?#]+)"', html):
        if href.startswith(("..", "/", "http")) and not href.startswith(base):
            continue
        links.append(urljoin(base, href))
    return links


def crawl(client, url: str, suffixes: tuple[str, ...]) -> Iterator[str]:
    response = client.get(url)
    response.raise_for_status()
    for link in _links(response.text, url):
        name = unquote(link.rstrip("/").rsplit("/", 1)[-1])
        if name.startswith("_"):  # _SUCCESS, _parquet_file_metrics_
            continue
        if link.endswith("/"):
            yield from crawl(client, link, suffixes)
        elif link.lower().endswith(suffixes):
            yield link


def download(datasets: list[str], file_format: str, out_dir: Path) -> list[Path]:
    import httpx

    suffix = (".parquet",) if file_format == "parquet" else (".csv",)
    saved: list[Path] = []
    with httpx.Client(timeout=120.0, follow_redirects=True) as client:
        for dataset in datasets:
            root = f"{BASE_URL}{dataset}/{file_format}/"
            print(f"Listing {root}")
            for url in crawl(client, root, suffix):
                relative = unquote(url[len(BASE_URL):])
                target = out_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                with client.stream("GET", url) as response:
                    response.raise_for_status()
                    size = int(response.headers.get("content-length", 0))
                    if target.exists() and size and target.stat().st_size == size:
                        print(f"  already downloaded: {relative}")
                        saved.append(target)
                        continue
                    partial = target.with_suffix(target.suffix + ".part")
                    started, written = time.time(), 0
                    with partial.open("wb") as handle:
                        for chunk in response.iter_bytes(1 << 20):
                            handle.write(chunk)
                            written += len(chunk)
                    partial.replace(target)
                    print(f"  {relative}: {written / 1e6:.1f} MB in {time.time() - started:.0f}s")
                    saved.append(target)
    return saved


# --------------------------------------------------------------------------- prepare
def _chunks(path: Path, chunk_rows: int) -> Iterator[pd.DataFrame]:
    if path.suffix == ".parquet":
        try:
            import pyarrow.parquet as pq
        except ImportError as exc:
            raise SystemExit("Reading parquet files needs pyarrow: pip install -r requirements-ml.txt") from exc
        for batch in pq.ParquetFile(path).iter_batches(batch_size=chunk_rows):
            yield batch.to_pandas()
    else:
        yield from pd.read_csv(path, chunksize=chunk_rows, low_memory=False)


BENIGN_LABELS = {"none", "benign", "nan", "", "normal", "-"}


def _resolve_label(kb, value: str) -> str | None:
    """ATT&CK tactic ID, "benign", or None for a label that cannot be mapped."""
    tactic_id = kb.tactic_id(value)
    if tactic_id:
        return tactic_id
    return "benign" if str(value).strip().lower() in BENIGN_LABELS else None


def _label_column(frame: pd.DataFrame) -> str:
    for name in LABEL_COLUMNS:
        if name in frame.columns:
            return name
    raise ValueError(f"No ATT&CK label column found; expected one of {LABEL_COLUMNS}")


def prepare(
    raw_dir: Path = DEFAULT_RAW_DIR,
    output: Path = DEFAULT_PREPARED,
    *,
    max_per_class: int = 100_000,
    seed: int = 42,
    chunk_rows: int = 500_000,
) -> dict[str, Any]:
    kb = load_kb()
    files = sorted(p for p in Path(raw_dir).rglob("*") if p.suffix in {".parquet", ".csv"} and not p.name.startswith("_"))
    if not files:
        raise SystemExit(f"No .parquet or .csv files under {raw_dir}. Run the download step first.")
    rng = np.random.default_rng(seed)
    kept: dict[str, pd.DataFrame] = {}
    raw_counts: dict[str, int] = {}
    unknown_labels: dict[str, int] = {}
    total_rows = 0

    for path in files:
        dataset = path.relative_to(raw_dir).parts[0]
        print(f"Reading {path}")
        for chunk in _chunks(path, chunk_rows):
            chunk = chunk.rename(columns=ZEEK_ALIASES)
            label_col = _label_column(chunk)
            total_rows += len(chunk)
            labels = chunk[label_col].astype(str)
            tactic_ids = labels.map(lambda value: _resolve_label(kb, value))
            for value, count in labels[tactic_ids.isna()].value_counts().items():
                unknown_labels[value] = unknown_labels.get(value, 0) + int(count)
            chunk = chunk.assign(label=tactic_ids, dataset=dataset)[tactic_ids.notna()]
            for column in KEEP_COLUMNS:
                if column not in chunk:
                    chunk[column] = np.nan
            if chunk["uid"].isna().all():
                chunk["uid"] = pd.util.hash_pandas_object(chunk[RAW_FLOW_FIELDS + ["ts"]], index=False).astype(str)
            chunk = chunk[KEEP_COLUMNS + ["label", "dataset"]]
            chunk["_key"] = rng.random(len(chunk))
            for label, part in chunk.groupby("label"):
                raw_counts[label] = raw_counts.get(label, 0) + len(part)
                # Bottom-k sampling: keep the k rows with the smallest random keys, one row per uid.
                merged = pd.concat([kept[label], part]) if label in kept else part
                merged = merged.sort_values("_key").drop_duplicates("uid", keep="first")
                kept[label] = merged.head(max_per_class)

    frame = pd.concat(kept.values(), ignore_index=True).drop(columns="_key")
    frame = frame.drop_duplicates("uid")
    frame["label_name"] = frame["label"].map(lambda t: kb.describe(t)["name"])
    output.parent.mkdir(parents=True, exist_ok=True)
    frame.sample(frac=1.0, random_state=seed).to_csv(output, index=False)

    kept_counts = frame["label"].value_counts().to_dict()
    summary = {
        "prepared_at": datetime.now(timezone.utc).isoformat(),
        "source_files": [str(p) for p in files],
        "attack_version": kb.version,
        "rows_read": total_rows,
        "rows_written": int(len(frame)),
        "max_per_class": max_per_class,
        "classes": {
            label: {
                "name": kb.describe(label)["name"],
                "rows_in_source": raw_counts.get(label, 0),
                "unique_rows_kept": int(kept_counts.get(label, 0)),
            }
            for label in sorted(raw_counts, key=lambda l: -raw_counts[l])
        },
        "unknown_labels_dropped": unknown_labels,
        "note": "Duplicates (same Zeek uid) removed. Classes are sampled up to max_per_class unique rows.",
    }
    output.with_name(output.name.replace(".csv.gz", "").replace(".csv", "") + "_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="UWF-ZeekData (MITRE ATT&CK labelled) download and preparation.")
    sub = parser.add_subparsers(dest="command", required=True)
    dl = sub.add_parser("download", help="Download UWF dataset files (needs internet).")
    dl.add_argument("--dataset", action="append", choices=KNOWN_DATASETS,
                    help="Dataset to download; repeat for several. Default: UWF-ZeekData22.")
    dl.add_argument("--format", choices=["parquet", "csv"], default="parquet",
                    help="parquet = full dataset with all tactics (default); csv = partial subset.")
    dl.add_argument("--out", default=str(DEFAULT_RAW_DIR))
    prep = sub.add_parser("prepare", help="Build the deduplicated training file.")
    prep.add_argument("--raw-dir", default=str(DEFAULT_RAW_DIR))
    prep.add_argument("--output", default=str(DEFAULT_PREPARED))
    prep.add_argument("--max-per-class", type=int, default=100_000)
    prep.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if args.command == "download":
        files = download(args.dataset or ["UWF-ZeekData22"], args.format, Path(args.out))
        print(f"Downloaded {len(files)} file(s) to {args.out}")
    else:
        summary = prepare(Path(args.raw_dir), Path(args.output), max_per_class=args.max_per_class, seed=args.seed)
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
