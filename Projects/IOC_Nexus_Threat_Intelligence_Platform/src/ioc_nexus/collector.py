from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from dotenv import load_dotenv

from .normalizer import normalize_security_event
from .smart_service import SmartAnalysisService

SUPPORTED_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson", ".log"}
MAX_RETRY_ATTEMPTS = 10


@dataclass
class CollectorConfig:
    incoming_dir: Path = Path("data/incoming_logs")
    processed_dir: Path = Path("data/processed_logs")
    failed_dir: Path = Path("data/failed_logs")
    results_path: Path = Path("data/collector_results.jsonl")
    state_db: Path = Path("data/collector_state.db")
    model_path: Path = Path("artifacts/ml/model_bundle.joblib")
    ioc_db_path: Path = Path("data/ioc_registry.db")
    data_dir: Path = Path("data")
    mock_vt: bool = False
    settle_seconds: float = 1.0
    max_new_ips: int | None = None  # new (uncached) VirusTotal lookups allowed per pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


class CollectorState:
    """Processed-file hashes plus a queue of events whose VirusTotal lookup failed
    or was deferred, so they are retried later instead of being lost."""

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS processed_files (
                    sha256 TEXT PRIMARY KEY,
                    source_name TEXT NOT NULL,
                    processed_at TEXT NOT NULL,
                    record_count INTEGER NOT NULL,
                    detection_count INTEGER NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS pending_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_file TEXT NOT NULL,
                    raw_event TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL,
                    last_error TEXT
                )"""
            )

    def contains(self, digest: str) -> bool:
        with sqlite3.connect(self.path) as connection:
            return connection.execute(
                "SELECT 1 FROM processed_files WHERE sha256=?", (digest,)
            ).fetchone() is not None

    def add(self, digest: str, name: str, records: int, detections: int) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "INSERT OR REPLACE INTO processed_files VALUES (?, ?, ?, ?, ?)",
                (digest, name, _now().isoformat(), records, detections),
            )

    def enqueue(self, source_file: str, raw: dict[str, Any], error: str, attempts: int = 0) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "INSERT INTO pending_events (source_file, raw_event, attempts, next_attempt_at, last_error) "
                "VALUES (?, ?, ?, ?, ?)",
                (source_file, json.dumps(raw, default=str), attempts, _now().isoformat(), error),
            )

    def due(self, limit: int = 50) -> list[sqlite3.Row]:
        with sqlite3.connect(self.path) as connection:
            connection.row_factory = sqlite3.Row
            return connection.execute(
                "SELECT * FROM pending_events WHERE next_attempt_at <= ? ORDER BY id LIMIT ?",
                (_now().isoformat(), limit),
            ).fetchall()

    def reschedule(self, event_id: int, attempts: int, error: str) -> None:
        delay = min(3600, 60 * 2 ** max(0, attempts - 1))
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "UPDATE pending_events SET attempts=?, next_attempt_at=?, last_error=? WHERE id=?",
                (attempts, (_now() + timedelta(seconds=delay)).isoformat(), error, event_id),
            )

    def remove(self, event_id: int) -> None:
        with sqlite3.connect(self.path) as connection:
            connection.execute("DELETE FROM pending_events WHERE id=?", (event_id,))

    def pending_count(self) -> int:
        with sqlite3.connect(self.path) as connection:
            return connection.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0]


class AutomaticLogCollector:
    def __init__(self, config: CollectorConfig):
        self.config = config
        for folder in (config.incoming_dir, config.processed_dir, config.failed_dir):
            folder.mkdir(parents=True, exist_ok=True)
        config.results_path.parent.mkdir(parents=True, exist_ok=True)
        self.state = CollectorState(config.state_db)
        self.service = SmartAnalysisService(
            mock_vt=config.mock_vt,
            model_path=config.model_path,
            ioc_db_path=config.ioc_db_path,
            data_dir=config.data_dir,
        )
        self._new_lookups = 0

    @staticmethod
    def _digest(path: Path) -> str:
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    @staticmethod
    def _zeek_tsv(lines: list[str]) -> Iterable[dict[str, Any]]:
        """Zeek's native tab-separated log format (#fields header)."""
        fields: list[str] = []
        for line in lines:
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line and not line.startswith("#") and fields:
                values = line.split("\t")
                yield {k: (None if v in ("-", "(empty)") else v) for k, v in zip(fields, values)}

    @staticmethod
    def _records(path: Path) -> Iterable[dict[str, Any]]:
        suffix = path.suffix.lower()
        if suffix == ".log":  # Zeek conn.log: JSON lines or native TSV
            lines = path.read_text(encoding="utf-8-sig").splitlines()
            first = next((l for l in lines if l.strip()), "")
            if first.lstrip().startswith("{"):
                for line in lines:
                    if line.strip():
                        yield json.loads(line)
            else:
                yield from AutomaticLogCollector._zeek_tsv(lines)
            return
        if suffix == ".csv":
            with path.open(newline="", encoding="utf-8-sig") as handle:
                yield from csv.DictReader(handle)
            return
        if suffix in {".jsonl", ".ndjson"}:
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                if line.strip():
                    yield json.loads(line)
            return
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(payload, list):
            yield from payload
        elif isinstance(payload, dict):
            events = payload.get("events")
            if isinstance(events, list):
                yield from events
            else:
                yield payload
        else:
            raise ValueError("JSON input must contain an object, list, or events list")

    def _write(self, record: dict[str, Any]) -> None:
        with self.config.results_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, default=str) + "\n")

    def _budget_allows(self, external_ip: str) -> bool:
        """Apply --max-new-ips: cached IPs are free, new IPs count against the limit."""
        if self.config.max_new_ips is None or self.service.vt.is_cached(external_ip):
            return True
        if self._new_lookups >= self.config.max_new_ips:
            return False
        self._new_lookups += 1
        return True

    def _analyze_event(self, raw: dict[str, Any], source_name: str) -> tuple[str, bool]:
        """Analyze one raw event. Returns (status, detected)."""
        incident = normalize_security_event(raw, source=f"log_file:{source_name}")
        if incident is None:
            return "ignored", False
        base = {"collector_processed_at": _now().isoformat(), "source_file": source_name, "raw_event": raw}
        if not self._budget_allows(incident.external_ip):
            error = f"Deferred by --max-new-ips={self.config.max_new_ips}"
            self.state.enqueue(source_name, raw, error)
            self._write({**base, "monitor_status": "vt_deferred", "external_ip": incident.external_ip,
                         "process": incident.process_name, "port": incident.destination_port,
                         "error": error, "retry": "queued"})
            return "deferred", False
        try:
            result = self.service.analyze(incident)
        except RuntimeError as exc:
            self.state.enqueue(source_name, raw, str(exc))
            self._write({**base, "monitor_status": "vt_failed", "external_ip": incident.external_ip,
                         "process": incident.process_name, "port": incident.destination_port,
                         "error": str(exc), "retry": "queued"})
            return "vt_failed", False
        detected = result.attack_prediction.predicted_attack not in (None, "benign")
        self._write({**base, "monitor_status": "analyzed", "result": result.model_dump(mode="json")})
        return "analyzed", detected

    def process_file(self, path: str | Path) -> dict[str, Any]:
        source = Path(path)
        if not source.exists() or source.suffix.lower() not in SUPPORTED_SUFFIXES:
            return {"status": "ignored", "file": str(source)}
        time.sleep(max(0, self.config.settle_seconds))
        digest = self._digest(source)
        if self.state.contains(digest):
            target = self._move(source, self.config.processed_dir, prefix="duplicate")
            return {"status": "duplicate", "file": str(target)}

        counts = {"records": 0, "normalized": 0, "ignored": 0, "detections": 0, "queued_for_retry": 0}
        try:
            for raw in self._records(source):
                counts["records"] += 1
                status, detected = self._analyze_event(raw, source.name)
                if status == "ignored":
                    counts["ignored"] += 1
                    continue
                counts["normalized"] += 1
                counts["detections"] += int(detected)
                if status in {"vt_failed", "deferred"}:
                    counts["queued_for_retry"] += 1
            # The file is done; events that failed VirusTotal live on in the retry queue.
            self.state.add(digest, source.name, counts["records"], counts["detections"])
            target = self._move(source, self.config.processed_dir)
            return {"status": "processed", "file": str(target), **counts}
        except Exception as exc:
            target = self._move(source, self.config.failed_dir)
            target.with_suffix(target.suffix + ".error.txt").write_text(
                f"{type(exc).__name__}: {exc}", encoding="utf-8"
            )
            return {"status": "failed", "file": str(target), "error": str(exc)}

    def process_retries(self) -> dict[str, int]:
        summary = {"retried": 0, "analyzed": 0, "still_pending": 0, "given_up": 0}
        for row in self.state.due():
            raw = json.loads(row["raw_event"])
            source_name = row["source_file"]
            incident = normalize_security_event(raw, source=f"log_file:{source_name}")
            if incident is None:
                self.state.remove(row["id"])
                continue
            if not self._budget_allows(incident.external_ip):
                summary["still_pending"] += 1
                continue
            summary["retried"] += 1
            base = {"collector_processed_at": _now().isoformat(), "source_file": source_name,
                    "raw_event": raw, "retry_attempt": row["attempts"] + 1}
            try:
                result = self.service.analyze(incident)
            except RuntimeError as exc:
                attempts = row["attempts"] + 1
                if attempts >= MAX_RETRY_ATTEMPTS:
                    self.state.remove(row["id"])
                    summary["given_up"] += 1
                    self._write({**base, "monitor_status": "vt_failed_final", "external_ip": incident.external_ip,
                                 "process": incident.process_name, "port": incident.destination_port,
                                 "error": str(exc), "retry": "gave up"})
                else:
                    self.state.reschedule(row["id"], attempts, str(exc))
                    summary["still_pending"] += 1
                continue
            self.state.remove(row["id"])
            summary["analyzed"] += 1
            self._write({**base, "monitor_status": "analyzed", "result": result.model_dump(mode="json")})
        return summary

    @staticmethod
    def _move(source: Path, folder: Path, prefix: str | None = None) -> Path:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        name = f"{prefix + '_' if prefix else ''}{stamp}_{source.name}"
        target = folder / name
        return Path(shutil.move(str(source), str(target)))

    def process_existing(self) -> list[dict[str, Any]]:
        self._new_lookups = 0
        results = [self.process_file(path) for path in sorted(self.config.incoming_dir.iterdir()) if path.is_file()]
        retry = self.process_retries()
        if retry["retried"] or retry["given_up"]:
            results.append({"status": "retry_pass", **retry, "pending": self.state.pending_count()})
        return results


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Automatically analyze security-log files dropped into a watched folder.")
    parser.add_argument("--incoming-dir", default="data/incoming_logs")
    parser.add_argument("--processed-dir", default="data/processed_logs")
    parser.add_argument("--failed-dir", default="data/failed_logs")
    parser.add_argument("--results", default="data/collector_results.jsonl")
    parser.add_argument("--model", default="artifacts/ml/model_bundle.joblib")
    parser.add_argument("--mock-vt", action="store_true")
    parser.add_argument("--max-new-ips", type=int, default=None,
                        help="Limit new (uncached) VirusTotal lookups per pass; the rest are queued.")
    parser.add_argument("--once", action="store_true", help="Process current files and exit")
    args = parser.parse_args()
    config = CollectorConfig(
        incoming_dir=Path(args.incoming_dir), processed_dir=Path(args.processed_dir),
        failed_dir=Path(args.failed_dir), results_path=Path(args.results),
        model_path=Path(args.model), mock_vt=args.mock_vt, max_new_ips=args.max_new_ips,
    )
    collector = AutomaticLogCollector(config)
    for result in collector.process_existing():
        print(json.dumps(result, indent=2))
    if args.once:
        pending = collector.state.pending_count()
        if pending:
            print(f"{pending} event(s) are queued for a VirusTotal retry. Run the collector again later.")
        return
    print(f"Watching {config.incoming_dir.resolve()} for CSV, JSON, JSONL and Zeek conn.log files. Press Ctrl+C to stop.")
    try:
        while True:
            for result in collector.process_existing():
                if result.get("status") != "ignored":
                    print(json.dumps(result, indent=2))
            time.sleep(2)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
