from pathlib import Path
from ioc_nexus.collector import AutomaticLogCollector, CollectorConfig


def test_folder_collector_processes_csv(tmp_path: Path):
    incoming=tmp_path/"incoming"; processed=tmp_path/"processed"; failed=tmp_path/"failed"
    incoming.mkdir()
    sample=incoming/"events.csv"
    sample.write_text(
        "SourceIp,DestinationIp,DestinationPort,Image,ParentImage,UtcTime,BytesSent,Whitelisted,ConnectionCount10m,UniqueDestinations10m,OutboundBytesRatio\n"
        "10.20.5.14,1.1.1.1,443,powershell.exe,winword.exe,2026-07-15T02:34:00Z,9500000,true,85,2,4.0\n",
        encoding="utf-8",
    )
    config=CollectorConfig(
        incoming_dir=incoming, processed_dir=processed, failed_dir=failed,
        results_path=tmp_path/"results.jsonl", state_db=tmp_path/"state.db",
        model_path=Path("artifacts/ml/model_bundle.joblib"), ioc_db_path=tmp_path/"iocs.db",
        data_dir=tmp_path, mock_vt=True, settle_seconds=0,
    )
    result=AutomaticLogCollector(config).process_file(sample)
    assert result["status"] == "processed"
    assert result["normalized"] == 1
    assert (tmp_path/"results.jsonl").exists()


def test_vt_failure_is_queued_and_retried(tmp_path: Path):
    import json
    incoming = tmp_path / "incoming"; incoming.mkdir()
    sample = incoming / "events.csv"
    sample.write_text(
        "SourceIp,DestinationIp,DestinationPort,Image,UtcTime\n"
        "10.20.5.14,45.155.205.233,443,chrome.exe,2026-07-15T10:00:00Z\n",
        encoding="utf-8",
    )
    config = CollectorConfig(
        incoming_dir=incoming, processed_dir=tmp_path / "processed", failed_dir=tmp_path / "failed",
        results_path=tmp_path / "results.jsonl", state_db=tmp_path / "state.db",
        model_path=tmp_path / "missing.joblib", ioc_db_path=tmp_path / "iocs.db",
        data_dir=tmp_path, mock_vt=False, settle_seconds=0,
    )
    collector = AutomaticLogCollector(config)
    collector.service.base_service.vt.api_key = ""  # VirusTotal unavailable
    result = collector.process_file(sample)
    assert result["status"] == "processed" and result["queued_for_retry"] == 1
    assert collector.state.pending_count() == 1

    # VirusTotal comes back (mock): the queued event is analyzed, not lost.
    collector.service.base_service.vt.mock = True
    summary = collector.process_retries()
    assert summary["analyzed"] == 1
    assert collector.state.pending_count() == 0
    statuses = [json.loads(l)["monitor_status"] for l in (tmp_path / "results.jsonl").read_text().splitlines()]
    assert statuses == ["vt_failed", "analyzed"]


def test_max_new_ips_defers_extra_lookups(tmp_path: Path):
    from ioc_nexus.models import VTReport
    incoming = tmp_path / "incoming"; incoming.mkdir()
    sample = incoming / "events.csv"
    sample.write_text(
        "SourceIp,DestinationIp,DestinationPort,Image\n"
        "10.0.0.5,1.1.1.1,443,chrome.exe\n10.0.0.5,8.8.8.8,443,chrome.exe\n10.0.0.5,9.9.9.9,443,chrome.exe\n",
        encoding="utf-8",
    )
    config = CollectorConfig(
        incoming_dir=incoming, processed_dir=tmp_path / "processed", failed_dir=tmp_path / "failed",
        results_path=tmp_path / "results.jsonl", state_db=tmp_path / "state.db",
        model_path=tmp_path / "missing.joblib", ioc_db_path=tmp_path / "iocs.db",
        data_dir=tmp_path, mock_vt=False, settle_seconds=0, max_new_ips=1,
    )
    collector = AutomaticLogCollector(config)
    vt = collector.service.base_service.vt
    vt.api_key = "real-looking-key"
    vt._fetch = lambda ioc: VTReport(queried=True, indicator=ioc.indicator, found=True, harmless=70)
    result = collector.process_file(sample)
    assert result["queued_for_retry"] == 2
    assert collector.state.pending_count() == 2


def test_zeek_tsv_conn_log_is_read(tmp_path: Path):
    incoming = tmp_path / "incoming"; incoming.mkdir()
    log = incoming / "conn.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
              "orig_bytes", "resp_bytes", "conn_state", "history", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
    log.write_text(
        "#separator \\x09\n#fields\t" + "\t".join(fields) + "\n"
        "1765540800.1\tC1\t10.20.5.14\t51000\t45.155.205.233\t445\ttcp\t-\t0.0001\t0\t0\tS0\tS\t1\t44\t0\t0\n",
        encoding="utf-8",
    )
    config = CollectorConfig(
        incoming_dir=incoming, processed_dir=tmp_path / "processed", failed_dir=tmp_path / "failed",
        results_path=tmp_path / "results.jsonl", state_db=tmp_path / "state.db",
        model_path=tmp_path / "missing.joblib", ioc_db_path=tmp_path / "iocs.db",
        data_dir=tmp_path, mock_vt=True, settle_seconds=0,
    )
    collector = AutomaticLogCollector(config)
    records = list(collector._records(log))
    assert records[0]["service"] is None and records[0]["conn_state"] == "S0"
    result = collector.process_file(log)
    assert result["status"] == "processed" and result["normalized"] == 1
