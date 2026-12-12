from ioc_nexus.normalizer import normalize_security_event


def test_outbound_public_ip_is_normalized():
    incident = normalize_security_event({
        "SourceIp": "10.20.5.14", "DestinationIp": "1.1.1.1",
        "DestinationPort": "443", "Image": r"C:\Windows\powershell.exe",
        "ParentImage": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
        "UtcTime": "2026-07-15T02:34:00Z",
    })
    assert incident is not None
    assert incident.internal_ip == "10.20.5.14"
    assert incident.external_ip == "1.1.1.1"
    assert incident.process_name == "powershell.exe"
    assert incident.parent_process == "winword.exe"


def test_inbound_public_ip_is_normalized():
    incident = normalize_security_event({
        "SourceIp": "8.8.8.8", "DestinationIp": "10.20.5.14",
        "DestinationPort": 443, "ProcessName": "server.exe",
    })
    assert incident is not None
    assert incident.internal_ip == "10.20.5.14"
    assert incident.external_ip == "8.8.8.8"


def test_internal_to_internal_is_ignored():
    assert normalize_security_event({"SourceIp":"10.0.0.1","DestinationIp":"10.0.0.2"}) is None


def test_non_ip_is_ignored():
    assert normalize_security_event({"SourceIp":"10.0.0.1","DestinationIp":"example.com"}) is None


def test_zeek_conn_record_carries_flow_features():
    incident = normalize_security_event({
        "ts": 1765540800.12, "uid": "C1", "id.orig_h": "10.20.5.14", "id.orig_p": 51000,
        "id.resp_h": "45.155.205.233", "id.resp_p": 443, "proto": "tcp", "service": "ssl",
        "duration": 3.2, "orig_bytes": 9000, "resp_bytes": 1000, "conn_state": "SF",
        "history": "ShADadFf", "orig_pkts": 20, "orig_ip_bytes": 9800, "resp_pkts": 10,
        "resp_ip_bytes": 1400, "missed_bytes": 0, "local_orig": True, "local_resp": False,
    })
    assert incident.external_ip == "45.155.205.233"
    assert incident.destination_port == 443
    assert incident.timestamp.year == 2025
    assert incident.flow["conn_state"] == "SF" and incident.flow["protocol"] == "tcp"
    assert incident.bytes_sent == 9000
    assert incident.outbound_bytes_ratio > 8
    assert "process_name" in incident.unmeasured_fields


def test_sysmon_record_has_no_flow():
    incident = normalize_security_event({"SourceIp": "10.0.0.5", "DestinationIp": "8.8.8.8", "Image": "chrome.exe"})
    assert incident.flow is None
