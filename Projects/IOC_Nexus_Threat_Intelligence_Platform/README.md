# IOC Nexus Threat Intelligence Platform

IOC Nexus is a local Windows-focused threat-intelligence platform for monitoring
public IP connections, enriching them with VirusTotal, classifying network flows by
MITRE ATT&CK tactic with a model trained on real labelled data (UWF-ZeekData), and
reviewing candidate IOCs in a Streamlit dashboard.

The project is designed for portfolio and academic use. It does not upload files,
domains, URLs, usernames, or internal IP addresses to VirusTotal. Only public IP
report lookups are sent.

## What it does

IOC Nexus follows the workflow **Discover -> Enrich -> Correlate -> Assess -> Record**.

1. **Discover**: collects network events from Sysmon Event ID 3, live TCP connection
   snapshots, or dropped CSV / JSON / JSONL / NDJSON logs and Zeek `conn.log` files,
   and normalizes them.
2. Rejects private, loopback, link-local, multicast, and reserved IPs before any lookup.
3. **Enrich**: checks public IPs with VirusTotal API v3. Answers are cached in SQLite
   (24 h by default), requests stay within a local rate budget, and failed lookups are
   queued for retry instead of being lost.
4. **Correlate**: compares the result with local endpoint telemetry, the growing
   history of observed connections, earlier analyst decisions, intelligence age, and
   approved IOCs in the same network block.
5. **Assess**: computes the weighted, explainable risk score from the technical
   overview. For network flows (Zeek conn records) a classifier trained on the
   MITRE ATT&CK labelled UWF-ZeekData dataset predicts the ATT&CK tactic, which can
   raise the score.
6. **Record**: writes a structured record with provenance, the factor breakdown,
   lookup time, missing data and errors. High or critical public IPs become
   candidate IOCs that an analyst must approve or reject.
7. Shows detections, score breakdowns, monitor activity, VT failures, and IOC
   review in the dashboard.
8. Includes safe simulation scripts for testing telemetry without performing attacks.

## Risk scoring

```text
R = 0.30 D + 0.20 P + 0.20 C + 0.15 T + 0.10 H + 0.05 L
```

| Factor | Meaning | Source in the code |
|---|---|---|
| D | Detection evidence | VirusTotal malicious + suspicious verdicts (saturating curve) |
| P | Reputation | Negative VirusTotal community reputation |
| C | Source confidence | Engine consensus inside VirusTotal (60%) + local telemetry agreement (40%): suspicious process chain, abused system binary, whitelist collision, behaviour anomalies, after-hours activity |
| T | Intelligence recency | Age of the malicious intelligence, 30-day half-life; 0 when nothing was detected |
| H | Historical activity | Earlier analyst decision (approved 100, candidate 70, rejected 0); otherwise new destination 50, seen before 15 |
| L | Relationship evidence | Approved IOC in the same network block (80) or spread across internal hosts |

Score bands: **0-24 low, 25-49 medium, 50-74 high, 75-100 critical**.

Every result keeps the factor values, weights, contributions, missing data, and an
intelligence state that separates `malicious_detections`, `no_malicious_detections`,
`no_data`, `request_failed`, and `not_queried`. "No detections" is never treated as
proof that an IP is safe.

The weights and thresholds are a starting policy, not a validated one. To change them
without editing code, copy `config/scoring_policy.example.json`, edit it, and set
`IOC_NEXUS_SCORING_POLICY` in `.env`. The weights must sum to 1.

The ATT&CK model's probabilities are turned into an expected lifecycle severity
(Reconnaissance 30, Discovery 40, ... Exfiltration 90, Impact 95; see
`attack_kb.TACTIC_SEVERITY`). The final score is
`R + 0.4 x max(0, expected - R)`: the model can raise the rule score but never lower
it, because it was trained on a different network. When VirusTotal is clean, the
score is capped below high, or below critical when local evidence is strong.

## Project structure

```text
IOC_Nexus_Threat_Intelligence_Platform/
|-- data/
|   |-- internal_assets.json
|   `-- internal_events.json
|-- examples/
|   |-- incident_external_ip.json
|   |-- incident_private_ip.json
|   |-- model_incident.json
|   `-- sysmon_network_events.csv
|-- config/
|   `-- scoring_policy.example.json   weights and thresholds you can override
|-- docs/
|   `-- PDF_ALIGNMENT.md              what changed and what to update in the technical overview
|-- src/ioc_nexus/
|   |-- windows_monitor.py   Discover: Sysmon / TCP snapshot telemetry
|   |-- collector.py         Discover: watched log folder + retry queue
|   |-- normalizer.py        field mapping, public/private split
|   |-- validator.py         IP validation
|   |-- vt_client.py         Enrich: VirusTotal client, cache, rate budget
|   |-- internal_store.py    asset inventory + growing observation history
|   |-- correlation.py       Correlate: source, historical, temporal, relationship
|   |-- risk_engine.py       Assess: weighted D/P/C/T/H/L score
|   |-- smart_service.py     ATT&CK model + hybrid decision, candidate IOCs
|   |-- attack_kb.py         MITRE ATT&CK v20.1 tactics/techniques (bundled extract)
|   |-- attack_dataset.py    UWF-ZeekData download + preparation
|   |-- flow_features.py     Zeek conn flow features
|   |-- ml_pipeline.py       ATT&CK tactic classifier training
|   |-- ml_score.py          flow scoring
|   |-- ioc_store.py         Record: candidate / approved / rejected IOCs
|   |-- api.py               FastAPI service
|   `-- dashboard.py         Streamlit dashboard
|-- tests/
|-- .env.example
|-- pyproject.toml
|-- requirements.txt
`-- setup_windows.ps1
```

Runtime files are intentionally ignored by Git: `.env`, `.venv`, `artifacts`,
collector result JSONL files, SQLite databases (`ioc_registry.db`, `observations.db`,
`vt_cache.db`, `collector_state.db`), dropped logs, processed logs, failed logs,
generated training data, caches, and temp files.

## Fast Windows setup

Open PowerShell in the project folder:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup_windows.ps1
```

The setup script creates `.venv`, installs dependencies, installs the local
`ioc_nexus` package, verifies the import, and runs the tests.

## Configure VirusTotal

Copy the example environment file:

```powershell
Copy-Item .env.example .env
```

Open `.env` and replace the placeholder:

```text
VT_API_KEY=replace_with_your_key
```

Never commit `.env` to GitHub.

## Start everything at once

```powershell
.\start_ioc_nexus.ps1
```

Opens the API, the dashboard and the live Windows monitor in three PowerShell windows,
waits until the API and dashboard answer, then opens http://localhost:8501. Close a
window (or press Ctrl+C in it) to stop that part.

- `-Restart` stops IOC Nexus processes that are already running, then starts again.
- `-NoMonitor` starts only the API and dashboard (no VirusTotal lookups).
- `-Interval 16 -MaxNewIps 1` are the monitor defaults; one new lookup per 16-second
  cycle fits the free VirusTotal budget of 4 per minute.

The sections below start each part on its own.

## Run the API

```powershell
.\.venv\Scripts\python.exe -m uvicorn ioc_nexus.api:app --host 127.0.0.1 --port 8000
```

Check:

```text
http://127.0.0.1:8000/health
```

## Run the dashboard

```powershell
.\.venv\Scripts\python.exe -m streamlit run .\src\ioc_nexus\dashboard.py
```

Open:

```text
http://localhost:8501
```

The dashboard includes:

- Overview metrics
- Windows monitor feed
- Recent detections
- Candidate IOC review
- Raw result inspection
- Delete history button for restarting the demo from a clean state

## Live Windows monitor

Start one monitor process only:

```powershell
.\.venv\Scripts\python.exe -m ioc_nexus.windows_monitor --interval 16
```

Telemetry sources (`--source`):

- `auto` (default): Sysmon Event ID 3 if the Sysmon log can be read, otherwise TCP
  connection snapshots.
- `sysmon`: Sysmon only. Every connection is logged as it happens, so short connections
  are not missed. Needs Sysmon installed with network-connection logging, and usually an
  Administrator PowerShell to read the log.
- `connections`: snapshots of established TCP connections. No setup needed, but it only
  sees connections that are open when it polls.

The monitor computes connection counts and unique destinations per process over a
10-minute window. Bytes sent, outbound ratio, and failed logins are not available from
these sources; they are marked as unmeasured in each record instead of being guessed.

Each new public IP/process/port tuple is analyzed once per 10 minutes. VirusTotal
answers come from the cache when available. Failed lookups are logged and retried on a
later cycle. To limit API usage, cap new (uncached) lookups per cycle:

```powershell
.\.venv\Scripts\python.exe -m ioc_nexus.windows_monitor --max-new-ips 3
```

Asset working hours are interpreted in the asset's `timezone` (in
`data/internal_assets.json`), then `IOC_NEXUS_TIMEZONE`, then this computer's time zone.
Event timestamps are stored in UTC.

For an offline UI demo only:

```powershell
.\.venv\Scripts\python.exe -m ioc_nexus.windows_monitor --interval 16 --mock-vt
```

Do not use `--mock-vt` when testing real VirusTotal integration.

## Watched folder collector

Start the collector:

```powershell
.\.venv\Scripts\python.exe -m ioc_nexus.collector
```

Drop supported files into:

```text
data\incoming_logs
```

Supported formats:

- CSV (Sysmon-style fields or UWF-ZeekData columns)
- JSON
- JSONL / NDJSON
- Zeek `conn.log` (JSON lines or Zeek's tab-separated format)

Processed files move to `data\processed_logs`. Invalid files move to
`data\failed_logs`. Detection and VT-failure records are appended to
`data\collector_results.jsonl`.

Events whose VirusTotal lookup fails are kept in a retry queue
(`data\collector_state.db`) and retried with backoff on later passes; you do not need to
drop the file again. `--max-new-ips N` limits new lookups per pass and queues the rest.

## Simulate test telemetry

This project simulates logs, not real attacks.

Drop the normal sample:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\simulate_log_drop.ps1
```

Drop the attack-style sample:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\simulate_attack_log_drop.ps1
```

Then process current files once:

```powershell
.\.venv\Scripts\python.exe -m ioc_nexus.collector --once
```

The attack simulation creates telemetry shaped like data exfiltration:

- `WINWORD.EXE` spawning `powershell.exe`
- Large outbound byte count
- High outbound ratio
- High connection count
- Public destination IP

If VirusTotal cannot be reached, the collector records `vt_failed` and queues the
event for retry instead of pretending the event was detected. For a completely offline demo, run the
collector with `--mock-vt`.

## Train the MITRE ATT&CK tactic model

The model is trained on **UWF-ZeekData22** from the University of West Florida
(https://datasets.uwf.edu): Zeek conn logs from a cyber range in which every
connection is labelled with the MITRE ATT&CK tactic it belonged to, or "none".
Labels are mapped to the official ATT&CK catalogue bundled in
`src/ioc_nexus/data/enterprise_attack_min.json` (ATT&CK v20.1, built from MITRE's
STIX data). The old tactic name "Defense Evasion" maps to TA0005, now called "Stealth".

1. Download and prepare the data (needs internet; the parquet files are small):

   ```powershell
   .\download_attack_data.ps1
   ```

   This removes duplicate flows (UWF repeats many records), maps labels to ATT&CK IDs,
   and keeps at most 100,000 unique flows per class. Counts per tactic are written to
   `data\attack\uwf_prepared_summary.json`. To add other UWF releases with the same
   format, run `python -m ioc_nexus.attack_dataset download --dataset UWF-ZeekDataFall22`
   before preparing.

2. Train:

   ```powershell
   .\train_ml_model.ps1
   ```

   Results go to `artifacts\ml\metrics.json`: per-tactic precision/recall, confusion
   matrix, attack-vs-benign detection scores, and the tactics that were dropped.

How the model is built:

- Features describe the connection only: protocol, service, connection state, history,
  destination port class, durations, byte and packet counts. **IP addresses, source
  ports and timestamps are excluded**, so the model cannot memorise the cyber range's
  attacker machines.
- Splits (60/20/20) are grouped by Zeek `community_id`, so the same endpoints never
  appear in both training and test data.
- Balanced logistic regression and XGBoost are compared on the validation split; the
  better one is refit and tested once.
- Tactics with fewer than 50 unique flows are dropped and reported. In UWF-ZeekData22
  almost all attack flows are Reconnaissance, about 2,000 are Discovery, and every other
  tactic has a few dozen or fewer, so in practice the model distinguishes benign,
  Reconnaissance and Discovery traffic.

Where it applies: the model needs flow features, which Zeek `conn.log` records (and
UWF-style CSVs) provide. Sysmon events and TCP snapshots do not record bytes, packets or
connection state, so for those events the model is reported as unavailable and the
weighted rule score decides. Try the flow path with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\simulate_zeek_log_drop.ps1
.\.venv\Scripts\python.exe -m ioc_nexus.collector --once --mock-vt
.\score_ml_example.ps1
```

Artifacts are written under `artifacts\ml` and the data under `data\attack`; both are
ignored by Git. The model is decision support only. It must not automatically block
IOCs, isolate devices, terminate processes, or change whitelist rules.

## ATT&CK techniques (rule-based)

The tactic model predicts tactics only. Techniques come from explicit rules in
`src/ioc_nexus/technique_rules.py`, which work for every telemetry source. Each match
records the rule and the evidence behind it. Matches are labels for the analyst: they
**do not change the risk score**.

| Evidence | Technique |
|---|---|
| Office app starts PowerShell, cmd, a script host or a system binary | T1204.002 Malicious File |
| PowerShell / cmd / script host with an Office or suspicious parent, or a flagged destination | T1059.001 / T1059.003 / T1059 |
| mshta / rundll32 / regsvr32 connects to a public IP | T1218.005 / T1218.011 / T1218.010 |
| certutil connects to a public IP | T1105 Ingress Tool Transfer |
| bitsadmin connects to a public IP | T1197 BITS Jobs, T1105 |
| Script host or suspicious chain uses HTTP(S) to a VirusTotal-flagged IP | T1071.001 Web Protocols |
| 5 MB or more sent, outbound ratio 4 or more, to a VirusTotal-flagged IP | T1041 Exfiltration Over C2 Channel |
| 10 or more failed logins in 10 minutes | T1110 Brute Force |
| Internal host probes 5+ ports on one host, or one port on 10+ hosts, within 10 minutes (Zeek) | T1046 Network Service Discovery |
| External host probes 5+ ports on one internal host within 10 minutes (Zeek) | T1595 Active Scanning |
| External host probes one port on 5+ internal hosts within 10 minutes (Zeek) | T1595.001 Scanning IP Blocks |

A probe is a Zeek flow with no payload that was not answered normally (`S0`, `REJ`,
`RSTOS0`, `RSTRH`, `SH`, `SHR`). Scan detection counts probes within one collector or
monitor run, so the flows before the threshold is reached are not labelled; the candidate
IOC collects every technique seen for its IP.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m pytest --basetemp .\.tmp\pytest -p no:cacheprovider
```

## GitHub safety

Before pushing, confirm these stay ignored:

```powershell
git status --short --ignored
git check-ignore -v .env data\collector_results.jsonl data\ioc_registry.db artifacts .venv
```

Only `.env.example` should contain the placeholder key. The real VirusTotal key
belongs in local `.env` only.
