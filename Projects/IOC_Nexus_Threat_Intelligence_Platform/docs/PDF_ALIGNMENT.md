# Code changes and technical overview alignment

This note records what changed in versions 1.1.0 and 1.2.0 and what the technical
overview PDF should say so that the document and the code match.

## Version 1.2.0: MITRE ATT&CK model replaces synthetic training data

- The synthetic data generator and the two synthetic models (severity, attack type) are
  removed. The ML layer is now one classifier trained on **UWF-ZeekData22**, real Zeek
  conn logs from a university cyber range labelled with MITRE ATT&CK tactics.
- Labels and predictions use official ATT&CK tactic IDs, names and links from a bundled
  extract of MITRE's STIX data (ATT&CK v20.1). In v20.1, TA0005 "Defense Evasion" is
  named "Stealth" and TA0112 "Defense Impairment" is new; older labels are mapped.
- The model reads network-flow features only (no IPs), and applies to Zeek conn records.
  Sysmon and TCP-snapshot events have no flow features, so the rule score decides there.
- The model can raise the rule score toward the predicted tactic's lifecycle severity
  but cannot lower it.
- Candidate IOCs store the ATT&CK tactic ID and name.

## Now implemented as the overview describes

| Overview section | Now in the code |
|---|---|
| 3. Data collection | Sysmon Event ID 3 is read directly (`windows_monitor --source sysmon`); TCP snapshots remain as a fallback. |
| 4.2 Deduplication | VirusTotal answers are cached persistently (`data/vt_cache.db`, 24 h TTL), so an IP is not re-queried after restarts. `--max-new-ips` works in the monitor and the collector. |
| 6. Correlation | `correlation.py` implements source, historical, temporal and relationship correlation. VirusTotal engines count as one provider, not independent confirmations. |
| 7. Risk assessment | The weighted formula R = 0.30D + 0.20P + 0.20C + 0.15T + 0.10H + 0.05L with bands 25 / 50 / 75 is the rule score. Weights and thresholds are loaded from a policy and validated (must sum to 1). |
| 8. Record generation | Records keep provenance (`observation_source`), first/last seen, lookup time, cache flag, factor values, weights, contributions, missing data and intelligence state. |
| 11. Security | API keys stay in `.env`; a local request budget respects VirusTotal rate limits; failures are logged and retried; the API no longer lets a caller choose which model file is loaded. |
| 12. Limitations | "No detections", "no data" and "request failed" are separate states (`intel_state`). Every lookup is timestamped. Unmeasured telemetry fields are listed instead of guessed. |

## Bugs fixed

1. Collector: events whose VirusTotal lookup failed were never retried (the file hash was
   marked processed). They now go to a retry queue with backoff.
2. Time zones: monitor timestamps are UTC but working hours are local. After-hours checks now
   convert to the asset's time zone (`timezone` field, `IOC_NEXUS_TIMEZONE`, or the PC's zone).
3. Live monitor sent fixed placeholder values for connection counts. They are now computed
   from a 10-minute window; fields that cannot be measured are marked as unmeasured.
4. History never grew. Every successful analysis is now stored in `data/observations.db`.
   Failed lookups are not stored, so retries are not double-counted.
5. powershell.exe, cmd.exe, rundll32.exe and regsvr32.exe were whitelisted by default. Only
   business applications are whitelisted now; system binaries are a risk signal.
6. The model bundle was re-loaded from disk for every event, and a new service was created for
   every connection. Both are now reused.
7. `/detect-attack` and `/model/status` accepted any `model_path`; joblib files can run code
   when loaded. The path now comes only from `IOC_NEXUS_MODEL_PATH`.
8. Candidate IOCs: previously approved IPs and analyst-rejected IPs (with still no malicious
   VirusTotal verdicts) no longer create new candidates. The `source` field now says
   `hybrid_rule_ml` or `rule_engine` instead of always `local_ml_detection`.

## Changes to make in the PDF

1. **Section 7 worked example:** with D=90, P=85, C=80, T=95, H=70, L=60 the result is
   27 + 17 + 16 + 14.25 + 7 + 3 = **84.25**, not 83.25. Also update the JSON example in
   section 8 (`"score": 84.25`).
2. **Section 7 band label:** the code calls the 25-49 band **Medium**, not Moderate (the code's
   severity labels are low / medium / high / critical).
3. **Section 7 factor definitions:** describe how each factor is computed (see the table in
   the README, "Risk scoring").
4. **Section 10 technologies:** API communication uses **httpx**, not requests. Add FastAPI
   (API), Streamlit (dashboard), scikit-learn / XGBoost (ML) and SQLite stores.
5. **Missing components:** the overview does not mention the ATT&CK tactic model
   (UWF-ZeekData22 training data, flow features, grouped splits, dropped rare tactics),
   the hybrid decision (model can only raise the score, clean-VirusTotal caps), internal
   asset context, or the analyst approval workflow. These are core features and should get
   their own section.
6. **Section 4.2:** `--max-new-ips` limits *new, uncached* VirusTotal lookups per cycle or
   pass; the rest are deferred, not dropped.
7. **Section 6:** only one external provider is integrated, so source correlation compares
   VirusTotal with local endpoint telemetry. Additional providers remain future work.
8. **ATT&CK version:** say which ATT&CK version the labels use (v20.1) and that the
   training labels come from UWF's mission logs.

## Known limits worth stating in the defense

- The weights, saturation scales and thresholds are a starting policy, not calibrated on
  real labelled data.
- The rule score is intelligence-centred: with a clean VirusTotal result, local behaviour can
  add at most 8 points (40% of C). The ATT&CK model can raise the score only for flow
  records (Zeek conn logs), so a strong local-only attack seen through Sysmon scores low.
- The ATT&CK model learns from one cyber range. In UWF-ZeekData22 nearly every attack
  flow is Reconnaissance, about 2,000 are Discovery, and the other tactics have a few
  dozen flows or fewer, so only benign / Reconnaissance / Discovery can be learned. Some
  Reconnaissance flows (for example DNS lookups) look identical to benign traffic, which
  limits accuracy. Performance on another network is unknown.
- The model needs flow features, which the live Windows sources do not provide.
- Live sources cannot measure bytes sent or failed logins per connection.
