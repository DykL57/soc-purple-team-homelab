# DET-027 — Known Malicious Hash Seen in Sysmon

- **ATT&CK:** N/A / Threat Intelligence
- **Primary data source:** Sysmon file hashes (`index=sysmon`) correlated with VirusTotal verdicts
- **Status:** Experimental

Correlates file hashes observed in Sysmon telemetry against hashes VirusTotal has
flagged as malicious — detecting execution or presence of a known-bad file on an
endpoint.

## Logic
Takes Sysmon events carrying a `SHA256` in the last 4 hours (by index time) and
matches them against a subsearch of VirusTotal hashes with a malicious verdict
(90-day lookback). Reports host, hash, file paths and users.

- Schedule: `28 * * * *` · Throttle: `host, file_hash` 5h · Severity: High

## Status note
**Experimental** for the same reason as DET-026: the `virustotal` index currently
shows no events, so the subsearch has no threat intel to match against. Confirm the
VirusTotal pipeline is populated before marking this Validated.

## Limitations
Only catches hashes VirusTotal already knows and has flagged. A novel or renamed
sample with an unknown hash is not covered.
