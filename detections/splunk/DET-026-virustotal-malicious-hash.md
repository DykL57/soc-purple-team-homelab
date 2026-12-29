# DET-026 — VirusTotal Malicious Hash Detected

- **ATT&CK:** N/A / Threat Intelligence
- **Primary data source:** VirusTotal enrichment (`index=virustotal`, `sourcetype=virustotal:file`)
- **Status:** Experimental

Alerts when the VirusTotal enrichment pipeline returns a malicious verdict for a
file hash seen in the lab. The enrichment is produced by a Python integration that
sends results to Splunk over HEC.

## Logic
Reads VirusTotal file results from the last 4 hours (by index time), keeps only
`vt_verdict=malicious`, and reports the hash, detection count, threat label, and
where the file was seen.

- Schedule: `23 * * * *` · Throttle: `file_hash` 5h · Severity: High

## Status note
This rule is **Experimental**: at the time of writing, the `virustotal` index
shows no events, so the enrichment pipeline has not been confirmed to be feeding
Splunk. The rule is saved and enabled, but should not be treated as validated
until the index is confirmed to populate.

## Limitations
Depends entirely on the VirusTotal integration running and on API quota. A hash
unknown to VirusTotal returns no verdict and produces no alert.
