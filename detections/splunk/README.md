# Splunk Detection Catalog

The catalog links each detection to its logic, validation evidence, limitations, and analyst guidance. Statuses describe the evidence in this lab, not production deployment readiness.

DET-021 is implemented with Elastic Security / Elastic Defend and is listed in the separate [Elastic Detection Catalog](../elastic/README.md), not as a Splunk-native detection.

| ID | Detection | Data Source | MITRE ATT&CK | Status | Documentation |
|---|---|---|---|---|---|
| DET-001 | Brute-force authentication | Windows Security 4625 / CIM Authentication | T1110 | Validated | [DET-001](DET-001-brute-force-authentication.md) |
| DET-002 | Success after failures | Windows Security 4624/4625 / CIM Authentication | T1078 | Validated | [DET-002](DET-002-success-after-failures.md) |
| DET-003 | PsExec service creation | Windows System 7045 | T1021.002, T1569.002 | Validated | [DET-003](DET-003-psexec-service-creation.md) |
| DET-004 | Risky geolocation traffic | pfSense `filterlog` | N/A / Context-dependent | Experimental | [DET-004](DET-004-risky-geolocation-traffic.md) |
| DET-005 | Vertical port scan | pfSense `filterlog` | T1046 | Validated | [DET-005](DET-005-vertical-port-scan.md) |
| DET-006 | Local Administrator SMB brute force | Windows Security 4625 | T1110.001 | Validated | [DET-006](DET-006-local-admin-smb-brute-force.md) |
| DET-007 | Encoded PowerShell | Sysmon 1 | T1059.001 | Validated | [DET-007](DET-007-encoded-powershell.md) |
| DET-008 | Windows Whoami User Discovery | Sysmon 1 | T1033 | Validated | [DET-008](DET-008-whoami-user-discovery.md) |
| DET-009 | Sliver C2 Communication | Sysmon 3 | T1071 | Validated | [DET-009](DET-009-sliver-c2-communication.md) |
| DET-010 | Suspicious Network Service Scanning | pfSense `pfsense:firewall` | T1046 | Validated | [DET-010](DET-010-suspicious-network-service-scanning.md) |
| DET-011 | Suspicious Write to Sensitive SMB Share | Windows Security 5145 | N/A / Context-dependent | Validated | [DET-011](DET-011-suspicious-write-to-sensitive-smb-share.md) |
| DET-012 | PowerShell Download Activity | Sysmon 1 | T1059.001 | Validated | [DET-012](DET-012-powershell-download-activity.md) |
| DET-013 | Browser Connection to Known Phishing Infrastructure | Sysmon 3 / pfSense | T1566.002 / Scenario-dependent | Validated / Lab-specific | [DET-013](DET-013-browser-connection-to-known-phishing-infrastructure.md) |
| DET-014 | Cross-Site Scripting (XSS) Attempt | Apache HTTP access logs (`linux_web`, `apache:access`) | T1190 / Scenario-dependent | Validated / Lab-specific | [DET-014](DET-014-cross-site-scripting-xss-attempt.md) |
| DET-015 | GoPhish Tracked Phishing Link Click | GoPhish application log (`gophish:log`) | T1566.002 / Scenario-dependent | Validated / Lab-specific | [DET-015](DET-015-gophish-tracked-phishing-link-click.md) |
| DET-016 | Path Traversal / LFI Attempt | Apache HTTP access logs (`linux_web`, `apache:access`) | T1190 / Scenario-dependent | Validated / Lab-specific | [DET-016](DET-016-path-traversal-lfi-attempt.md) |
| DET-017 | Suspicious DNS Beaconing | Zeek DNS JSON (`zeek:dns:json`) | T1071.004 | Validated | [DET-017](DET-017-suspicious-dns-beaconing.md) |
| DET-018 | Beaconing / C2 Communication | Zeek `conn`/`dns` JSON and cached VirusTotal context | T1071 | Validated / Lab-specific | [DET-018](DET-018-beaconing-c2-communication.md) |
| DET-019 | Correlated Suspicious SMB Authentication Activity | Suricata EVE + Zeek `conn` JSON | T1021.002 | Validated | [DET-019](DET-019-correlated-suspicious-smb-authentication-activity.md) |
| DET-020 | Suspicious PowerShell DNS External Connection | Sysmon Event IDs 1/3 + Zeek DNS JSON | T1059.001 / T1071.004 | Validated | [DET-020](DET-020-suspicious-powershell-dns-external-connection.md) |
| DET-022 | Behavioral Active Directory Reconnaissance | Sysmon Event ID 3 + Zeek connection JSON + DC01 Event 5145 | T1087.002 / T1069.002 | Validated | [DET-022](DET-022-behavioral-active-directory-reconnaissance.md) |
| DET-025 | Kerberoasting (RC4 service ticket, mass SPN requests, SPN enumeration) | Windows Security 4769 + Sysmon 1 / 4688 | T1558.003 | Validated | [DET-025](DET-025-kerberoasting.md) |
| DET-026 | VirusTotal Malicious Hash Detected | VirusTotal enrichment (`index=virustotal`) | N/A / Threat Intel | Experimental | [DET-026](DET-026-virustotal-malicious-hash.md) |
| DET-027 | Known Malicious Hash Seen in Sysmon | Sysmon file hashes + VirusTotal verdict | N/A / Threat Intel | Experimental | [DET-027](DET-027-known-malicious-hash-sysmon.md) |
| DET-033 | Password Spraying | Windows Security 4625 (win_dc + windows) | T1110.003 | Validated | [DET-033](DET-033-password-spraying.md) |

[Return to the project overview](../../README.md)
