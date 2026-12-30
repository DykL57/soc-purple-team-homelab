# SOC & Purple Team Home Lab

## Overview

This repository documents a segmented, enterprise-style home lab used to practice SOC operations, adversary simulation, SIEM engineering, detection validation, vulnerability management, infrastructure monitoring, DFIR, endpoint investigation, threat-intelligence management, incident-response case management, and security analysis/enrichment. It demonstrates how telemetry and security platforms are deployed and evaluated in a controlled environment, with verified capabilities and known limitations preserved.

> Core SIEM platform: **Splunk Enterprise**. Suricata is deployed on pfSense, and its EVE JSON ingestion path to Splunk is active and validated.

> **Public sanitization:** This repository represents an isolated cybersecurity home lab. Documented IP addresses are private lab addressing unless explicitly stated otherwise, and all identities are lab/test accounts. Screenshots and evidence are reviewed before publication; credentials, secrets, public endpoints, and sensitive operational information are intentionally excluded.

## 🤖 New: AI-Assisted SOC Triage

I connected local and cloud LLMs to this lab's Splunk through the Splunk MCP Server and had them investigate a real brute-force alert, scored against my own manual investigation.

→ **[ai-soc-triage-lab](https://github.com/DykL57/ai-soc-triage-lab)**: five evals, a least-privilege AI identity, and what the AI got right and wrong.

## ☁️ New: AWS Cloud Detection Lab

ATT&CK-mapped CloudTrail detections in Splunk, built purple-team style: simulate, detect, tune against a real baseline, document the limitations.

→ **[aws-cloud-detection-lab](https://github.com/DykL57/aws-cloud-detection-lab)**: six detections (DET-028–DET-032 and a behavioral DET-034), a simulated-attacker investigation, and honest tuning notes.

## 🔀 New: Splunk Distributed Migration

Migrated the lab's single Splunk instance to a distributed search-head / indexer architecture: a dedicated indexer (IDX01) as a search peer, SPLUNK01 as search head, deployment server, and license manager, with Splunk authentication moved to Active Directory over LDAPS.

→ **[splunk-distributed-migration-lab](https://github.com/DykL57/splunk-distributed-migration-lab)**: the migration steps, configuration, and validation.

## Quick Navigation

- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Detection Engineering](#detection-engineering)
- [Featured Detection Case Studies](#featured-detection-case-studies)
- [Current Status / Known Limitations](#current-status--known-limitations)
- [Roadmap](#roadmap)
- [AI-Assisted SOC Triage ↗](https://github.com/DykL57/ai-soc-triage-lab)
- [AWS Cloud Detection Lab ↗](https://github.com/DykL57/aws-cloud-detection-lab)

## Architecture

The lab is segmented into dedicated infrastructure, endpoint, offensive-security, deception, phishing-simulation, and isolated malware-analysis networks.

![SOC Purple Team Lab — Network Zones](screenshots/Network-Architecture-Zones-dark.png)

*Zone-level overview. See the detailed per-host diagram below.*

![Home SOC Purple Team Lab Architecture](screenshots/Network-Architecture-Diagram_12-dark.png)

Alternative light presentation: [Network-Architecture-Diagram_12.png](screenshots/Network-Architecture-Diagram_12.png).

### Architecture at a Glance

- **VMnet3 — 10.0.20.0/24:** Infrastructure / Servers / SIEM
- **VMnet4 — 10.0.30.0/24:** Windows Clients
- **VMnet6 — 10.0.50.0/24:** Red Team / Targets / Simulation
- **VMnet7 — 10.0.60.0/24:** Honeypot / Deception
- **VMnet9 — 10.0.90.0/24:** Isolated Malware Analysis

The environment contains **26 active systems**: pfSense and 25 hosts/VMs. pfSense segments the routed lab zones; Splunk Enterprise remains the central SIEM; Elastic Security provides an additional endpoint-detection and analysis platform; ZEEK01 provides partial passive network monitoring; and Greenbone/OpenVAS, Zabbix, Velociraptor, MISP, TheHive, and Cortex extend the lab into vulnerability management, infrastructure monitoring, DFIR, threat intelligence, incident-response case management, and security analysis/enrichment. pfSense's WAN receives a private RFC1918 address from the upstream router, which provides Internet-facing NAT.

> The zone-level diagram above reflects the current 26-system, distributed-Splunk architecture. Diagram_12 is the detailed per-host diagram and predates the IDX01 addition. Diagram_11 is preserved as the historical 23-system snapshot, and Diagram_10 and earlier diagrams remain preserved as earlier historical versions. The [ASCII architecture](docs/lab-architecture-ascii.md) provides the corresponding text reference.

> VMnet9 is intentionally isolated with no gateway, no pfSense connectivity, no Internet access, and no Splunk connectivity.

For a text-based and version-control-friendly representation, see [`docs/lab-architecture-ascii.md`](docs/lab-architecture-ascii.md).

## What I Built

- Active Directory domain services and DNS on Windows Server 2022
- Two domain-joined Windows endpoints with Sysmon and Splunk Universal Forwarder
- pfSense routing, firewall policy, DHCP, and Suricata IDS/IPS across segmented zones
- Splunk Enterprise pipelines for Windows telemetry, pfSense syslog, and Suricata EVE JSON
- Splunk authentication integrated with Active Directory over LDAPS, with role mapping against DC01
- Index-time data controls on IDX01: nullQueue filtering to drop noise, SEDCMD masking of sensitive fields, routing of PowerShell 4104 script-block events to a restricted index, and HEC tokens scoped to allowed indexes
- A Linux-based internal mail stack using Postfix, Dovecot, Thunderbird, internal TLS, and Splunk mail telemetry
- An internal GoPhish simulation integrated with MAIL-SRV01 and validated through GoPhish, Sysmon, pfSense, and Splunk
- An Apache telemetry pipeline from WEB-APP01 to Splunk Enterprise for controlled web-attack detection engineering
- A dual-interface Zeek NDR sensor that forwards JSON telemetry from passive VMnet6 observation to Splunk Enterprise through a management-only VMnet3 path
- An Elastic Security and Elastic Defend endpoint-detection workflow using ELASTIC-SRV01 and the controlled WIN-EDR01 validation endpoint
- Active Greenbone/OpenVAS vulnerability-management, Zabbix infrastructure-monitoring, Velociraptor DFIR, and MISP threat-intelligence platforms on the infrastructure network
- Active TheHive incident-response/case-management and Cortex analysis/enrichment systems with validated TheHive-to-Cortex integration
- An isolated malware-analysis network with local fake DNS and Internet-service simulation
- 26 documented detections—DET-001 through DET-020, DET-022, DET-025 through DET-027, and DET-033 in Splunk, plus DET-021 in Elastic Security
- CIM-based `tstats` searches for authentication use cases and documented raw-search fallbacks where field mappings are incomplete

## Key Project Highlights

- Documented 26 detections spanning authentication, lateral movement, reconnaissance, network activity, PowerShell execution, user discovery, command-and-control communication, sensitive SMB-share writes, PowerShell download activity, phishing-simulation infrastructure, tracked GoPhish link interaction, XSS-like HTTP requests, path traversal / LFI-like requests, DNS-query periodicity, Zeek-based beaconing analysis, cross-sensor correlation, behavioral Active Directory reconnaissance, Elastic Defend suspicious encoded PowerShell coverage, Kerberoasting (RC4 service tickets and SPN enumeration), and threat-intelligence hash matching via VirusTotal.
- Identified 759 distinct destination ports touched in one minute during controlled vertical-scan validation.
- Captured 2,651 failed SMB logons against a local Administrator account and documented the Windows RID 500 lockout limitation.
- Investigated stale GeoLite2 results, confirmed the observed hits as false positives, and added VirusTotal enrichment to the existing search workflow.
- Deployed Cowrie in a dedicated DECEPTION zone and resolved a multi-layer Splunk ingestion issue involving filesystem access, temporary monitor configurations, and newline-delimited JSON event breaking; final validation returned 23 individual events with extracted fields.
- Built an internal Postfix/Dovecot mail workflow and safe GoPhish campaign, then correlated the recipient's Microsoft Edge connection across Sysmon Event ID 3 and pfSense using the complete network tuple and time proximity.
- Deployed ZEEK01 with separate management and passive-sensor interfaces, validated Zeek JSON ingestion and custom Notice telemetry, and built DET-018 around timing regularity, DNS context, and cached VirusTotal enrichment.
- Validated the Suricata EVE JSON pipeline from pfSense through syslog-ng over TCP/5515 to Splunk, including field extraction, a controlled HTTP marker, and a controlled SID 2017061 alert test.
- Expanded the active lab from 19 to 23 systems with dedicated vulnerability-management, infrastructure-monitoring, DFIR/endpoint-investigation, and threat-intelligence capabilities while keeping unverified integrations explicitly out of scope.
- Expanded the active lab from 23 to 25 systems with separate TheHive and Cortex deployments, validated web access, a successful Cortex `TestAnalyzer_1_0` execution, and validated high-level TheHive-to-Cortex integration.
- Migrated the lab to a distributed Splunk architecture by adding a dedicated indexer (IDX01) as a search peer, with SPLUNK01 as the search head, deployment server, and license manager; all current index data lands on IDX01.
- Identified a Sysmon `NetworkConnect` include-rule visibility gap and a pfSense prefix-dependent parsing failure, corrected both, and repeated the activity to validate final telemetry rather than treating missing events as missing activity.
- Preserved root-cause findings for CIM mapping, Windows log placement, DHCP configuration, timestamps, and WAN stability in [Lab Engineering Notes](docs/lab-engineering-notes.md).

## Technology Stack

| Component | Purpose |
|---|---|
| Windows Server 2022 | Active Directory Domain Services and DNS |
| Windows 10 endpoints | Domain-joined detection targets |
| Splunk Enterprise | Log aggregation, SPL searches, and alerting |
| Splunk Universal Forwarder + Sysmon | Endpoint telemetry collection |
| Splunk CIM Add-on | Authentication data-model normalization |
| Elastic Stack / Elastic Security | Additional endpoint telemetry analysis, investigation, and alerting on ELASTIC-SRV01 |
| Elastic Agent / Elastic Defend | Process, PowerShell, network, and file telemetry from the controlled WIN-EDR01 endpoint |
| pfSense CE 2.8.1 | Routing, firewalling, DHCP, and syslog |
| Suricata | IDS/IPS on pfSense with validated EVE JSON ingestion to Splunk over syslog-ng TCP/5515 |
| Zeek 8.0.10 LTS / ZeekControl 2.6.0-31 | Passive network monitoring on ZEEK01 with JSON telemetry forwarded to Splunk; partial VMnet6 visibility |
| Greenbone / OpenVAS | Vulnerability scanning and vulnerability-management capability on GREENBONE01; scan targets, credentials, schedules, and integrations are not yet documented |
| Zabbix | Infrastructure, host, service, and availability monitoring on ZABBIX01; agent coverage and integrations are not yet documented |
| Velociraptor | DFIR, endpoint visibility, threat hunting, and artifact collection on VELOCIRAPTOR01; client coverage and integrations are not yet documented |
| MISP | Threat-intelligence, IOC-management, and sharing capability on MISP01; feeds, automation, and integrations are not yet documented |
| TheHive | Incident response, case management, and SOC investigation management on THEHIVE01; TheHive service, Cassandra, Elasticsearch, and web access are operational |
| Cortex | Security analysis, analyzer execution, and enrichment on CORTEX01; web access, analyzer catalog availability, `TestAnalyzer_1_0`, and TheHive integration are validated |
| Postfix | Internal SMTP transport, queueing, and local message delivery on MAIL-SRV01 |
| Dovecot | IMAP/IMAPS access to Linux-local lab mailboxes |
| Thunderbird | Mail client used by the controlled recipient on WIN-CL01 |
| GoPhish | Authorized internal phishing-simulation platform; no credentials collected |
| Apache HTTP Server | WEB-APP01 access telemetry for controlled web-attack detection engineering |
| Cowrie | SSH/Telnet deception, credential capture, and attacker command/session telemetry |
| Sliver | Controlled command-and-control simulation for authorized Purple Team validation |
| REMnux + dnsmasq + INetSim | Isolated malware-analysis support, fake DNS, and simulated Internet services |
| Kali Linux | Controlled attack-simulation platform |
| VMware Workstation | Virtualization and network segmentation |

## Network / Security Zones

| Network / zone | Subnet / gateway | pfSense connection | Connected systems | Purpose |
|---|---|---|---|---|
| VMnet0 | WAN / upstream | pfSense WAN | pfSense | Upstream connectivity |
| VMnet3 | `10.0.20.0/24` | pfSense | Rocky Linux 64-bit (Splunk), IDX01, linux-srv01, DC01, MAIL-SRV01, ZEEK01 (`ens33`), ELASTIC-SRV01, GREENBONE01, ZABBIX01, VELOCIRAPTOR01, MISP01, THEHIVE01, CORTEX01 | Servers, infrastructure, mail, SIEM, endpoint security, vulnerability management, monitoring, DFIR, threat intelligence, incident response, security enrichment, and ZEEK01 management |
| VMnet4 | `10.0.30.0/24` | pfSense | WIN-CL01, WIN-CL02 | Windows client network |
| VMnet6 | `10.0.50.0/24`; gateway `10.0.50.1` | pfSense OPT2 | KALI-OPS01, WEB-APP01, FILE-SRV01, WIN-REDTEAM01, WIN-EDR01, C2-SLIVER01, PHISH-GOPHISH; ZEEK01 `ens34` observes passively with no IP | RED_NET, simulation infrastructure, endpoint detection testing, security testing, and partial passive monitoring |
| VMnet7 | `10.0.60.0/24`; gateway `10.0.60.1` | pfSense DECEPTION | LINUX-HONEYPOT01 | DECEPTION zone for isolated honeypot services |
| VMnet9 | `10.0.90.0/24`; no gateway | None | SANDBOX01, REMNUX01 | Isolated malware analysis, detonation, and simulated network services |

## Lab Systems

| # | Machine / VM | Operating System | Primary Role | VMware Network | Network / Subnet | Known IP | Zone / Purpose | Status |
|---|---|---|---|---|---|---|---|---|
| 1 | pfSense | pfSense / FreeBSD | Firewall, router, segmentation, DHCP, Suricata | VMnet0, VMnet3, VMnet4, VMnet6, VMnet7 | WAN + `10.0.20.0/24` + `10.0.30.0/24` + `10.0.50.0/24` + `10.0.60.0/24` | Multiple interfaces | Core network / firewall | Active |
| 2 | SPLUNK01 (Rocky Linux 64-bit) | Rocky Linux | Splunk Search Head / Deployment Server / License Manager | VMnet3 | `10.0.20.0/24` | `10.0.20.100` | SIEM / search / management | Active |
| 3 | linux-srv01 | Ubuntu Server | Linux server, SSH, Apache, Syslog, Splunk UF | VMnet3 | `10.0.20.0/24` | `10.0.20.41` | Server / monitoring | Active |
| 4 | DC01 | Windows Server | Active Directory / Domain Controller / DNS / Splunk Deployment Client | VMnet3 | `10.0.20.0/24` | `10.0.20.10` | Infrastructure / AD | Active |
| 5 | WIN-CL01 | Windows | Domain / endpoint client | VMnet4 | `10.0.30.0/24` | `10.0.30.100` | Windows client zone | Active |
| 6 | WIN-CL02 | Windows | Domain / endpoint client | VMnet4 | `10.0.30.0/24` | `10.0.30.101` | Windows client zone | Active |
| 7 | KALI-OPS01 | Kali Linux 2026.2 | Offensive security / attack workstation | VMnet6 | `10.0.50.0/24` | `10.0.50.60` | Red Team | Active |
| 8 | FILE-SRV01 | Windows Server | File server / lab target | VMnet6 | `10.0.50.0/24` | `10.0.50.105` | Red / target services | Active |
| 9 | WEB-APP01 | Ubuntu Server | Apache + MariaDB / web application target | VMnet6 | `10.0.50.0/24` | `10.0.50.102` | Red / target services | Active |
| 10 | WIN-REDTEAM01 | Windows 11 Pro | Windows Red Team workstation / Sysmon telemetry target | VMnet6 | `10.0.50.0/24` | `10.0.50.50` | Red Team | Active |
| 11 | LINUX-HONEYPOT01 | Ubuntu Server | Cowrie honeypot / deception host / attacker-session telemetry | VMnet7 | `10.0.60.0/24` | `10.0.60.10` | Honeypot / Deception Zone | Active |
| 12 | C2-SLIVER01 | Linux Server | Sliver C2 server / Red Team command-and-control infrastructure | VMnet6 | `10.0.50.0/24` | `10.0.50.61` | Red Team / C2 | Active |
| 13 | REMNUX01 | REMnux / Linux | Malware-analysis support, dnsmasq, INetSim, fake Internet, and DNS simulation | VMnet9 | `10.0.90.0/24` | `10.0.90.20` | Malware Analysis / Simulation Services | Active |
| 14 | SANDBOX01 | Windows | Isolated malware-analysis workstation / detonation and behavioral-analysis target | VMnet9 | `10.0.90.0/24` | `10.0.90.10` | Malware Analysis Sandbox | Active |
| 15 | MAIL-SRV01 | Ubuntu Server | Postfix SMTP, Dovecot IMAP/IMAPS, Linux-local mailboxes, TLS, Splunk UF | VMnet3 | `10.0.20.0/24` | `10.0.20.30` | Internal mail / telemetry | Active |
| 16 | PHISH-GOPHISH | Ubuntu Server | GoPhish internal phishing-simulation platform | VMnet6 | `10.0.50.0/24` | `10.0.50.70` | Purple Team simulation infrastructure | Active |
| 17 | ZEEK01 | Ubuntu 26.04 LTS | Zeek NDR sensor / Splunk Universal Forwarder | VMnet3 (`ens33`), VMnet6 (`ens34`) | Management: `10.0.20.0/24`; passive sensor: VMnet6 | `10.0.20.118` on `ens33`; no IP on `ens34` | Management / partial passive RED_NET visibility | Active |
| 18 | ELASTIC-SRV01 | Ubuntu Server 26.04 LTS | Elastic Stack / Elastic Security / Fleet Server | VMnet3 | `10.0.20.0/24` | `10.0.20.50` | Endpoint security management / analysis | Active |
| 19 | WIN-EDR01 | Windows | Windows EDR test endpoint / Elastic Agent / Elastic Defend | VMnet6 | `10.0.50.0/24` | `10.0.50.111` | Controlled endpoint detection validation | Active |
| 20 | GREENBONE01 | Ubuntu Server | Greenbone / OpenVAS vulnerability scanner and vulnerability management | VMnet3 | `10.0.20.0/24` | `10.0.20.120` | Vulnerability management / security assessment | Active |
| 21 | ZABBIX01 | Ubuntu Server | Zabbix Server / infrastructure, host, service, and availability monitoring | VMnet3 | `10.0.20.0/24` | `10.0.20.121` | Infrastructure monitoring / lab health | Active |
| 22 | VELOCIRAPTOR01 | Ubuntu Server | Velociraptor Server / DFIR / endpoint visibility / threat hunting / artifact collection | VMnet3 | `10.0.20.0/24` | `10.0.20.122` | DFIR / threat hunting / endpoint investigation | Active |
| 23 | MISP01 | Ubuntu Server | MISP threat-intelligence platform / IOC management / sharing | VMnet3 | `10.0.20.0/24` | `10.0.20.123` | Threat intelligence / IOC management | Active |
| 24 | THEHIVE01 | Ubuntu Server | TheHive incident response / case management / SOC investigation management | VMnet3 | `10.0.20.0/24` | `10.0.20.124` | Incident response / case management | Active |
| 25 | CORTEX01 | Ubuntu Server | Cortex analysis / analyzer execution / security enrichment | VMnet3 | `10.0.20.0/24` | `10.0.20.125` | Security analysis / enrichment | Active |
| 26 | IDX01 (Rocky Linux) | Rocky Linux | Splunk Indexer / search peer — active data indexing | VMnet3 | `10.0.20.0/24` | `10.0.20.101` | SIEM / indexing | Active |

### Network Segmentation Summary

```text
VMnet3 / 10.0.20.0/24
└── Infrastructure / Servers / SIEM
    ├── Splunk Enterprise
    ├── IDX01 (Splunk indexer / search peer)
    ├── DC01
    ├── linux-srv01
    ├── MAIL-SRV01
    ├── ZEEK01 ens33 (management)
    ├── ELASTIC-SRV01 (Elastic Security / Fleet Server)
    ├── GREENBONE01 (Greenbone / OpenVAS)
    ├── ZABBIX01 (infrastructure monitoring)
    ├── VELOCIRAPTOR01 (DFIR / endpoint investigation)
    ├── MISP01 (threat intelligence / IOC management)
    ├── THEHIVE01 (incident response / case management)
    └── CORTEX01 (analysis / enrichment)

VMnet4 / 10.0.30.0/24
└── Windows Clients
    ├── WIN-CL01
    └── WIN-CL02

VMnet6 / 10.0.50.0/24
└── Red Team / Targets / C2
    ├── KALI-OPS01
    ├── WIN-REDTEAM01
    ├── FILE-SRV01
    ├── WEB-APP01
    ├── C2-SLIVER01
    ├── PHISH-GOPHISH
    ├── WIN-EDR01 (Elastic Agent / Elastic Defend)
    └── ZEEK01 ens34 (passive sensor; no IP or gateway)

VMnet7 / 10.0.60.0/24
└── Honeypot / Deception
    └── LINUX-HONEYPOT01

VMnet9 / 10.0.90.0/24 (isolated; no gateway or routed connection)
└── Malware Analysis
    ├── REMNUX01
    └── SANDBOX01
```

VMnet9 is separate from pfSense and every routed lab zone. It has no default gateway, host virtual adapter, Internet route, Splunk path, or cross-zone connectivity. REMNUX01 supplies local fake DNS and simulated network services only to SANDBOX01.

## Telemetry & Logging Pipeline
> As of the distributed migration, SPLUNK01 (`10.0.20.100`) is the search head, deployment server, and license manager, and IDX01 (`10.0.20.101`) is the indexer where all current telemetry is indexed. The `10.0.20.100:9997` targets in the pipeline diagram below predate the migration and represent the indexing tier, which is now IDX01.

```text
Windows Security/System logs + Sysmon
                │
       Splunk Universal Forwarder
                │
                ├──────────────► Splunk Enterprise
                │
linux-srv01 Syslog + Splunk Universal Forwarder ──► Splunk Enterprise

Splunk Deployment Server (`10.0.20.100`) ──► DC01 Deployment Client

pfSense firewall/system/DHCP ──► UDP 5514 syslog

Suricata on pfSense ──► EVE JSON ──► syslog-ng ──► TCP/5515 ──► Splunk Enterprise
                                                        `index=suricata`, `sourcetype=suricata:eve`

ZEEK01 (`10.0.20.118` on `ens33` / VMnet3 management)
    ├─ `ens34` / VMnet6 ─► passive observation only (no IP or gateway)
    └─ Zeek JSON logs ─► Splunk Universal Forwarder 10.4.3
                              └─ TCP/9997 ─► Splunk Enterprise (`index=zeek`)
                                  ├─ `zeek:conn:json`   ├─ `zeek:dns:json`
                                  ├─ `zeek:http:json`   ├─ `zeek:ssl:json`
                                  ├─ `zeek:files:json`  └─ `zeek:notice:json`

MAIL-SRV01 (`10.0.20.30`)
    ├─ Postfix + Dovecot `mail.log` ─► Splunk Universal Forwarder
    │                                      └─► Splunk Enterprise (`index=mail`)
    └─ IMAPS/SMTP ─► Thunderbird on WIN-CL01

PHISH-GOPHISH (`10.0.50.70`)
    ├─ SMTP ─► MAIL-SRV01 / Postfix ─► Linux-local recipient mailbox
    ├─ HTTP TCP/80 ◄─ Microsoft Edge on WIN-CL01
                           ├─ Sysmon Event ID 3 ─► Splunk Enterprise
                           └─ pfSense firewall flow ─► Splunk Enterprise
    └─ `gophish.log` ─► Splunk Universal Forwarder ─► Splunk Enterprise
                            (`index=gophish`, `sourcetype=gophish:log`)

WEB-APP01 (`10.0.50.102`)
    └─ Apache `/var/log/apache2/access.log` ─► Splunk Universal Forwarder
                                                └─ TCP/9997 ─► Splunk Enterprise (`10.0.20.100`)
                                                                   `index=linux_web`, `sourcetype=apache:access`

KALI-OPS01 (`10.0.50.60`)
    └─ SSH TCP/2222 ─► LINUX-HONEYPOT01 / Cowrie (`10.0.60.10`)
                           └─ `cowrie.json` ─► Splunk Universal Forwarder
                                                  └─ TCP/9997 ─► Splunk Enterprise (`10.0.20.100`)
                                                                     `index=honeypot`, `sourcetype=cowrie:json`

Isolated VMnet9 operational flow (no external or SIEM connection):
SANDBOX01 (`10.0.90.10`) ── fake DNS/network requests ──► REMNUX01 (`10.0.90.20`)
REMNUX01 ── dnsmasq / INetSim responses ──► SANDBOX01
```

```text
WIN-EDR01 (`10.0.50.111`) ── Elastic Agent / Elastic Defend telemetry ──► ELASTIC-SRV01 (`10.0.20.50`)
                                                                                   └─ Elastic Security / Kibana
```

Windows telemetry is stored in dedicated Splunk indexes. The Splunk Enterprise host also acts as the Deployment Server, with DC01 documented as a Deployment Client. linux-srv01 provides Syslog and Splunk Universal Forwarder telemetry. MAIL-SRV01 forwards Postfix and Dovecot mail telemetry to `index=mail`; the mailboxes are Linux-local and are not represented as Active Directory-integrated. PHISH-GOPHISH forwards GoPhish operational telemetry through Splunk Universal Forwarder to `10.0.20.100:9997`, using `index=gophish` and `sourcetype=gophish:log`. ZEEK01 forwards Zeek JSON telemetry to `index=zeek` over its VMnet3 management interface; its no-IP `ens34` interface observes VMnet6 passively. pfSense forwards firewall, system, and DHCP events for traffic that traverses pfSense. Suricata EVE JSON is read by syslog-ng and sent over TCP/5515 to `index=suricata` with `sourcetype=suricata:eve`; both HTTP telemetry and a controlled IDS signature alert were validated end to end. Cowrie JSON telemetry is forwarded from LINUX-HONEYPOT01 to Splunk over TCP/9997. Separately, WIN-EDR01 forwards Elastic Agent and Elastic Defend endpoint telemetry to ELASTIC-SRV01 for Elastic Security analysis; no Splunk-to-Elastic integration is claimed. VMnet9 has no Splunk or Elastic connection; its fake-service traffic remains inside the isolated malware-analysis network. See [Suricata to Splunk Ingestion Validation](docs/suricata-splunk-ingestion-validation.md) and [ELASTIC-SRV01 / WIN-EDR01 deployment and telemetry](docs/elastic-srv01-win-edr01-deployment-and-telemetry.md).

## Detection Engineering

> Detection IDs are allocated sequentially across the lab as detections are built, not grouped by platform. DET-028–DET-032 and DET-034 are AWS CloudTrail detections and live in the [aws-cloud-detection-lab](https://github.com/DykL57/aws-cloud-detection-lab) repo.

| ID | Detection | Primary data source | MITRE ATT&CK | Status |
|---|---|---|---|---|
| [DET-001](detections/splunk/DET-001-brute-force-authentication.md) | Brute-force authentication | Windows Security 4625 / CIM Authentication | T1110 | Validated |
| [DET-002](detections/splunk/DET-002-success-after-failures.md) | Success after failures | Windows Security 4624/4625 / CIM Authentication | T1078 | Validated |
| [DET-003](detections/splunk/DET-003-psexec-service-creation.md) | PsExec service creation | Windows System 7045 | T1021.002, T1569.002 | Validated |
| [DET-004](detections/splunk/DET-004-risky-geolocation-traffic.md) | Risky geolocation traffic | pfSense `filterlog` | N/A / Context-dependent | Experimental |
| [DET-005](detections/splunk/DET-005-vertical-port-scan.md) | Vertical port scan | pfSense `filterlog` | T1046 | Validated |
| [DET-006](detections/splunk/DET-006-local-admin-smb-brute-force.md) | Local Administrator SMB brute force | Windows Security 4625 | T1110.001 | Validated |
| [DET-007](detections/splunk/DET-007-encoded-powershell.md) | Encoded PowerShell | Sysmon 1 | T1059.001 | Validated |
| [DET-008](detections/splunk/DET-008-whoami-user-discovery.md) | Windows Whoami User Discovery | Sysmon 1 | T1033 | Validated |
| [DET-009](detections/splunk/DET-009-sliver-c2-communication.md) | Sliver C2 Communication | Sysmon 3 | T1071 | Validated |
| [DET-010](detections/splunk/DET-010-suspicious-network-service-scanning.md) | Suspicious Network Service Scanning | pfSense `pfsense:firewall` | T1046 | Validated |
| [DET-011](detections/splunk/DET-011-suspicious-write-to-sensitive-smb-share.md) | Suspicious Write to Sensitive SMB Share | Windows Security 5145 | N/A / Context-dependent | Validated |
| [DET-012](detections/splunk/DET-012-powershell-download-activity.md) | PowerShell Download Activity | Sysmon 1 | T1059.001 | Validated |
| [DET-013](detections/splunk/DET-013-browser-connection-to-known-phishing-infrastructure.md) | Browser Connection to Known Phishing Infrastructure | Sysmon 3 / pfSense | T1566.002 / Scenario-dependent | Validated / Lab-specific |
| [DET-014](detections/splunk/DET-014-cross-site-scripting-xss-attempt.md) | Cross-Site Scripting (XSS) Attempt | Apache HTTP access logs (`linux_web`, `apache:access`) | T1190 / Scenario-dependent | Validated / Lab-specific |
| [DET-015](detections/splunk/DET-015-gophish-tracked-phishing-link-click.md) | GoPhish Tracked Phishing Link Click | GoPhish application log (`gophish`, `gophish:log`) | T1566.002 / Scenario-dependent | Validated / Lab-specific |
| [DET-016](detections/splunk/DET-016-path-traversal-lfi-attempt.md) | Path Traversal / LFI Attempt | Apache HTTP access logs (`linux_web`, `apache:access`) | T1190 / Scenario-dependent | Validated / Lab-specific |
| [DET-017](detections/splunk/DET-017-suspicious-dns-beaconing.md) | Suspicious DNS Beaconing | Zeek DNS JSON | T1071.004 | Validated |
| [DET-018](detections/splunk/DET-018-beaconing-c2-communication.md) | Beaconing / C2 Communication | Zeek connection/DNS telemetry and cached VirusTotal context | T1071 | Validated / Lab-specific |
| [DET-019](detections/splunk/DET-019-correlated-suspicious-smb-authentication-activity.md) | Correlated Suspicious SMB Authentication Activity | Suricata EVE + Zeek conn.log | T1021.002 | Validated |
| [DET-020](detections/splunk/DET-020-suspicious-powershell-dns-external-connection.md) | Suspicious PowerShell DNS External Connection | Sysmon Event IDs 1/3 + Zeek DNS | T1059.001 / T1071.004 | Validated |
| [DET-021](detections/elastic/DET-021-suspicious-encoded-powershell-execution.md) | Suspicious Encoded PowerShell Execution — Elastic Defend | Elastic Endpoint process telemetry | T1059.001 | Validated / Lab-specific |
| [DET-022](detections/splunk/DET-022-behavioral-active-directory-reconnaissance.md) | Behavioral Active Directory Reconnaissance | Sysmon Event ID 3 + Zeek connection JSON + DC01 Event 5145 | T1087.002 / T1069.002 | Validated |
| [DET-025](detections/splunk/DET-025-kerberoasting.md) | Kerberoasting (RC4 service ticket, mass SPN requests, SPN enumeration) | Windows Security 4769 + Sysmon 1 / 4688 | T1558.003 | Validated |
| [DET-026](detections/splunk/DET-026-virustotal-malicious-hash.md) | VirusTotal Malicious Hash Detected | VirusTotal enrichment (`index=virustotal`) | N/A / Threat Intel | Experimental |
| [DET-027](detections/splunk/DET-027-known-malicious-hash-sysmon.md) | Known Malicious Hash Seen in Sysmon | Sysmon file hashes + VirusTotal verdict | N/A / Threat Intel | Experimental |
| [DET-033](detections/splunk/DET-033-password-spraying.md) | Password Spraying | Windows Security 4625 | T1110.003 | Validated |

See the platform-specific [Splunk Detection Catalog](detections/splunk/README.md) and [Elastic Detection Catalog](detections/elastic/README.md).

## Featured Detection Case Studies

- [DET-003 — PsExec Service Creation](detections/splunk/DET-003-psexec-service-creation.md): distinguishes the service's `LocalSystem` account from the SID that installed it and documents why the CIM Change model was not used.
- [DET-005 — Vertical Port Scan](detections/splunk/DET-005-vertical-port-scan.md): validates a network pattern against a controlled 1,000-port scan through pfSense.
- [DET-006 — Local Administrator SMB Brute Force](detections/splunk/DET-006-local-admin-smb-brute-force.md): captures a sustained password-guessing test and records the unresolved CIM `src` mapping gap.
- [DET-013 — Browser Connection to Known Phishing Infrastructure](detections/splunk/DET-013-browser-connection-to-known-phishing-infrastructure.md): validates an authorized GoPhish link interaction through process-attributed Sysmon telemetry and matching pfSense flows while preserving the difference between scenario ground truth and a network connection.

## Repository Structure / Navigation

```text
.
├── README.md
├── detections/
│   ├── elastic/                 # Elastic catalog and DET-021
│   └── splunk/                  # Splunk catalog, DET-001 through DET-022 and DET-025 through DET-027
├── docs/
│   ├── cortex-deployment-and-analyzer-validation.md
│   ├── cowrie-honeypot-deployment.md
│   ├── elastic-srv01-win-edr01-deployment-and-telemetry.md
│   ├── lab-engineering-notes.md
│   ├── mail-srv01-gophish-phishing-simulation.md
│   ├── malware-analysis-sandbox.md
│   ├── misp-deployment-and-threat-intelligence.md
│   ├── phish-gophish-deployment-and-telemetry.md
│   ├── vulnerability-management-deployment.md
│   ├── velociraptor-deployment-and-client-coverage.md
│   ├── zeek01-deployment-and-telemetry.md
│   ├── zabbix-deployment-and-agent-coverage.md
│   ├── sliver-c2-deployment.md
│   ├── splunk_index_precedence_EN.md
│   ├── thehive-deployment-and-case-management.md
│   ├── troubleshooting-cowrie-splunk-ingestion.md
│   └── troubleshooting-pfsense-bridged-wan-dhcp-conflict.md
├── splunk/
│   ├── cowrie-example-searches.md
│   └── web_lab/                 # Apache search-time field extraction
└── screenshots/                # Detection and architecture evidence
```

Honeypot documentation: [Cowrie deployment](docs/cowrie-honeypot-deployment.md) · [Splunk ingestion troubleshooting](docs/troubleshooting-cowrie-splunk-ingestion.md) · [Example SPL searches](splunk/cowrie-example-searches.md)

Purple Team C2 validation: [Sliver deployment](docs/sliver-c2-deployment.md) · [DET-009 — Sliver C2 Communication](detections/splunk/DET-009-sliver-c2-communication.md)

Internal phishing simulation: [MAIL-SRV01 and GoPhish project](docs/mail-srv01-gophish-phishing-simulation.md) · [PHISH-GOPHISH deployment and telemetry](docs/phish-gophish-deployment-and-telemetry.md) · [DET-013 — Browser Connection to Known Phishing Infrastructure](detections/splunk/DET-013-browser-connection-to-known-phishing-infrastructure.md) · [DET-015 — GoPhish Tracked Phishing Link Click](detections/splunk/DET-015-gophish-tracked-phishing-link-click.md)

Web application telemetry: [WEB-APP01 deployment and Apache telemetry](docs/web-app01-deployment-and-telemetry.md) · [DET-014 — Cross-Site Scripting (XSS) Attempt](detections/splunk/DET-014-cross-site-scripting-xss-attempt.md) · [DET-016 — Path Traversal / LFI Attempt](detections/splunk/DET-016-path-traversal-lfi-attempt.md)

Network detection and response: [ZEEK01 deployment and telemetry](docs/zeek01-deployment-and-telemetry.md) · [DET-017 — Suspicious DNS Beaconing](detections/splunk/DET-017-suspicious-dns-beaconing.md) · [DET-018 — Beaconing / C2 Communication](detections/splunk/DET-018-beaconing-c2-communication.md) · [DET-019 — Correlated Suspicious SMB Authentication Activity](detections/splunk/DET-019-correlated-suspicious-smb-authentication-activity.md) · [DET-020 — Suspicious PowerShell DNS External Connection](detections/splunk/DET-020-suspicious-powershell-dns-external-connection.md)

Active Directory detection: [DET-022 — Behavioral Active Directory Reconnaissance](detections/splunk/DET-022-behavioral-active-directory-reconnaissance.md)

Elastic endpoint detection: [ELASTIC-SRV01 and WIN-EDR01 deployment and telemetry](docs/elastic-srv01-win-edr01-deployment-and-telemetry.md) · [DET-021 — Suspicious Encoded PowerShell Execution](detections/elastic/DET-021-suspicious-encoded-powershell-execution.md)

Security platform deployments: [Greenbone/OpenVAS vulnerability management](docs/vulnerability-management-deployment.md) · [Zabbix infrastructure monitoring](docs/zabbix-deployment-and-agent-coverage.md) · [Velociraptor DFIR and client coverage](docs/velociraptor-deployment-and-client-coverage.md) · [MISP threat intelligence](docs/misp-deployment-and-threat-intelligence.md) · [TheHive case management](docs/thehive-deployment-and-case-management.md) · [Cortex analyzer validation](docs/cortex-deployment-and-analyzer-validation.md)

## Current Status / Known Limitations

- 26 documented detections—DET-001 through DET-020, DET-022, DET-025 through DET-027, and DET-033 in Splunk, plus DET-021 in Elastic Security- DET-004 remains Experimental because geo-IP is a weak signal and both validation hits were confirmed as false positives.
- DET-003 remains a raw search because Windows Event 7045 lacks the required CIM Change field extractions in the current configuration.
- DET-006 remains a raw search because the CIM `Authentication.src` override is unresolved.
- Cowrie is operational on LINUX-HONEYPOT01; SSH deception, JSON logging, Universal Forwarder transport, newline-delimited event parsing, and JSON field extraction have been validated in Splunk.
- DET-009 is a deterministic lab detection for known C2 infrastructure; TCP/8888 alone is not treated as a universal Sliver indicator.
- MAIL-SRV01 and PHISH-GOPHISH are internal lab services. The mailboxes are Linux-local, the GoPhish landing page uses internal HTTP, no credentials were collected, and DET-013 does not treat a browser connection alone as proof of phishing or compromise.
- VMnet9 is operational as an isolated malware-analysis network with SANDBOX01 and REMNUX01; it has no gateway, routed-zone connection, Internet access, or Splunk integration.
- Suricata EVE JSON ingestion from pfSense through syslog-ng and TCP/5515 to Splunk is active and validated. The controlled SID 2017061 test validated the alert pipeline and did not represent exploitation of a real SolusVM vulnerability.
- ZEEK01 is operational with `ens33` management on VMnet3 and a no-IP `ens34` passive sensor on VMnet6. It sees outbound RED_NET traffic, but Internet return traffic is not consistently visible; promiscuous mode did not resolve the limitation. DET-018 therefore does not depend on `conn_state`, response bytes, or a complete TCP handshake.
- Physical Home/IoT devices on `10.100.102.0/24` normally use the upstream Cellcom/Sagemcom router, not pfSense, as their gateway. Complete pfSense, Suricata, or Zeek visibility into their autonomous Internet traffic has not been demonstrated.
- ELASTIC-SRV01 and WIN-EDR01 provide a validated Elastic Agent / Elastic Defend endpoint-telemetry and Elastic Security alerting workflow. The supplied evidence proves health, visibility, and alert generation, but not prevention or blocking; no Splunk-to-Elastic integration is implemented.
- The inventory and ASCII architecture document the current 26 active systems; the zone-level diagram reflects the distributed architecture, while Diagram_12 is the detailed per-host view predating the IDX01 addition. Diagram_11 remains preserved as the historical 23-system snapshot.
- GREENBONE01, ZABBIX01, VELOCIRAPTOR01, and MISP01 are active. Product versions, authenticated scan configuration, Zabbix agent coverage, Velociraptor client coverage, MISP feeds, automation, and cross-platform integrations are not yet documented or claimed.
- THEHIVE01 and CORTEX01 are separate active VMnet3 systems. TheHive, Cassandra, Elasticsearch, both web interfaces, Cortex analyzer-catalog access, `TestAnalyzer_1_0`, and the high-level TheHive-to-Cortex relationship have been validated. No additional analyzers, responders, automation, or integrations are claimed.
- The pfSense WAN uses a private upstream address and a Wi-Fi bridge; the private address is not publicly routable, and the Wi-Fi uplink has shown stability issues.
- DET-025 (Kerberoasting) is validated against real RC4 service-ticket activity. DET-026 and DET-027 are documented but remain Experimental until the VirusTotal enrichment index is confirmed to be populated.

## Roadmap

- [x] Ingest Suricata alerts into Splunk and validate the pipeline
- [ ] Build Suricata-backed detection use cases
- [ ] Resolve DET-006 CIM source-address mapping and assess a `tstats` migration
- [ ] Add horizontal port-scan coverage
- [ ] Replace the Wi-Fi WAN bridge with a dedicated wired adapter
- [ ] Automate and monitor VirusTotal cache refresh/age
- [ ] Improve ZEEK01 VMnet6 visibility using a validated mirroring/TAP design
- [ ] Expand detections into persistence, command-and-control, and exfiltration scenarios
- [ ] Add malware-analysis tooling and evaluate a controlled evidence-export or Splunk-integration workflow without routing VMnet9
- [ ] Document verified Greenbone scan coverage, Zabbix agent/service coverage, Velociraptor client coverage, and MISP feed/integration configuration

## About / Contact

I'm Daniel, a SOC analyst focused on Splunk Enterprise, detection engineering, threat hunting, and blue-team operations.

- [LinkedIn](https://www.linkedin.com/in/danielluchter/)
- [GitHub](https://github.com/DykL57/)
