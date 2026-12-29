# DET-025 — Kerberoasting

- **ATT&CK:** T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)
- **Primary data source:** Windows Security 4769 (`index=win_dc`) + Sysmon 1 / Windows 4688
- **Status:** Validated

Kerberoasting requests service tickets for accounts with an SPN and cracks them
offline for the service account's password. This detection has three layers.

## DET-025a — RC4 service ticket requested
Fires on a Kerberos service-ticket request (`4769`, `Status=0x0`) encrypted with
RC4 (`TicketEncryptionType=0x17`). Machine accounts, `krbtgt` and computer
requesters are excluded. RC4 is the classic Kerberoasting choice because it is the
easiest to crack.

- Schedule: `*/5 * * * *` · Throttle: `requester, src_ip` 60 min · Severity: High

## DET-025b — Mass SPN requests
Groups `4769` success events into 10-minute windows per requester and fires when
one account requests tickets for 5 or more distinct SPNs — the burst pattern of an
automated Kerberoast run. Flags whether RC4 was present.

- Schedule: `*/10 * * * *` · Threshold: `distinct_spns >= 3`

## DET-025c — SPN enumeration (precursor)
Looks for `setspn`, `GetUserSPNs`, `KerberosRequestorSecurityToken` or `Rubeus`
in process command lines (Sysmon 1 / Windows 4688) — the reconnaissance that
usually precedes the roast. Currently disabled.

## Validation
Validated against real `4769` RC4 service-ticket activity in the lab (a service
ticket for a non-machine SPN with encryption type `0x17`).

## Limitations
Some legitimate services still negotiate RC4; an allowlist of known service
accounts reduces noise. DET-025c depends on command-line logging being enabled.
