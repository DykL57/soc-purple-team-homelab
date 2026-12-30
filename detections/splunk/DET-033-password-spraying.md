# DET-033 — Password Spraying

- **ATT&CK:** T1110.003 (Brute Force: Password Spraying)
- **Primary data source:** Windows Security 4625 (`win_dc` + `windows`)
- **Severity:** High
- **Schedule:** `*/5 * * * *`, For each result, throttle `IpAddress` 30 min

## Logic
Fires when a single source IP fails authentication (`4625`) against 5 or more
distinct user accounts within a 15-minute window. Groups by `IpAddress` and counts
`dc(TargetUserName)`.

## Why group by source IP, count distinct users
Password spraying inverts brute force: one password tried against many accounts, to
stay under any lockout policy. The signal is therefore **many distinct target users
from one source**, not many failures against one user. Grouping by `IpAddress` and
counting distinct `TargetUserName` catches it; grouping by user would split the
attacker into single-failure rows that never cross a threshold.

## SubStatus signature
A mix of `0xC0000064` (unknown user) and `0xC000006A` (bad password) is
characteristic of spraying — the attacker hits both real and non-existent accounts
because they don't yet know which exist.

## Validation
Controlled spray from KALI-OPS01 over SMB (NetExec) against DC01: a 7-name user list,
one password, one pass. DET-033 fired with 8 distinct users from a single source IP
(`10.0.50.60`) in one window, with the mixed-SubStatus signature present. Baseline:
legitimate failed-logon activity peaked at 3 distinct users per 10 minutes (admin RDP
typos from the host adapter), so the threshold is 5.

## Limitations
- The domain lockout policy is `Never`, so spraying is unthrottled in this lab — the
  detection is the only control. (A real environment should also set a lockout policy.)
- A slow spray spread beyond the 15-minute window, or split across multiple source
  IPs, can stay under the threshold.
- Legitimate sources that authenticate many users from one IP (RDS / VPN / proxy
  gateways) would need an allowlist in production.
