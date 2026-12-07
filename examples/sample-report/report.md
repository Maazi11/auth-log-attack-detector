# Authentication Threat Detection Report

Generated 2026-12-07T18:42:08+00:00 by auth-log-attack-detector v0.1.0.

- Events analyzed: **294** (linux: 195, windows: 99)
- Time range (UTC): 2026-12-01T00:01:00+00:00 to 2026-12-02T02:24:00+00:00
- Alerts: **16** (critical: 2, high: 7, medium: 5, low: 2)

## Alerts

| Severity | Rule | Title | First seen (UTC) | Events | Source IPs | Users | ATT&CK |
|---|---|---|---|---|---|---|---|
| CRITICAL | AUTH-003 | Successful login after repeated failures (possible compromised credentials) | 2026-12-01 21:47:00 | 10 | 192.0.2.77 | deploy | T1110, T1078 |
| CRITICAL | AUTH-003 | Successful login after repeated failures (possible compromised credentials) | 2026-12-02 02:10:00 | 31 | 203.0.113.99 | Administrator, helpdesk | T1110, T1078 |
| HIGH | AUTH-001 | Brute-force password guessing from a single source | 2026-12-01 10:02:00 | 42 | 203.0.113.45 | admin, root | T1110.001 |
| HIGH | AUTH-002 | Password spraying across many accounts | 2026-12-01 13:10:00 | 12 | 198.51.100.23 | alice, bob, carol, dave, erin ... | T1110.003 |
| HIGH | AUTH-005 | User added to a privileged group | 2026-12-01 21:51:20 | 1 | - | sysupdate | T1098 |
| HIGH | AUTH-001 | Brute-force password guessing from a single source | 2026-12-02 02:10:00 | 30 | 203.0.113.99 | Administrator, helpdesk | T1110.001 |
| HIGH | AUTH-010 | RDP login from an external address | 2026-12-02 02:17:05 | 1 | 203.0.113.99 | Administrator | T1021.001, T1078 |
| HIGH | AUTH-005 | User added to a privileged group | 2026-12-02 02:19:30 | 1 | - | svc_backup2 | T1098 |
| HIGH | AUTH-006 | Security audit log cleared | 2026-12-02 02:24:00 | 1 | - | Administrator | T1070.001 |
| MEDIUM | AUTH-004 | New local user account created | 2026-12-01 09:30:00 | 1 | - | n.becker | T1136.001 |
| MEDIUM | AUTH-009 | Root shell obtained through sudo | 2026-12-01 21:50:10 | 1 | - | deploy | T1548.003 |
| MEDIUM | AUTH-004 | New local user account created | 2026-12-01 21:51:00 | 1 | - | sysupdate | T1136.001 |
| MEDIUM | AUTH-008 | Account locked out | 2026-12-02 02:15:33 | 1 | - | helpdesk | T1110 |
| MEDIUM | AUTH-004 | New local user account created | 2026-12-02 02:19:00 | 1 | - | svc_backup2 | T1136.001 |
| LOW | AUTH-007 | Successful interactive login outside business hours | 2026-12-01 21:49:30 | 1 | 192.0.2.77 | deploy | T1078 |
| LOW | AUTH-007 | Successful interactive login outside business hours | 2026-12-02 02:17:05 | 1 | 203.0.113.99 | Administrator | T1078 |

## MITRE ATT&CK coverage

| Technique | Name | Tactic | Alerts |
|---|---|---|---|
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access / Persistence / Privilege Escalation | 5 |
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | Credential Access | 3 |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Persistence | 3 |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Credential Access | 2 |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | Persistence / Privilege Escalation | 2 |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | Credential Access | 1 |
| [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Remote Services: Remote Desktop Protocol | Lateral Movement | 1 |
| [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Indicator Removal: Clear Windows Event Logs | Defense Evasion | 1 |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation | 1 |
