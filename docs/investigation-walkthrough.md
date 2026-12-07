# Investigation walkthrough: two intrusions in the sample dataset

This is how a SOC analyst would triage the 16 alerts that the detector raises on
the bundled synthetic dataset (`datasets/`). Every timestamp, address and count
below comes from the tool's own output in `examples/sample-report/`. The data is
synthetic: attacker addresses are from the RFC 5737 documentation ranges.

## 1. Triage order

Sort by severity, then group alerts that share a source address or host:

| Group | Alerts | Verdict |
|---|---|---|
| 192.0.2.77 → web01 (Linux) | AUTH-003, AUTH-007, AUTH-009, AUTH-004, AUTH-005 | **Incident: compromised account `deploy`** |
| 203.0.113.99 → WS-FIN-07 (Windows) | AUTH-001, AUTH-003, AUTH-010, AUTH-007, AUTH-008, AUTH-004, AUTH-005, AUTH-006 | **Incident: compromised local `Administrator`** |
| 203.0.113.45 → web01 | AUTH-001 (42 failures, `root`/`admin`) | Blocked attack, no success. Block IP, close. |
| 198.51.100.23 → web01 | AUTH-002 (12 accounts, 1 try each) | Password spray, no success. Block IP; note that 10 of the 12 usernames do not exist on the host. |
| DC01, 09:30 | AUTH-004 (`n.becker` created by `it.admin`) | Benign: business hours, IT admin, matches onboarding. Close as expected activity. |

## 2. Incident A: web01 (Linux)

| Time (UTC) | Event | Rule |
|---|---|---|
| 21:47:00 – 21:48:43 | 9 failed SSH passwords for `deploy` from 192.0.2.77 | — |
| 21:49:30 | `Accepted password for deploy from 192.0.2.77` | AUTH-003 (critical), AUTH-007 |
| 21:50:10 | `sudo` → `COMMAND=/bin/bash` as root | AUTH-009 |
| 21:51:00 | `useradd`: new user `sysupdate` | AUTH-004 |
| 21:51:20 | `usermod`: `sysupdate` added to group `sudo` | AUTH-005 |

**What happened:** an external host guessed the password of `deploy` in under
three minutes, opened a root shell and created a second, innocuously named
admin account for persistence.

**Why AUTH-001 did not fire:** only 9 failures, below the brute-force threshold
of 10 in 5 minutes. The sequence rule AUTH-003 still caught it. This is the
reason to pair volume rules with outcome rules.

**Note:** `deploy` normally logs in with a public key from 10.0.0.15. A password
login from the internet is itself abnormal, a useful idea for a future rule.

**Response:** lock `deploy` and `sysupdate`, kill their sessions, block
192.0.2.77, disable SSH password authentication, review root's shell history and
new cron jobs/SSH keys, and rebuild the host if integrity cannot be confirmed.

## 3. Incident B: WS-FIN-07 (Windows)

| Time (UTC) | Event ID | Detail | Rule |
|---|---|---|---|
| 02:10:00 – 02:15:22 | 4625 ×30 | `Administrator` and `helpdesk` from 203.0.113.99, logon type 3 (NLA) | AUTH-001 |
| 02:15:33 | 4740 | `helpdesk` locked out | AUTH-008 |
| 02:17:05 | 4624 | `Administrator`, logon type 10 (RDP) from 203.0.113.99 | AUTH-003 (critical), AUTH-010, AUTH-007 |
| 02:19:00 | 4720 | `svc_backup2` created by `Administrator` | AUTH-004 |
| 02:19:30 | 4732 | `svc_backup2` added to `Administrators` | AUTH-005 |
| 02:24:00 | 1102 | Security log cleared by `Administrator` | AUTH-006 |

**What happened:** RDP was exposed to the internet. The attacker guessed the
local Administrator password (the account has no lockout by default, while
`helpdesk` did lock out), created a service-looking admin account and cleared
the Security log.

**Response:** isolate WS-FIN-07 from the network, pull the forwarded copy of the
Security log from the SIEM (the local copy is gone), disable `svc_backup2`,
rotate the local Administrator password (consider LAPS), and remove direct RDP
exposure in favour of VPN + MFA.

## 4. Lessons for detection tuning

* Outcome-based rules (failures → success) catch slow brute force that volume
  thresholds miss.
* Low-severity context alerts (off-hours login) matter only when correlated;
  on their own they would be noise.
* Account-creation alerts need an allow-list or change-ticket correlation to
  suppress routine onboarding such as `n.becker`.
