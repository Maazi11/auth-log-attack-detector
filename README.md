# auth-log-attack-detector

[![CI](https://github.com/Maazi11/auth-log-attack-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/Maazi11/auth-log-attack-detector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-9%20techniques-red)

A Python detection engine that reads **Linux `auth.log`** and **Windows Security
event logs**, normalizes them into one event schema, and raises SOC-style alerts
for brute force, password spraying, compromised logins, persistence and log
tampering. Each alert is mapped to **MITRE ATT&CK** and includes its evidence
and response steps.

![HTML report overview](screenshots/html-report-overview.png)

---

## Contents
- [Why this project](#why-this-project)
- [What it detects](#what-it-detects)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Results on the sample dataset](#results-on-the-sample-dataset)
- [Using it on your own lab logs](#using-it-on-your-own-lab-logs)
- [Writing rules](#writing-rules)
- [Testing](#testing)
- [Skills demonstrated](#skills-demonstrated)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [References](#references)

## Why this project

Credential attacks are among the most common ways into an environment, and
authentication logs are often the first thing a SOC analyst checks. The patterns
are simple to describe and easy to get wrong in practice:

* a brute force with 9 attempts slips under a "10 failures" threshold,
* a password spray never trips per-account lockout,
* the same attack looks completely different in `sshd` lines and Windows Event IDs.

This project builds the correlation logic a SIEM would run (normalization,
windowed aggregation, sequence detection) in small, readable Python, so every
detection decision can be inspected, tested and explained.

## What it detects

| ID | Detection | Type | Severity | ATT&CK |
|---|---|---|---|---|
| AUTH-001 | ≥10 failed logins from one source in 5 min | aggregate | high | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| AUTH-002 | Failed logins for ≥8 different accounts from one source in 30 min (spraying) | aggregate (distinct) | high | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| AUTH-003 | ≥5 failures followed by a success from the same source in 15 min | sequence | **critical** | [T1110](https://attack.mitre.org/techniques/T1110/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| AUTH-004 | New local account created (`useradd`, 4720) | match | medium | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| AUTH-005 | Account added to a privileged group (`sudo`, `wheel`, `Administrators`, …; 4728/4732/4756) | match | high | [T1098](https://attack.mitre.org/techniques/T1098/) |
| AUTH-006 | Security log cleared (1102) | match | high | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| AUTH-007 | Successful interactive login outside 06:00–20:00 UTC | match | low | [T1078](https://attack.mitre.org/techniques/T1078/) |
| AUTH-008 | Account lockout (4740) | match | medium | [T1110](https://attack.mitre.org/techniques/T1110/) |
| AUTH-009 | Interactive root shell via `sudo` (`/bin/bash`, `su -`, …) | match | medium | [T1548.003](https://attack.mitre.org/techniques/T1548/003/) |
| AUTH-010 | RDP logon (type 10) from an external address | match | high | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |

Rules live in [`rules/default_rules.yaml`](rules/default_rules.yaml) and can be
changed without touching code.

## Architecture

```mermaid
flowchart LR
    A[Linux auth.log] --> P1[Linux parser]
    B[Windows Security log] -->|Export-SecurityEvents.ps1| J[JSON Lines] --> P2[Windows parser]
    P1 --> N[(Normalized events, UTC)]
    P2 --> N
    R[YAML rules] --> E[Detection engine<br/>match / aggregate / sequence]
    N --> E --> AL[Alerts + evidence + ATT&CK]
    AL --> O[JSON · CSV · Markdown · HTML report]
```

| Normalized action | Linux source | Windows source |
|---|---|---|
| `login_failure` | `sshd: Failed password …` | 4625 |
| `login_success` | `sshd: Accepted password/publickey …` | 4624 |
| `user_created` | `useradd: new user …` | 4720 |
| `group_member_added` | `usermod` / `gpasswd` | 4728, 4732, 4756 |
| `sudo_command` | `sudo: … COMMAND=…` | — |
| `account_lockout` | — | 4740 |
| `log_cleared` | — | 1102 |

More detail and design decisions: [docs/architecture.md](docs/architecture.md).

## Quick start

```bash
git clone https://github.com/Maazi11/auth-log-attack-detector.git
cd auth-log-attack-detector
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

authdetect rules                      # list loaded detections
authdetect analyze \
  --linux datasets/linux_auth.log \
  --windows datasets/windows_security.jsonl \
  --year 2026 --out reports/
```

On Windows, if Smart App Control / Application Control blocks the `authdetect.exe`
launcher, run the same commands as `python -m authdetect ...`.

Open `reports/report.html` in a browser. Other outputs: `alerts.json` (full
evidence, SIEM/SOAR-friendly), `alerts.csv` (spreadsheet triage), `report.md`.

Useful options:

| Option | Purpose |
|---|---|
| `--linux-tz +01:00` | Timezone of syslog timestamps (they carry none) |
| `--rules my_rules.yaml` | Use a custom rule set |
| `--format json,html` | Choose outputs |
| `--fail-on high` | Exit code 2 if any alert ≥ high, for CI or scheduled jobs |

## Results on the sample dataset

The repository ships a **synthetic, labelled** dataset produced by
[`scripts/generate_dataset.py`](scripts/generate_dataset.py) (fixed seed, RFC 5737
documentation IPs for attackers). It contains ~24 hours of normal activity on a
Linux web server and two Windows hosts, plus four attack scenarios and one
legitimate admin action:

| Scenario | What happens |
|---|---|
| S1 | Noisy SSH brute force on `root`/`admin`, 42 attempts, never succeeds |
| S2 | Slow password spray: 12 accounts, one attempt each every 2.5 min |
| S3 | SSH brute force on `deploy` succeeds at 21:49 → `sudo /bin/bash` → backdoor user added to `sudo` |
| S4 | Internet RDP brute force on `Administrator` succeeds at 02:17 → new admin account → Security log cleared |
| B1 | IT creates a new employee account during business hours (legitimate) |

Actual output ([`examples/cli-output.txt`](examples/cli-output.txt)):

```
Parsed 294 security events, 10 rules loaded.
Alerts: 16  critical=2  high=7  medium=5  low=2
  [CRITICAL] AUTH-003 Successful login after repeated failures (possible compromised credentials)  (10 events, first 2026-12-01 21:47:00 UTC)
  [CRITICAL] AUTH-003 Successful login after repeated failures (possible compromised credentials)  (31 events, first 2026-12-02 02:10:00 UTC)
  [HIGH    ] AUTH-001 Brute-force password guessing from a single source  (42 events, first 2026-12-01 10:02:00 UTC)
  [HIGH    ] AUTH-002 Password spraying across many accounts  (12 events, first 2026-12-01 13:10:00 UTC)
  ...
```

All 16 alerts match the ground truth in
[`datasets/ground_truth.json`](datasets/ground_truth.json): every scenario is
detected, and no benign internal address is flagged. One of the 16 (B1, a
legitimate account creation) is a *true positive of the rule that an analyst
closes as benign*, which is the kind of case real triage has to handle.

> These figures describe a synthetic dataset the detector was tuned on. They show
> the logic works as designed, **not** a real-world detection or false-positive rate.

**Findings:** the step-by-step triage of both intrusions, including why the
S3 brute force (9 attempts) evaded AUTH-001 but was caught by the sequence rule
AUTH-003, is in **[docs/investigation-walkthrough.md](docs/investigation-walkthrough.md)**.

| Timeline | Alert evidence |
|---|---|
| ![Timeline](screenshots/timeline.png) | ![Alert detail](screenshots/html-report-alert-detail.png) |

## Using it on your own lab logs

Only analyze logs from systems you own or are authorized to monitor.

**Linux:** copy `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure`
(RHEL/Fedora) from your lab VM and pass it with `--linux`. Set `--year` and
`--linux-tz` to match the machine.

**Windows:** on a lab VM, from an elevated PowerShell prompt:

```powershell
.\scripts\Export-SecurityEvents.ps1 -Hours 24 -OutFile .\windows_security.jsonl
```

then pass the file with `--windows`.

> **Status:** the export script is written against the documented Windows
> EventData schema but has **not yet been verified on a live Windows host**. The
> parser itself is tested with records in the same format.

To generate real attack data in an isolated lab, run `hydra` from a Kali VM against
an Ubuntu VM on a host-only network, or use the
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests for T1110
and T1136.

## Writing rules

```yaml
- id: AUTH-002
  title: Password spraying across many accounts
  type: aggregate          # match | aggregate | sequence
  severity: high
  mitre: [T1110.003]
  where: {action: login_failure}
  group_by: [src_ip]
  distinct: user           # count distinct users instead of events
  threshold: 8
  window: 30m
  response:
    - Block the source and check each targeted account for a later success.
```

Conditions in `where` support exact values or lists (`logon_type: ["2", "10"]`),
substring checks (`command__contains: /bin/bash`) and negation (`not_user: svc_backup`).
`match` rules can add `outside_hours: [6, 20]`. Rule files are validated on load
(unknown types, bad windows and duplicate IDs are rejected).

## Testing

```bash
pytest -v
```

49 tests cover the parsers (syslog and RFC 3339 timestamps, timezone conversion,
Windows group-membership edge cases, malformed input), the engine (thresholds,
window expiry, burst de-duplication, distinct counting, sequence ordering, rule
validation), an end-to-end check against the ground truth, and an HTML-injection test proving that hostile log content is escaped in the report. GitHub Actions runs
the suite on Python 3.10 and 3.12, verifies the dataset generator is reproducible
and uploads the generated report as a build artifact.

## Skills demonstrated

* **Log analysis:** Linux PAM/sshd/sudo logs and Windows Security Event IDs, logon types and status codes
* **Detection engineering:** threshold, distinct-count and sequence correlation; tuning; false-positive handling
* **MITRE ATT&CK** mapping across Credential Access, Persistence, Privilege Escalation, Defense Evasion
* **Incident triage:** grouping alerts into incidents and writing response actions
* **Python engineering:** packaging, CLI design, tests, CI/CD, reproducible test data
* **Reporting:** machine-readable (JSON/CSV) and analyst-readable (HTML/Markdown) outputs

## Limitations

* Batch analysis of files, not real-time streaming.
* No IP reputation or geolocation enrichment yet; "external" means "not RFC 1918".
* Off-hours detection uses one global UTC window, not per-user baselines.
* Thresholds are tuned on synthetic data; real environments need their own baseline.
* Linux coverage is limited to sshd, sudo, useradd, usermod and gpasswd messages.
* Windows input must be exported to JSON Lines first (no native `.evtx` reader).

## Roadmap

- [ ] Export rules as Sigma and as Wazuh custom rules
- [ ] Optional AbuseIPDB / GeoIP enrichment
- [ ] "Impossible travel" and new-source-for-user detections
- [ ] Native `.evtx` input
- [ ] Test against logs from my Wazuh home lab (Ubuntu + Windows VMs)

## References

* MITRE ATT&CK Enterprise: https://attack.mitre.org/
* Microsoft: [Audit logon events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-logon-events), [Event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
* Sigma rule format (design inspiration): https://github.com/SigmaHQ/sigma
* RFC 5737 – IPv4 address blocks reserved for documentation
* Resource discovery via [okhosting/awesome-cyber-security](https://github.com/okhosting/awesome-cyber-security)

No code was copied from other projects; the rule format is inspired by the concepts above.

Parts of this project were developed with AI assistance.

## License

MIT, see [LICENSE](LICENSE).
