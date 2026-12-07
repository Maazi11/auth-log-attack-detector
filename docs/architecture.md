# Architecture

```mermaid
flowchart LR
    A[Linux auth.log / secure] --> P1[linux_auth parser]
    B[Windows Security log] -->|Export-SecurityEvents.ps1| J[JSON Lines]
    J --> P2[windows_security parser]
    P1 --> N[(Normalized AuthEvent stream<br/>UTC timestamps)]
    P2 --> N
    R[rules/default_rules.yaml] --> E
    N --> E[Detection engine<br/>match · aggregate · sequence]
    E --> AL[Alerts + evidence<br/>MITRE ATT&CK tags]
    AL --> O1[alerts.json]
    AL --> O2[alerts.csv]
    AL --> O3[report.md]
    AL --> O4[report.html + timeline.png]
```

## Components

| Module | Responsibility |
|---|---|
| `parsers/linux_auth.py` | Regex parsing of sshd, sudo, useradd, usermod, gpasswd lines. Handles classic syslog and RFC 3339 timestamps; converts to UTC. |
| `parsers/windows_security.py` | Maps Event IDs 4624/4625/4672/4720/4728/4732/4740/4756/1102 to normalized actions. Resolves group-membership events so `user` is the member, not the group. |
| `models.py` | `AuthEvent` (normalized event, with internal/external IP classification) and `Alert`. |
| `engine.py` | Loads and validates YAML rules; evaluates three rule types with sliding windows. |
| `mitre.py` | ATT&CK technique names, tactics and links. |
| `report.py` + `templates/` | JSON, CSV, Markdown and self-contained HTML outputs. |
| `cli.py` | `authdetect analyze` and `authdetect rules`; `--fail-on` exit code for pipelines. |

## Design decisions

* **One normalized schema.** Rules reference `action`, `user`, `src_ip`,
  `logon_type`, not source-specific fields, so the same brute-force rule covers
  SSH and RDP. This mirrors how SIEMs (Wazuh decoders, Splunk CIM, Elastic ECS)
  normalize data before correlation.
* **Rules as data.** Detection logic lives in YAML, reviewed like code. The idea
  is borrowed from Sigma, but the format is intentionally smaller so the engine
  stays readable.
* **Alert per burst, not per event.** Aggregate rules keep an alert open while
  matching events keep arriving inside the window; a 42-attempt brute force
  yields one alert with 42 pieces of evidence instead of 33 duplicates.
* **UTC everywhere.** Syslog lines without a year or zone are interpreted with
  `--year` and `--linux-tz`; everything is compared in UTC.
* **Deterministic evaluation data.** `scripts/generate_dataset.py` uses a fixed
  seed and writes a ground-truth file, so the test suite can assert exact
  detection results and CI can check the dataset hasn't drifted.
