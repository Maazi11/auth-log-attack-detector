"""MITRE ATT&CK (Enterprise) techniques referenced by the bundled rules.

Names and tactics follow https://attack.mitre.org/ (Enterprise matrix).
"""
from __future__ import annotations

TECHNIQUES: dict[str, dict[str, str]] = {
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1110.001": {"name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    "T1110.003": {"name": "Brute Force: Password Spraying", "tactic": "Credential Access"},
    "T1078": {"name": "Valid Accounts", "tactic": "Initial Access / Persistence / Privilege Escalation"},
    "T1021.001": {"name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement"},
    "T1021.004": {"name": "Remote Services: SSH", "tactic": "Lateral Movement"},
    "T1136.001": {"name": "Create Account: Local Account", "tactic": "Persistence"},
    "T1098": {"name": "Account Manipulation", "tactic": "Persistence / Privilege Escalation"},
    "T1548.003": {"name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "tactic": "Privilege Escalation"},
    "T1070.001": {"name": "Indicator Removal: Clear Windows Event Logs", "tactic": "Defense Evasion"},
    "T1087": {"name": "Account Discovery", "tactic": "Discovery"},
}


def describe(technique_id: str) -> str:
    info = TECHNIQUES.get(technique_id)
    if not info:
        return technique_id
    return f"{technique_id} {info['name']}"


def url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"
