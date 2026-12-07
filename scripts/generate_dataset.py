#!/usr/bin/env python3
"""Generate the synthetic, labelled evaluation dataset.

Writes three files to ``datasets/``:

* ``linux_auth.log``            - syslog-format auth.log for host web01
* ``windows_security.jsonl``    - Windows Security events for WS-FIN-07 and DC01
* ``ground_truth.json``         - which rule should fire for which scenario

All data is synthetic. Attacker addresses use the RFC 5737 documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24); internal hosts use
10.0.0.0/8. The output is deterministic (fixed random seed) so tests and
screenshots are reproducible.

Usage: python scripts/generate_dataset.py [--out datasets]
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 1337
DAY = datetime(2026, 12, 1, tzinfo=timezone.utc)
LINUX_HOST = "web01"
rng = random.Random(SEED)


# ---------------------------------------------------------------- helpers
def at(hours: int, minutes: int = 0, seconds: int = 0, day: int = 0) -> datetime:
    return DAY + timedelta(days=day, hours=hours, minutes=minutes, seconds=seconds)


def syslog(ts: datetime, prog: str, msg: str) -> tuple[datetime, str]:
    pid = rng.randint(1000, 65000)
    stamp = ts.strftime("%b ") + f"{ts.day:>2}" + ts.strftime(" %H:%M:%S")
    return ts, f"{stamp} {LINUX_HOST} {prog}[{pid}]: {msg}"


def port() -> int:
    return rng.randint(32768, 60999)


def win(ts: datetime, event_id: int, computer: str, **fields) -> tuple[datetime, dict]:
    record = {"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "EventID": event_id, "Computer": computer}
    record.update(fields)
    return ts, record


def logon(ts, computer, user, ip, logon_type, domain="CORP"):
    return win(ts, 4624, computer, TargetUserName=user, TargetDomainName=domain, IpAddress=ip,
               LogonType=str(logon_type), WorkstationName="-", LogonProcessName="User32" if logon_type in (2, 10) else "NtLmSsp")


def failed(ts, computer, user, ip, logon_type, status="0xC000006D", sub_status="0xC000006A"):
    return win(ts, 4625, computer, TargetUserName=user, TargetDomainName="CORP", IpAddress=ip,
               LogonType=str(logon_type), Status=status, SubStatus=sub_status)


# ---------------------------------------------------------------- Linux
def linux_events() -> list[tuple[datetime, str]]:
    out: list[tuple[datetime, str]] = []
    staff = {"alice": "10.0.0.21", "bob": "10.0.0.22", "deploy": "10.0.0.15"}

    # Benign baseline: business-hours logins, occasional typos, routine sudo.
    for _ in range(55):
        user, ip = rng.choice(list(staff.items()))
        ts = at(7) + timedelta(seconds=rng.randint(0, 12 * 3600))
        if rng.random() < 0.15:  # one or two typos before succeeding
            for i in range(rng.choice([1, 2])):
                out.append(syslog(ts + timedelta(seconds=i * 4), "sshd", f"Failed password for {user} from {ip} port {port()} ssh2"))
            ts += timedelta(seconds=10)
        method = "publickey" if user == "deploy" else "password"
        out.append(syslog(ts, "sshd", f"Accepted {method} for {user} from {ip} port {port()} ssh2"))
        if user != "deploy" and rng.random() < 0.4:
            cmd = rng.choice(["/usr/bin/apt update", "/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u nginx", "/usr/bin/tail /var/log/nginx/error.log"])
            out.append(syslog(ts + timedelta(minutes=2), "sudo", f"   {user} : TTY=pts/{rng.randint(0, 4)} ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"))
    # Monitoring service account, key-based, every 30 minutes during the day.
    for slot in range(7 * 2, 19 * 2):
        out.append(syslog(at(0, slot * 30, 5), "sshd", f"Accepted publickey for svc_monitor from 10.0.0.5 port {port()} ssh2"))

    # S1: noisy SSH brute force, 10:02-10:05, no success.
    t = at(10, 2)
    for i in range(42):
        user = "root" if i % 3 else "admin"
        prefix = "invalid user " if user == "admin" else ""
        if user == "admin":
            out.append(syslog(t, "sshd", f"Invalid user admin from 203.0.113.45 port {port()}"))
        out.append(syslog(t, "sshd", f"Failed password for {prefix}{user} from 203.0.113.45 port {port()} ssh2"))
        t += timedelta(seconds=rng.randint(3, 5))

    # S2: low-and-slow password spray, 13:10-13:40, one attempt per account.
    t = at(13, 10)
    valid = {"alice", "bob", "deploy"}
    for user in ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar"]:
        prefix = "" if user in valid else "invalid user "
        if prefix:
            out.append(syslog(t, "sshd", f"Invalid user {user} from 198.51.100.23 port {port()}"))
        out.append(syslog(t, "sshd", f"Failed password for {prefix}{user} from 198.51.100.23 port {port()} ssh2"))
        t += timedelta(seconds=150)

    # S3: brute force that succeeds at night, then privilege escalation and persistence.
    t = at(21, 47)
    for _ in range(9):
        out.append(syslog(t, "sshd", f"Failed password for deploy from 192.0.2.77 port {port()} ssh2"))
        t += timedelta(seconds=rng.randint(10, 16))
    out.append(syslog(at(21, 49, 30), "sshd", f"Accepted password for deploy from 192.0.2.77 port {port()} ssh2"))
    out.append(syslog(at(21, 50, 10), "sudo", "   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash"))
    out.append(syslog(at(21, 51), "useradd", "new user: name=sysupdate, UID=1005, GID=1005, home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/1"))
    out.append(syslog(at(21, 51, 20), "usermod", "add 'sysupdate' to group 'sudo'"))

    return out


# ---------------------------------------------------------------- Windows
def windows_events() -> list[tuple[datetime, dict]]:
    out: list[tuple[datetime, dict]] = []
    ws, dc = "WS-FIN-07.corp.local", "DC01.corp.local"
    staff = {"m.schmidt": "10.0.1.31", "a.weber": "10.0.1.32", "j.fischer": "10.0.1.33"}

    # Benign baseline.
    for _ in range(45):
        user, ip = rng.choice(list(staff.items()))
        ts = at(7) + timedelta(seconds=rng.randint(0, 12 * 3600))
        if rng.random() < 0.1:
            out.append(failed(ts - timedelta(seconds=8), ws, user, ip, 2))
        out.append(logon(ts, ws, user, ip, rng.choice([2, 3, 3])))
    for hour in range(0, 24, 2):  # service logons around the clock (must not alert)
        out.append(logon(at(hour, 1), ws, "SYSTEM", "-", 5, domain="NT AUTHORITY"))
    # Internal admin using RDP from the IT subnet (must not alert as external RDP).
    out.append(logon(at(11, 15), dc, "it.admin", "10.0.2.10", 10))
    # B1: legitimate account provisioning by IT during business hours (rule fires; analyst closes as benign).
    out.append(win(at(9, 30), 4720, dc, TargetUserName="n.becker", SubjectUserName="it.admin"))

    # S4: RDP brute force from the internet at night, success, persistence, log clearing.
    t = at(2, 10, day=1)
    for i in range(30):
        user = "helpdesk" if i % 5 == 0 else "Administrator"
        out.append(failed(t, ws, user, "203.0.113.99", 3))  # NLA pre-auth failures are logged as type 3
        t += timedelta(seconds=rng.randint(9, 13))
    out.append(win(t, 4740, dc, TargetUserName="helpdesk", SubjectUserName="DC01$", TargetDomainName="WS-FIN-07"))
    out.append(logon(at(2, 17, 5, day=1), ws, "Administrator", "203.0.113.99", 10, domain="WS-FIN-07"))
    out.append(win(at(2, 19, day=1), 4720, ws, TargetUserName="svc_backup2", SubjectUserName="Administrator"))
    out.append(win(at(2, 19, 30, day=1), 4732, ws, TargetUserName="Administrators", MemberName="svc_backup2",
                   MemberSid="S-1-5-21-1111111111-2222222222-3333333333-1013", SubjectUserName="Administrator"))
    out.append(win(at(2, 24, day=1), 1102, ws, SubjectUserName="Administrator"))
    return out


GROUND_TRUTH = [
    {"scenario": "S1 SSH brute force (no success)", "rule_id": "AUTH-001", "key": {"src_ip": "203.0.113.45"}},
    {"scenario": "S2 SSH password spray", "rule_id": "AUTH-002", "key": {"src_ip": "198.51.100.23"}},
    {"scenario": "S3 SSH brute force success", "rule_id": "AUTH-003", "key": {"src_ip": "192.0.2.77"}},
    {"scenario": "S3 off-hours login", "rule_id": "AUTH-007", "key": {"user": "deploy"}},
    {"scenario": "S3 sudo root shell", "rule_id": "AUTH-009", "key": {"user": "deploy"}},
    {"scenario": "S3 backdoor account", "rule_id": "AUTH-004", "key": {"host": "web01"}},
    {"scenario": "S3 backdoor added to sudo", "rule_id": "AUTH-005", "key": {"host": "web01"}},
    {"scenario": "S4 RDP brute force", "rule_id": "AUTH-001", "key": {"src_ip": "203.0.113.99"}},
    {"scenario": "S4 RDP brute force success", "rule_id": "AUTH-003", "key": {"src_ip": "203.0.113.99"}},
    {"scenario": "S4 external RDP logon", "rule_id": "AUTH-010", "key": {"src_ip": "203.0.113.99"}},
    {"scenario": "S4 off-hours login", "rule_id": "AUTH-007", "key": {"user": "Administrator"}},
    {"scenario": "S4 account lockout", "rule_id": "AUTH-008", "key": {"user": "helpdesk"}},
    {"scenario": "S4 backdoor account", "rule_id": "AUTH-004", "key": {"host": "WS-FIN-07.corp.local"}},
    {"scenario": "S4 backdoor added to Administrators", "rule_id": "AUTH-005", "key": {"host": "WS-FIN-07.corp.local"}},
    {"scenario": "S4 security log cleared", "rule_id": "AUTH-006", "key": {"host": "WS-FIN-07.corp.local"}},
    {"scenario": "B1 legitimate provisioning (benign true positive)", "rule_id": "AUTH-004", "key": {"host": "DC01.corp.local"}},
]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "datasets"))
    out = Path(parser.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)

    linux = sorted(linux_events(), key=lambda x: x[0])
    (out / "linux_auth.log").write_text("\n".join(line for _, line in linux) + "\n", encoding="utf-8")

    windows = sorted(windows_events(), key=lambda x: x[0])
    (out / "windows_security.jsonl").write_text("\n".join(json.dumps(r) for _, r in windows) + "\n", encoding="utf-8")

    (out / "ground_truth.json").write_text(json.dumps({"seed": SEED, "expected_alerts": GROUND_TRUTH}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(linux)} linux lines, {len(windows)} windows events, {len(GROUND_TRUTH)} expected alerts to {out}")


if __name__ == "__main__":
    main()
