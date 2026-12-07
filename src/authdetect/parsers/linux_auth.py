"""Parser for Linux authentication logs (/var/log/auth.log, /var/log/secure).

Supports both the classic syslog timestamp (``Dec  7 10:15:01``) and the
RFC 3339 timestamp used by newer rsyslog defaults
(``2026-12-07T10:15:01.123456+01:00``). Every parsed event is returned with a
timezone-aware UTC timestamp so it can be correlated with Windows events.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Iterable, Iterator

from ..models import AuthEvent

_SYSLOG_HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
_RFC3339_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

# (compiled pattern, action, programs it applies to)
_MESSAGE_RULES: list[tuple[re.Pattern[str], str, tuple[str, ...]]] = [
    (
        re.compile(r"^Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"),
        "login_failure",
        ("sshd",),
    ),
    (
        re.compile(r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+) port \d+"),
        "login_success",
        ("sshd",),
    ),
    (
        re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)"),
        "invalid_user",
        ("sshd",),
    ),
    (
        re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.+)$"),
        "sudo_command",
        ("sudo",),
    ),
    (
        re.compile(r"^new user: name=(?P<user>[^,]+),"),
        "user_created",
        ("useradd", "adduser"),
    ),
    (
        re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"),
        "group_member_added",
        ("usermod",),
    ),
    (
        re.compile(r"^user (?P<user>\S+) added by \S+ to group (?P<group>\S+)"),
        "group_member_added",
        ("gpasswd",),
    ),
]


def _parse_timestamp(raw: str, year: int, tz: tzinfo) -> datetime:
    if raw[0].isdigit():
        ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return ts.astimezone(timezone.utc)
    ts = datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")
    return ts.replace(tzinfo=tz).astimezone(timezone.utc)


def parse_line(line: str, year: int | None = None, tz: tzinfo = timezone.utc) -> AuthEvent | None:
    """Parse one log line. Returns ``None`` for lines that are not security-relevant."""
    line = line.rstrip("\n")
    header = _RFC3339_HEADER.match(line) or _SYSLOG_HEADER.match(line)
    if not header:
        return None
    prog = header.group("prog").split("/")[-1]
    msg = header.group("msg")
    for pattern, action, programs in _MESSAGE_RULES:
        if prog not in programs:
            continue
        m = pattern.match(msg)
        if not m:
            continue
        fields = m.groupdict()
        extra = {k: v for k, v in fields.items() if k not in ("user", "ip") and v is not None}
        if "invalid user" in msg:
            extra["invalid_user"] = True
        return AuthEvent(
            timestamp=_parse_timestamp(header.group("ts"), year or datetime.now().year, tz),
            source="linux",
            host=header.group("host"),
            action=action,
            user=fields.get("user"),
            src_ip=fields.get("ip"),
            event_id=prog,
            raw=line,
            extra=extra,
        )
    return None


def parse_lines(lines: Iterable[str], year: int | None = None, tz: tzinfo = timezone.utc) -> Iterator[AuthEvent]:
    for line in lines:
        event = parse_line(line, year=year, tz=tz)
        if event is not None:
            yield event


def parse_file(path: str | Path, year: int | None = None, tz: tzinfo = timezone.utc) -> list[AuthEvent]:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return list(parse_lines(handle, year=year, tz=tz))
