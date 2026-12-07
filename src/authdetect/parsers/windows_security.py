"""Parser for Windows Security event log exports in JSON Lines format.

Each line is one event as produced by ``scripts/Export-SecurityEvents.ps1``
(Get-WinEvent -> flattened EventData -> ConvertTo-Json -Compress). Field
names follow the Windows EventData schema, so the same parser also accepts
exports from Winlogbeat/Wazuh after a simple field rename.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..models import AuthEvent

# Windows Event ID -> normalized action
EVENT_ACTIONS: dict[int, str] = {
    4624: "login_success",
    4625: "login_failure",
    4672: "special_privileges",
    4720: "user_created",
    4728: "group_member_added",  # global security group
    4732: "group_member_added",  # local security group
    4756: "group_member_added",  # universal security group
    4740: "account_lockout",
    1102: "log_cleared",
}

LOGON_TYPES = {
    "2": "Interactive",
    "3": "Network",
    "4": "Batch",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

_EMPTY = {None, "", "-", "::1", "127.0.0.1"}


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return None if value in _EMPTY else value


def _parse_time(value: str) -> datetime:
    # Accept "2026-12-07T10:00:00Z", offsets, and 7-digit .NET fractions.
    value = value.strip().replace("Z", "+00:00")
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", value)
    if not m:
        raise ValueError(f"unrecognised timestamp '{value}'")
    head, frac, offset = m.group(1), m.group(2) or "", m.group(3)
    # Python 3.10's fromisoformat only accepts 0, 3 or 6 fractional digits; .NET writes 7.
    value = head + (f".{(frac + '000000')[:6]}" if frac else "") + offset
    ts = datetime.fromisoformat(value)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def parse_record(record: dict[str, Any]) -> AuthEvent | None:
    """Convert one exported event record into an AuthEvent."""
    try:
        event_id = int(record.get("EventID") or record.get("Id"))
    except (TypeError, ValueError):
        return None
    action = EVENT_ACTIONS.get(event_id)
    if action is None:
        return None

    extra: dict[str, Any] = {}
    user = _clean(record.get("TargetUserName"))
    if event_id in (4728, 4732, 4756):
        # For group changes TargetUserName is the *group*; the member is in MemberName/MemberSid.
        extra["group"] = user
        member = _clean(record.get("MemberName"))
        if member and member.upper().startswith("CN="):
            member = member.split(",")[0][3:]
        user = member or _clean(record.get("MemberSid"))
        extra["changed_by"] = _clean(record.get("SubjectUserName"))
    elif event_id == 4720:
        extra["created_by"] = _clean(record.get("SubjectUserName"))
    elif event_id in (4672, 1102):
        user = _clean(record.get("SubjectUserName")) or user

    if event_id == 4625:
        extra["status"] = _clean(record.get("Status"))
        extra["sub_status"] = _clean(record.get("SubStatus"))

    logon_type = _clean(record.get("LogonType"))
    if logon_type:
        extra["logon_type_name"] = LOGON_TYPES.get(logon_type, "Unknown")

    return AuthEvent(
        timestamp=_parse_time(str(record["TimeCreated"])),
        source="windows",
        host=_clean(record.get("Computer")) or "unknown",
        action=action,
        user=user,
        src_ip=_clean(record.get("IpAddress")),
        event_id=str(event_id),
        logon_type=logon_type,
        raw=json.dumps(record, sort_keys=True),
        extra={k: v for k, v in extra.items() if v is not None},
    )


def parse_lines(lines: Iterable[str]) -> Iterator[AuthEvent]:
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {number}: invalid JSON ({exc.msg})") from exc
        event = parse_record(record)
        if event is not None:
            yield event


def parse_file(path: str | Path) -> list[AuthEvent]:
    with open(path, encoding="utf-8-sig") as handle:
        return list(parse_lines(handle))
