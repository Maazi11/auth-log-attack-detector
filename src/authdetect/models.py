"""Core data models: normalized authentication events and alerts."""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class AuthEvent:
    """One authentication-relevant event, normalized from any log source.

    ``action`` is the common vocabulary every parser maps into, so detection
    rules never need to know whether an event came from Linux or Windows.
    """

    timestamp: datetime
    source: str  # "linux" or "windows"
    host: str
    action: str  # login_failure, login_success, user_created, group_member_added, ...
    user: str | None = None
    src_ip: str | None = None
    event_id: str | None = None  # Windows Event ID or Linux program name
    logon_type: str | None = None
    raw: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def ip_scope(self) -> str:
        """Label the source address as internal, external or unknown."""
        if not self.src_ip:
            return "unknown"
        try:
            addr = ipaddress.ip_address(self.src_ip)
        except ValueError:
            return "unknown"
        if addr.is_loopback or addr.is_private:
            # RFC 5737 documentation ranges are flagged private by Python;
            # treat them as external because the synthetic dataset uses them
            # to stand in for internet attackers.
            for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
                if addr in ipaddress.ip_network(net):
                    return "external"
            return "internal"
        return "external"

    def get(self, name: str) -> Any:
        """Read a field by name, falling back to ``extra``."""
        if name == "ip_scope":
            return self.ip_scope
        if hasattr(self, name) and name != "extra":
            return getattr(self, name)
        return self.extra.get(name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "host": self.host,
            "action": self.action,
            "user": self.user,
            "src_ip": self.src_ip,
            "ip_scope": self.ip_scope,
            "event_id": self.event_id,
            "logon_type": self.logon_type,
            "extra": self.extra,
            "raw": self.raw,
        }


@dataclass
class Alert:
    """A detection result with the evidence that triggered it."""

    rule_id: str
    title: str
    severity: str
    description: str
    mitre: list[str]
    group: dict[str, Any]
    events: list[AuthEvent]
    response: list[str] = field(default_factory=list)

    @property
    def first_seen(self) -> datetime:
        return self.events[0].timestamp

    @property
    def last_seen(self) -> datetime:
        return self.events[-1].timestamp

    @property
    def count(self) -> int:
        return len(self.events)

    @property
    def alert_id(self) -> str:
        seed = f"{self.rule_id}|{sorted(self.group.items())}|{self.first_seen.isoformat()}"
        return "ALR-" + hashlib.sha1(seed.encode()).hexdigest()[:10].upper()

    def add(self, event: AuthEvent) -> None:
        self.events.append(event)

    def to_dict(self, include_events: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "mitre": self.mitre,
            "group": self.group,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": self.count,
            "users": sorted({e.user for e in self.events if e.user}),
            "src_ips": sorted({e.src_ip for e in self.events if e.src_ip}),
            "hosts": sorted({e.host for e in self.events if e.host}),
            "response": self.response,
        }
        if include_events:
            data["evidence"] = [e.to_dict() for e in self.events]
        return data
