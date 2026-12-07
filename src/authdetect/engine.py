"""Detection engine.

Rules are declared in YAML (see ``rules/default_rules.yaml``) and come in
three types:

``match``
    Every single event that satisfies ``where`` becomes an alert, optionally
    restricted to ``outside_hours``. Used for high-signal one-off events such as
    a new account or a cleared audit log.

``aggregate``
    Events that satisfy ``where`` are grouped by ``group_by``; an alert fires
    when, inside a sliding ``window``, either the number of events reaches
    ``threshold`` or (with ``distinct``) the number of distinct values of a
    field reaches ``threshold``. Follow-up events in the same burst are added to
    the open alert instead of raising duplicates.

``sequence``
    Detects ``threshold`` or more events matching ``first`` followed by an event
    matching ``then`` from the same group within ``window`` - e.g. many failed
    logins followed by a success (a brute force that worked).
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml

from .models import SEVERITY_ORDER, Alert, AuthEvent

RULE_TYPES = {"match", "aggregate", "sequence"}


class RuleError(ValueError):
    """Raised when a rule file is invalid."""


def _parse_window(value: Any) -> timedelta:
    if isinstance(value, (int, float)):
        return timedelta(seconds=value)
    text = str(value).strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text[-1] in units and text[:-1].isdigit():
        return timedelta(seconds=int(text[:-1]) * units[text[-1]])
    raise RuleError(f"invalid window '{value}' (use e.g. 90s, 5m, 1h)")


def _matches(where: dict[str, Any], event: AuthEvent) -> bool:
    """Check every condition in ``where`` (logical AND).

    * ``field: value`` or ``field: [v1, v2]`` - case-insensitive equality (any of)
    * ``field__contains: text`` or a list - substring match (any of)
    * prefix ``not_`` to negate either form, e.g. ``not_logon_type: ["5"]``
    """
    for key, expected in where.items():
        negate = key.startswith("not_")
        name = key[4:] if negate else key
        contains = name.endswith("__contains")
        if contains:
            name = name[: -len("__contains")]
        actual = event.get(name)
        options = expected if isinstance(expected, list) else [expected]
        if actual is None:
            hit = (not contains) and any(o is None for o in options)
        elif contains:
            text = str(actual).lower()
            hit = any(str(o).lower() in text for o in options if o is not None)
        else:
            hit = any(o is not None and str(actual).lower() == str(o).lower() for o in options)
        if hit == negate:
            return False
    return True


@dataclass
class Rule:
    id: str
    title: str
    type: str
    severity: str
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    where: dict[str, Any] = field(default_factory=dict)
    group_by: list[str] = field(default_factory=list)
    threshold: int = 1
    distinct: str | None = None
    window: timedelta = timedelta(minutes=5)
    first: dict[str, Any] = field(default_factory=dict)
    then: dict[str, Any] = field(default_factory=dict)
    outside_hours: tuple[int, int] | None = None
    response: list[str] = field(default_factory=list)
    enabled: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Rule":
        missing = [k for k in ("id", "title", "type", "severity") if k not in data]
        if missing:
            raise RuleError(f"rule {data.get('id', '?')}: missing {', '.join(missing)}")
        if data["type"] not in RULE_TYPES:
            raise RuleError(f"rule {data['id']}: unknown type '{data['type']}'")
        if data["severity"] not in SEVERITY_ORDER:
            raise RuleError(f"rule {data['id']}: unknown severity '{data['severity']}'")
        hours = data.get("outside_hours")
        if hours is not None:
            if len(hours) != 2 or not all(0 <= int(h) <= 24 for h in hours):
                raise RuleError(f"rule {data['id']}: outside_hours must be [start, end] in 0-24")
            hours = (int(hours[0]), int(hours[1]))
        rule = cls(
            id=str(data["id"]),
            title=data["title"],
            type=data["type"],
            severity=data["severity"],
            description=data.get("description", "").strip(),
            mitre=list(data.get("mitre", [])),
            where=dict(data.get("where", {})),
            group_by=list(data.get("group_by", [])),
            threshold=int(data.get("threshold", 1)),
            distinct=data.get("distinct"),
            window=_parse_window(data.get("window", "5m")),
            first=dict(data.get("first", {})),
            then=dict(data.get("then", {})),
            outside_hours=hours,
            response=list(data.get("response", [])),
            enabled=bool(data.get("enabled", True)),
        )
        if rule.type == "sequence" and (not rule.first or not rule.then):
            raise RuleError(f"rule {rule.id}: sequence rules need 'first' and 'then'")
        if rule.type in ("aggregate", "sequence") and not rule.group_by:
            raise RuleError(f"rule {rule.id}: {rule.type} rules need 'group_by'")
        return rule

    def _key(self, event: AuthEvent) -> tuple:
        return tuple(event.get(f) for f in self.group_by)

    def _new_alert(self, key: tuple, events: list[AuthEvent]) -> Alert:
        return Alert(
            rule_id=self.id,
            title=self.title,
            severity=self.severity,
            description=self.description,
            mitre=self.mitre,
            group=dict(zip(self.group_by, key)),
            events=list(events),
            response=self.response,
        )

    # -- evaluators -------------------------------------------------------
    def evaluate(self, events: list[AuthEvent]) -> list[Alert]:
        if not self.enabled:
            return []
        return {"match": self._match, "aggregate": self._aggregate, "sequence": self._sequence}[self.type](events)

    def _in_off_hours(self, event: AuthEvent) -> bool:
        if self.outside_hours is None:
            return True
        start, end = self.outside_hours  # business hours, UTC
        return not (start <= event.timestamp.hour < end)

    def _match(self, events: list[AuthEvent]) -> list[Alert]:
        alerts = []
        for event in events:
            if _matches(self.where, event) and self._in_off_hours(event):
                key = self._key(event) if self.group_by else ()
                alerts.append(self._new_alert(key, [event]))
        return alerts

    def _aggregate(self, events: list[AuthEvent]) -> list[Alert]:
        groups: dict[tuple, list[AuthEvent]] = defaultdict(list)
        for event in events:
            if _matches(self.where, event):
                key = self._key(event)
                if all(v is not None for v in key):
                    groups[key].append(event)

        alerts: list[Alert] = []
        for key, group_events in groups.items():
            window: deque[AuthEvent] = deque()
            current: Alert | None = None
            for event in group_events:
                window.append(event)
                while event.timestamp - window[0].timestamp > self.window:
                    window.popleft()
                if current is not None and event.timestamp - current.last_seen <= self.window:
                    current.add(event)
                    continue
                current = None
                if self._metric(window) >= self.threshold:
                    current = self._new_alert(key, list(window))
                    alerts.append(current)
        return alerts

    def _metric(self, window: Iterable[AuthEvent]) -> int:
        if self.distinct:
            return len({e.get(self.distinct) for e in window if e.get(self.distinct) is not None})
        return sum(1 for _ in window)

    def _sequence(self, events: list[AuthEvent]) -> list[Alert]:
        pending: dict[tuple, deque[AuthEvent]] = defaultdict(deque)
        alerts: list[Alert] = []
        for event in events:
            is_first = _matches(self.first, event)
            is_then = _matches(self.then, event)
            if not (is_first or is_then):
                continue
            key = self._key(event)
            if any(v is None for v in key):
                continue
            queue = pending[key]
            while queue and event.timestamp - queue[0].timestamp > self.window:
                queue.popleft()
            if is_then and len(queue) >= self.threshold:
                alerts.append(self._new_alert(key, list(queue) + [event]))
                queue.clear()
            elif is_first:
                queue.append(event)
        return alerts


def load_rules(path: str | Path) -> list[Rule]:
    with open(path, encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    items = data.get("rules", []) if isinstance(data, dict) else data
    rules = [Rule.from_dict(item) for item in items]
    ids = [r.id for r in rules]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise RuleError(f"duplicate rule ids: {', '.join(sorted(duplicates))}")
    return rules


def run(rules: list[Rule], events: list[AuthEvent]) -> list[Alert]:
    """Evaluate every rule against the (time-sorted) events."""
    ordered = sorted(events, key=lambda e: e.timestamp)
    alerts: list[Alert] = []
    for rule in rules:
        alerts.extend(rule.evaluate(ordered))
    alerts.sort(key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen))
    return alerts
