from datetime import datetime, timedelta, timezone

import pytest

from authdetect.engine import Rule, RuleError, load_rules, run
from authdetect.models import AuthEvent

T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def ev(seconds, action="login_failure", user="root", ip="203.0.113.1", **extra):
    logon_type = extra.pop("logon_type", None)
    return AuthEvent(timestamp=T0 + timedelta(seconds=seconds), source="linux", host="h1",
                     action=action, user=user, src_ip=ip, logon_type=logon_type, extra=extra)


def rule(**kw):
    base = {"id": "T-1", "title": "test", "type": "aggregate", "severity": "high",
            "where": {"action": "login_failure"}, "group_by": ["src_ip"], "threshold": 5, "window": "60s"}
    base.update(kw)
    return Rule.from_dict(base)


class TestAggregate:
    def test_fires_at_threshold(self):
        alerts = rule().evaluate([ev(i * 5) for i in range(5)])
        assert len(alerts) == 1 and alerts[0].count == 5

    def test_below_threshold_is_silent(self):
        assert rule().evaluate([ev(i * 5) for i in range(4)]) == []

    def test_events_outside_window_do_not_count(self):
        assert rule().evaluate([ev(i * 20) for i in range(5)]) == []  # spans 80s > 60s

    def test_one_alert_per_burst(self):
        alerts = rule().evaluate([ev(i * 2) for i in range(50)])
        assert len(alerts) == 1 and alerts[0].count == 50

    def test_new_burst_after_quiet_period_raises_new_alert(self):
        events = [ev(i) for i in range(5)] + [ev(600 + i) for i in range(5)]
        assert len(rule().evaluate(events)) == 2

    def test_sources_are_grouped_separately(self):
        events = [ev(i, ip="203.0.113.1") for i in range(3)] + [ev(i, ip="203.0.113.2") for i in range(3)]
        assert rule().evaluate(sorted(events, key=lambda e: e.timestamp)) == []

    def test_distinct_counts_unique_values(self):
        spray = rule(distinct="user", threshold=4, window="10m")
        same_user = [ev(i * 30) for i in range(10)]
        many_users = [ev(i * 30, user=f"u{i}") for i in range(4)]
        assert spray.evaluate(same_user) == []
        assert len(spray.evaluate(many_users)) == 1


class TestSequence:
    seq = dict(type="sequence", first={"action": "login_failure"}, then={"action": "login_success"}, threshold=3, window="5m", where={})

    def test_failures_then_success(self):
        events = [ev(0), ev(10), ev(20), ev(30, action="login_success")]
        alerts = rule(**self.seq).evaluate(events)
        assert len(alerts) == 1 and alerts[0].count == 4

    def test_success_without_enough_failures(self):
        assert rule(**self.seq).evaluate([ev(0), ev(10), ev(30, action="login_success")]) == []

    def test_old_failures_expire(self):
        assert rule(**self.seq).evaluate([ev(0), ev(10), ev(20), ev(400, action="login_success")]) == []

    def test_success_from_other_source_does_not_match(self):
        events = [ev(0), ev(10), ev(20), ev(30, action="login_success", ip="10.0.0.9")]
        assert rule(**self.seq).evaluate(events) == []


class TestMatch:
    def test_outside_hours(self):
        r = rule(type="match", where={"action": "login_success"}, outside_hours=[6, 20], group_by=[])
        day = ev(0, action="login_success")            # 12:00
        night = ev(11 * 3600, action="login_success")  # 23:00
        assert [a.events[0] for a in r.evaluate([day, night])] == [night]

    def test_contains_and_not_operators(self):
        r = rule(type="match", where={"action": "sudo_command", "command__contains": ["/bin/bash"], "not_user": "admin"}, group_by=[])
        hit = ev(0, action="sudo_command", user="deploy", command="/bin/bash")
        allowed_user = ev(1, action="sudo_command", user="admin", command="/bin/bash")
        harmless = ev(2, action="sudo_command", user="deploy", command="/usr/bin/apt update")
        assert [a.events[0] for a in r.evaluate([hit, allowed_user, harmless])] == [hit]

    def test_matching_is_case_insensitive_and_type_tolerant(self):
        r = rule(type="match", where={"action": "login_success", "logon_type": 10, "ip_scope": "external"}, group_by=[])
        e = ev(0, action="login_success", logon_type="10")
        assert len(r.evaluate([e])) == 1


class TestRuleValidation:
    @pytest.mark.parametrize("override,message", [
        ({"type": "nope"}, "unknown type"),
        ({"severity": "urgent"}, "unknown severity"),
        ({"window": "five minutes"}, "invalid window"),
        ({"group_by": []}, "need 'group_by'"),
        ({"type": "sequence", "first": {}, "then": {}}, "need 'first' and 'then'"),
        ({"outside_hours": [25, 3]}, "outside_hours"),
    ])
    def test_invalid_rules_are_rejected(self, override, message):
        with pytest.raises(RuleError, match=message):
            rule(**override)

    def test_missing_fields(self):
        with pytest.raises(RuleError, match="missing"):
            Rule.from_dict({"id": "X"})

    def test_duplicate_ids(self, tmp_path):
        path = tmp_path / "r.yaml"
        path.write_text("rules:\n" + "  - {id: A, title: a, type: match, severity: low, where: {action: x}}\n" * 2)
        with pytest.raises(RuleError, match="duplicate"):
            load_rules(path)

    def test_disabled_rule_never_fires(self):
        assert rule(enabled=False).evaluate([ev(i) for i in range(20)]) == []


def test_run_sorts_by_severity_then_time():
    low = rule(id="L", type="match", severity="low", where={"action": "login_success"}, group_by=[])
    high = rule(id="H", threshold=2)
    alerts = run([low, high], [ev(50, action="login_success"), ev(0), ev(1)])
    assert [a.rule_id for a in alerts] == ["H", "L"]


def test_alert_id_is_stable():
    a1 = rule().evaluate([ev(i) for i in range(5)])[0]
    a2 = rule().evaluate([ev(i) for i in range(5)])[0]
    assert a1.alert_id == a2.alert_id and a1.alert_id.startswith("ALR-")
