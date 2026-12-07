"""Run the bundled rules against the labelled synthetic dataset and compare with ground truth."""
import json
from pathlib import Path

import pytest

from authdetect import cli, engine
from authdetect.parsers import linux_auth, windows_security

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "datasets"


@pytest.fixture(scope="module")
def alerts():
    events = linux_auth.parse_file(DATA / "linux_auth.log", year=2026)
    events += windows_security.parse_file(DATA / "windows_security.jsonl")
    return engine.run(engine.load_rules(ROOT / "rules" / "default_rules.yaml"), events)


def _matches(alert, key):
    d = alert.to_dict()
    for field, value in key.items():
        pool = {"src_ip": d["src_ips"], "user": d["users"], "host": d["hosts"]}[field]
        if value not in pool:
            return False
    return True


def test_every_expected_alert_fires_exactly_once(alerts):
    truth = json.loads((DATA / "ground_truth.json").read_text())["expected_alerts"]
    unmatched = list(alerts)
    for expected in truth:
        hits = [a for a in unmatched if a.rule_id == expected["rule_id"] and _matches(a, expected["key"])]
        assert len(hits) == 1, f"{expected['scenario']}: expected 1 {expected['rule_id']} alert, got {len(hits)}"
        unmatched.remove(hits[0])
    assert unmatched == [], f"unexpected alerts: {[(a.rule_id, a.group) for a in unmatched]}"


def test_benign_activity_is_not_flagged(alerts):
    benign_sources = {"10.0.0.21", "10.0.0.22", "10.0.0.15", "10.0.0.5", "10.0.1.31", "10.0.1.32", "10.0.1.33", "10.0.2.10"}
    flagged = {ip for a in alerts for ip in a.to_dict()["src_ips"]}
    assert not (flagged & benign_sources)


def test_cli_writes_all_report_formats(tmp_path, capsys):
    code = cli.main(["analyze", "--linux", str(DATA / "linux_auth.log"), "--windows", str(DATA / "windows_security.jsonl"),
                     "--year", "2026", "--out", str(tmp_path)])
    assert code == 0
    for name in ("alerts.json", "alerts.csv", "report.md", "report.html"):
        assert (tmp_path / name).stat().st_size > 0
    payload = json.loads((tmp_path / "alerts.json").read_text())
    assert payload["summary"]["alert_count"] == 16
    assert "Alerts: 16" in capsys.readouterr().out


def test_cli_fail_on_exit_code(tmp_path):
    args = ["analyze", "--linux", str(DATA / "linux_auth.log"), "--year", "2026", "--out", str(tmp_path), "--format", "json"]
    assert cli.main(args + ["--fail-on", "critical"]) == 2


def test_cli_reports_bad_input(tmp_path, capsys):
    assert cli.main(["analyze", "--linux", str(tmp_path / "missing.log")]) == 1
    assert "error" in capsys.readouterr().err
