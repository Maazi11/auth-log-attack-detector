import json
from datetime import datetime, timedelta, timezone

import pytest

from authdetect.parsers import linux_auth, windows_security


class TestLinuxAuth:
    def test_failed_password(self):
        e = linux_auth.parse_line("Dec  1 10:02:00 web01 sshd[123]: Failed password for root from 203.0.113.45 port 51000 ssh2", year=2026)
        assert e.action == "login_failure"
        assert (e.user, e.src_ip, e.host) == ("root", "203.0.113.45", "web01")
        assert e.timestamp == datetime(2026, 12, 1, 10, 2, tzinfo=timezone.utc)
        assert e.ip_scope == "external"

    def test_failed_password_invalid_user(self):
        e = linux_auth.parse_line("Dec  1 10:02:04 web01 sshd[124]: Failed password for invalid user admin from 203.0.113.45 port 51001 ssh2", year=2026)
        assert e.user == "admin"
        assert e.extra["invalid_user"] is True

    def test_accepted_publickey(self):
        e = linux_auth.parse_line("Dec  1 07:00:05 web01 sshd[31106]: Accepted publickey for svc_monitor from 10.0.0.5 port 35701 ssh2", year=2026)
        assert e.action == "login_success"
        assert e.extra["method"] == "publickey"
        assert e.ip_scope == "internal"

    def test_sudo_command(self):
        e = linux_auth.parse_line("Dec  1 21:50:10 web01 sudo[9]:    deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash", year=2026)
        assert e.action == "sudo_command"
        assert e.user == "deploy"
        assert e.extra["command"] == "/bin/bash"
        assert e.extra["target"] == "root"

    def test_useradd_and_group_changes(self):
        created = linux_auth.parse_line("Dec  1 21:51:00 web01 useradd[1]: new user: name=sysupdate, UID=1005, GID=1005", year=2026)
        assert (created.action, created.user) == ("user_created", "sysupdate")
        added = linux_auth.parse_line("Dec  1 21:51:20 web01 usermod[2]: add 'sysupdate' to group 'sudo'", year=2026)
        assert (added.action, added.user, added.extra["group"]) == ("group_member_added", "sysupdate", "sudo")
        gp = linux_auth.parse_line("Dec  1 21:52:00 web01 gpasswd[3]: user eve added by root to group wheel", year=2026)
        assert (gp.user, gp.extra["group"]) == ("eve", "wheel")

    def test_rfc3339_timestamp_is_converted_to_utc(self):
        e = linux_auth.parse_line("2026-12-01T11:02:00.123456+01:00 web01 sshd[5]: Failed password for root from 203.0.113.45 port 1 ssh2")
        assert e.timestamp == datetime(2026, 12, 1, 10, 2, 0, 123456, tzinfo=timezone.utc)

    def test_local_timezone_offset(self):
        cet = timezone(timedelta(hours=1))
        e = linux_auth.parse_line("Dec  1 11:00:00 web01 sshd[5]: Failed password for root from 203.0.113.45 port 1 ssh2", year=2026, tz=cet)
        assert e.timestamp.hour == 10

    @pytest.mark.parametrize("line", [
        "Dec  1 10:00:00 web01 CRON[1]: pam_unix(cron:session): session opened for user root",
        "Dec  1 10:00:00 web01 sshd[1]: Connection closed by 10.0.0.1 port 22",
        "not a syslog line",
        "",
    ])
    def test_irrelevant_lines_are_ignored(self, line):
        assert linux_auth.parse_line(line, year=2026) is None


class TestWindowsSecurity:
    def test_failed_logon(self):
        e = windows_security.parse_record({
            "TimeCreated": "2026-12-02T02:10:00.0000000Z", "EventID": 4625, "Computer": "WS1",
            "TargetUserName": "Administrator", "IpAddress": "203.0.113.99", "LogonType": "3",
            "Status": "0xC000006D", "SubStatus": "0xC000006A",
        })
        assert e.action == "login_failure"
        assert e.logon_type == "3"
        assert e.extra["sub_status"] == "0xC000006A"
        assert e.extra["logon_type_name"] == "Network"
        assert e.timestamp == datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)

    def test_group_membership_uses_member_not_group(self):
        e = windows_security.parse_record({
            "TimeCreated": "2026-12-02T02:19:30Z", "EventID": 4732, "Computer": "WS1",
            "TargetUserName": "Administrators", "MemberName": "CN=svc_backup2,OU=Users,DC=corp,DC=local",
            "SubjectUserName": "Administrator",
        })
        assert e.action == "group_member_added"
        assert e.user == "svc_backup2"
        assert e.extra == {"group": "Administrators", "changed_by": "Administrator"}

    def test_placeholder_ip_is_dropped(self):
        e = windows_security.parse_record({"TimeCreated": "2026-12-01T00:00:00Z", "EventID": 4624, "Computer": "WS1",
                                           "TargetUserName": "SYSTEM", "IpAddress": "-", "LogonType": "5"})
        assert e.src_ip is None
        assert e.ip_scope == "unknown"

    def test_log_cleared_user_is_subject(self):
        e = windows_security.parse_record({"TimeCreated": "2026-12-02T02:24:00Z", "EventID": 1102, "Computer": "WS1", "SubjectUserName": "Administrator"})
        assert (e.action, e.user) == ("log_cleared", "Administrator")

    def test_unknown_event_ids_are_skipped(self):
        assert windows_security.parse_record({"TimeCreated": "2026-12-01T00:00:00Z", "EventID": 4688, "Computer": "WS1"}) is None
        assert windows_security.parse_record({"TimeCreated": "2026-12-01T00:00:00Z", "Computer": "WS1"}) is None

    def test_invalid_json_reports_line_number(self):
        lines = [json.dumps({"TimeCreated": "2026-12-01T00:00:00Z", "EventID": 4624, "Computer": "A"}), "{broken"]
        with pytest.raises(ValueError, match="line 2"):
            list(windows_security.parse_lines(lines))


@pytest.mark.parametrize("raw,expected", [
    ("2026-12-02T02:10:00.0000000Z", datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)),            # .NET 7 digits
    ("2026-12-02T03:10:00.1234567+01:00", datetime(2026, 12, 2, 2, 10, 0, 123456, tzinfo=timezone.utc)),
    ("2026-12-02T02:10:00.5Z", datetime(2026, 12, 2, 2, 10, 0, 500000, tzinfo=timezone.utc)),         # 1 digit
    ("2026-12-02T02:10:00", datetime(2026, 12, 2, 2, 10, tzinfo=timezone.utc)),                       # naive = UTC
])
def test_windows_timestamp_formats(raw, expected):
    assert windows_security._parse_time(raw) == expected
