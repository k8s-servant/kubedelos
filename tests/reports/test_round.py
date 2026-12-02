"""Tests for a report round: the first round is a dry run, a round never sends twice, failures are recorded by class."""

import email
import logging
import smtplib
import socket
from datetime import UTC, date, datetime, timedelta
from email.policy import default as default_policy
from zoneinfo import ZoneInfo

import pytest
from aiosmtpd.controller import Controller

from kubedelos.config import Settings
from kubedelos.notify.smtp import SmtpSender, from_settings
from kubedelos.reports.round import _masked, preview, preview_plan, run_round
from kubedelos.store import reportlog
from kubedelos.store.queries import newest_sweep_run
from tests.reports.conftest import SeedImage, seed_run

FIRE = datetime(2026, 12, 7, 7, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 7, 7, 1, tzinfo=UTC)
FIXABLE = [("CVE-2026-0001", "CRITICAL", "openssl", "3.0.1", "3.0.9")]
NO_FIX = [("CVE-2026-0002", "HIGH", "zlib", "1.2", None)]


class FakeSender:
    def __init__(self, fail_for=(), raise_on_first=None, raise_from=None, unsupported_for=()):
        self.sent = []
        self.calls = 0
        self.fail_for = set(fail_for)
        self.unsupported_for = set(unsupported_for)
        self.raise_on_first = raise_on_first
        self.raise_from = raise_from  # (call number, exception): raise it on that call and every later one

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def send(self, message):
        self.calls += 1
        if self.raise_on_first is not None:
            raise self.raise_on_first
        if self.raise_from is not None and self.calls >= self.raise_from[0]:
            raise self.raise_from[1]
        if message["To"] in self.unsupported_for:
            raise smtplib.SMTPNotSupportedError("SMTPUTF8 is not supported")
        if message["To"] in self.fail_for:
            raise smtplib.SMTPRecipientsRefused({message["To"]: (550, b"no such user, login s3cret-pass")})
        self.sent.append(message)


class Opener:
    """open_sender for tests: counts the opens and hands out one sender."""

    def __init__(self, sender=None, error=None):
        self.sender = sender or FakeSender()
        self.error = error
        self.opened = 0

    def __call__(self):
        self.opened += 1
        if self.error is not None:
            raise self.error
        return self.sender


def _settings(tmp_path, **overrides):
    values = {
        "data_dir": tmp_path,
        "cluster_name": "my-cluster",
        "reports_mode": "send",
        "smtp_host": "mail.example.com",
        "smtp_from_address": "kubedelos@example.com",
        "admin_recipient": "ops@example.com",
    }
    values.update(overrides)
    return Settings(**values)


def _seed(repo, extra=()):
    return seed_run(
        repo,
        images=[
            SeedImage("registry.example.com/a:1", {"ns-a": "a@example.com"}, FIXABLE),
            SeedImage("registry.example.com/b:1", {"ns-b": "b@example.com"}, FIXABLE),
            *extra,
        ],
    )


def _finished_round(conn, fire=FIRE - timedelta(days=7), run_id=1):
    """An earlier round that finished on a run (round rows name runs without a foreign key)."""
    key = reportlog.fire_key(fire)
    reportlog.start_round(conn, key, "dry-run", run_id, NOW)
    reportlog.finish_round(conn, key, NOW)


def _rows(conn, fire=FIRE):
    rows = conn.execute(
        "SELECT recipient, kind, status, reason, error_class, run_id, at FROM report_send WHERE fire_time = ?"
        " ORDER BY id",
        (reportlog.fire_key(fire),),
    ).fetchall()
    return {r["recipient"]: r for r in rows}


def _run(conn, settings, opener, fire=FIRE, now=NOW):
    return run_round(conn, settings, fire=fire, open_sender=opener, now=lambda: now)


def test_off_does_nothing(conn, repo, tmp_path):
    _seed(repo)
    opener = Opener()
    assert _run(conn, _settings(tmp_path, reports_mode="off"), opener) is None
    assert opener.opened == 0 and reportlog.round_mode(conn, reportlog.fire_key(FIRE)) is None


def test_first_round_is_a_dry_run_even_in_send_mode(conn, repo, tmp_path):
    run_id = _seed(repo)
    opener = Opener()
    result = _run(conn, _settings(tmp_path), opener)
    assert result.mode == "dry-run" and result.run_id == run_id
    assert [m["To"] for m in opener.sender.sent] == ["ops@example.com"]
    assert opener.sender.sent[0]["Subject"].startswith("[dry run] ")
    statuses = {address: row["status"] for address, row in _rows(conn).items()}
    assert statuses == {"a@example.com": "dry-run", "b@example.com": "dry-run", "ops@example.com": "sent"}
    assert reportlog.round_mode(conn, reportlog.fire_key(FIRE)) == ("dry-run", True)


def test_second_round_sends_to_owners_then_admin(conn, repo, tmp_path):
    _seed(repo)
    _finished_round(conn)
    opener = Opener()
    result = _run(conn, _settings(tmp_path), opener)
    assert result.mode == "send"
    assert [m["To"] for m in opener.sender.sent] == ["a@example.com", "b@example.com", "ops@example.com"]
    assert not opener.sender.sent[-1]["Subject"].startswith("[dry run]")
    assert [(o.recipient, o.kind, o.status) for o in result.outcomes] == [
        ("a@example.com", "owner", "sent"),
        ("b@example.com", "owner", "sent"),
        ("ops@example.com", "admin", "sent"),
    ]
    assert opener.opened == 1
    csv = opener.sender.sent[0].get_payload()[-1]
    assert csv.get_content_type() == "text/csv" and "ns-a" in csv.get_content() and "ns-b" not in csv.get_content()


def test_same_round_twice_sends_nothing_more(conn, repo, tmp_path):
    _seed(repo)
    _finished_round(conn)
    opener = Opener()
    _run(conn, _settings(tmp_path), opener)
    assert _run(conn, _settings(tmp_path), opener) is None
    assert len(opener.sender.sent) == 3 and opener.opened == 1


def test_unfinished_round_resumes_without_doubles_and_keeps_its_mode(conn, repo, tmp_path):
    run_id = _seed(repo)
    _finished_round(conn)
    key = reportlog.fire_key(FIRE)
    reportlog.start_round(conn, key, "dry-run", run_id, NOW)
    reportlog.record(conn, key, "a@example.com", "owner", run_id, "dry-run", now=NOW)
    opener = Opener()
    result = _run(conn, _settings(tmp_path), opener)
    assert result.mode == "dry-run"
    assert [o.recipient for o in result.outcomes] == ["b@example.com", "ops@example.com"]
    count = conn.execute(
        "SELECT COUNT(*) FROM report_send WHERE fire_time = ? AND recipient = 'a@example.com'", (key,)
    ).fetchone()[0]
    assert count == 1
    assert [m["To"] for m in opener.sender.sent] == ["ops@example.com"]


def test_failed_recipient_recorded_by_class_and_round_goes_on(conn, repo, tmp_path, caplog):
    _seed(repo)
    _finished_round(conn)
    opener = Opener(FakeSender(fail_for={"a@example.com"}))
    with caplog.at_level(logging.DEBUG, logger="kubedelos.reports"):
        _run(conn, _settings(tmp_path), opener)
    rows = _rows(conn)
    statuses = {address: row["status"] for address, row in rows.items()}
    assert statuses == {"a@example.com": "failed", "b@example.com": "sent", "ops@example.com": "sent"}
    assert rows["a@example.com"]["error_class"] == "SMTPRecipientsRefused"
    assert "SMTPRecipientsRefused" in caplog.text and "s3cret-pass" not in caplog.text
    assert "a***@example.com" in caplog.text and "a@example.com" not in caplog.text


def test_open_failure_marks_each_failed(conn, repo, tmp_path):
    _seed(repo)
    _finished_round(conn)
    opener = Opener(error=ConnectionRefusedError("refused"))
    result = _run(conn, _settings(tmp_path), opener)
    rows = _rows(conn)
    assert {a: (r["status"], r["error_class"]) for a, r in rows.items()} == {
        "a@example.com": ("failed", "ConnectionRefusedError"),
        "b@example.com": ("failed", "ConnectionRefusedError"),
        "ops@example.com": ("failed", "ConnectionRefusedError"),
    }
    assert opener.opened == 1 and {o.status for o in result.outcomes} == {"failed"}
    assert reportlog.round_mode(conn, reportlog.fire_key(FIRE)) == ("send", True)


def test_auth_failure_stops_the_round(conn, repo, tmp_path):
    _seed(repo)
    _finished_round(conn)
    sender = FakeSender(raise_on_first=smtplib.SMTPAuthenticationError(535, b"bad login s3cret-pass"))
    opener = Opener(sender)
    _run(conn, _settings(tmp_path), opener)
    rows = _rows(conn)
    assert {a: (r["status"], r["error_class"]) for a, r in rows.items()} == {
        "a@example.com": ("failed", "SMTPAuthenticationError"),
        "b@example.com": ("failed", "SMTPAuthenticationError"),
        "ops@example.com": ("failed", "SMTPAuthenticationError"),
    }
    assert sender.calls == 1


def test_limit_skips_the_rest(conn, repo, tmp_path):
    _seed(repo)
    _finished_round(conn)
    opener = Opener()
    _run(conn, _settings(tmp_path, reports_max_per_round=1), opener)
    rows = _rows(conn)
    assert (rows["b@example.com"]["status"], rows["b@example.com"]["reason"]) == ("skipped", "limit")
    assert [m["To"] for m in opener.sender.sent] == ["a@example.com", "ops@example.com"]


def test_nothing_fixable_is_skipped_and_becomes_the_baseline(conn, repo, tmp_path):
    run_id = _seed(repo, [SeedImage("registry.example.com/c:1", {"ns-c": "c@example.com"}, NO_FIX)])
    _finished_round(conn)
    opener = Opener()
    _run(conn, _settings(tmp_path, reports_max_per_round=2), opener)
    rows = _rows(conn)
    assert (rows["c@example.com"]["status"], rows["c@example.com"]["reason"]) == ("skipped", "nothing fixable")
    assert reportlog.baseline_run(conn, "c@example.com") == run_id
    # the empty email does not count toward the limit
    assert [m["To"] for m in opener.sender.sent] == ["a@example.com", "b@example.com", "ops@example.com"]


def test_configured_dry_run_sends_nothing_and_logs_each(conn, repo, tmp_path, caplog):
    _seed(repo)
    _finished_round(conn)
    opener = Opener(error=AssertionError("must not open"))
    settings = _settings(tmp_path, reports_mode="dry-run", smtp_host=None, smtp_from_address=None)
    local_now = datetime(2026, 12, 7, 9, 1, tzinfo=ZoneInfo("Europe/Vilnius"))
    with caplog.at_level(logging.INFO, logger="kubedelos.reports"):
        result = _run(conn, settings, opener, now=local_now)
    assert result.mode == "dry-run" and opener.opened == 0
    assert "owner reports (dry run): owner report to a***@example.com, 1 fixable" in caplog.text
    assert "owner reports (dry run): owner report to b***@example.com, 1 fixable" in caplog.text
    assert "owner reports (dry run): admin summary to o***@example.com" in caplog.text
    assert not any(full in caplog.text for full in ("a@example.com", "b@example.com", "ops@example.com"))
    rows = _rows(conn)
    assert {a: r["status"] for a, r in rows.items()} == {
        "a@example.com": "dry-run",
        "b@example.com": "dry-run",
        "ops@example.com": "dry-run",
    }
    assert all(r["at"].endswith("+00:00") for r in rows.values())


def test_no_sweep_run_records_nothing(conn, repo, tmp_path, caplog):
    seed_run(repo, trigger="manual", images=[SeedImage("registry.example.com/a:1", {"ns-a": "a@example.com"}, FIXABLE)])
    opener = Opener()
    with caplog.at_level(logging.INFO, logger="kubedelos.reports"):
        result = _run(conn, _settings(tmp_path), opener)
    assert result.run_id is None and result.outcomes == ()
    assert reportlog.round_mode(conn, reportlog.fire_key(FIRE)) is None
    assert "owner reports: no completed sweep yet" in caplog.text and opener.opened == 0


def test_a_round_without_a_run_does_not_open_the_dry_run_gate(conn, repo, tmp_path):
    opener = Opener()
    _run(conn, _settings(tmp_path), opener, fire=FIRE - timedelta(days=7))
    _seed(repo)
    result = _run(conn, _settings(tmp_path), opener)
    assert result.mode == "dry-run"
    assert [m["To"] for m in opener.sender.sent] == ["ops@example.com"]


def test_outside_domain_owner_never_gets_mail(conn, repo, tmp_path):
    _seed(repo, [SeedImage("registry.example.com/x:1", {"ns-x": "x@other.example.org"}, FIXABLE)])
    _finished_round(conn)
    opener = Opener()
    _run(conn, _settings(tmp_path, reports_allowed_domains=["example.com"]), opener)
    assert "x@other.example.org" not in _rows(conn)
    assert "x@other.example.org" not in [m["To"] for m in opener.sender.sent]


def test_preview_matches_what_a_round_sends(conn, repo, tmp_path):
    _seed(repo, [SeedImage("registry.example.com/c:1", {"ns-c": "c@example.com"}, NO_FIX)])
    _finished_round(conn)
    settings = _settings(tmp_path, reports_max_per_round=1)
    run = newest_sweep_run(conn, "my-cluster")
    shown = preview(conn, settings, run, today=date(2026, 12, 7))
    assert [(r.address, report.fixable, reason) for r, report, reason in shown] == [
        ("a@example.com", 1, None),
        ("b@example.com", 1, "limit"),
        ("c@example.com", 0, "nothing fixable"),
    ]
    assert conn.execute("SELECT COUNT(*) FROM report_send").fetchone()[0] == 0
    opener = Opener()
    _run(conn, settings, opener)
    owners = [m["To"] for m in opener.sender.sent if m["To"] != "ops@example.com"]
    assert owners == [r.address for r, _, reason in shown if reason is None]


def test_preview_plan_also_returns_who_cannot_be_mailed(conn, repo, tmp_path):
    _seed(repo, [SeedImage("registry.example.com/d:1", {"ns-d": None, "ns-e": "nope"}, FIXABLE)])
    _finished_round(conn)
    run = newest_sweep_run(conn, "my-cluster")
    recipients, planned = preview_plan(conn, _settings(tmp_path), run, today=date(2026, 12, 7))
    assert "ns-d" in recipients.unowned and [ns for ns, _ in recipients.unusable] == ["ns-e"]
    assert planned == preview(conn, _settings(tmp_path), run, today=date(2026, 12, 7))


class _Inbox:
    def __init__(self):
        self.messages = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append(email.message_from_bytes(envelope.content, policy=default_policy))
        return "250 OK"


@pytest.fixture
def smtp_server():
    inbox = _Inbox()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    controller = Controller(inbox, hostname="127.0.0.1", port=port)
    controller.start()
    yield inbox, port
    controller.stop()


def test_round_over_real_smtp(conn, repo, tmp_path, smtp_server):
    inbox, port = smtp_server
    _seed(repo)
    _finished_round(conn)
    settings = _settings(tmp_path, smtp_host="127.0.0.1", smtp_port=port, smtp_security="none")
    result = run_round(conn, settings, fire=FIRE, open_sender=lambda: from_settings(settings), now=lambda: NOW)
    assert result.mode == "send"
    assert [m["To"] for m in inbox.messages] == ["a@example.com", "b@example.com", "ops@example.com"]
    assert inbox.messages[0]["Subject"] == "kubedelos: 1 fixable Critical/High in my-cluster (ns-a)"
    assert inbox.messages[2]["Subject"] == "kubedelos: owner report summary for my-cluster"
    attachment = next(p for p in inbox.messages[0].walk() if p.get_content_type() == "text/csv")
    assert attachment.get_filename() == "kubedelos-my-cluster-2026-12-07.csv"
    assert "CVE-2026-0001" in attachment.get_content()
    again = run_round(conn, settings, fire=FIRE, open_sender=lambda: from_settings(settings), now=lambda: NOW)
    assert again is None and len(inbox.messages) == 3


def _crashed_after_a(conn, run_id):
    """A send round started on ``run_id`` that recorded a@ as an owner and then stopped."""
    key = reportlog.fire_key(FIRE)
    reportlog.start_round(conn, key, "send", run_id, NOW)
    reportlog.record(conn, key, "a@example.com", "owner", run_id, "sent", now=NOW)


def test_resumed_round_uses_its_own_run(conn, repo, tmp_path):
    run_id = _seed(repo)
    _finished_round(conn)
    _crashed_after_a(conn, run_id)
    two_fixes = [*FIXABLE, ("CVE-2026-0003", "HIGH", "curl", "8.0", "8.1")]
    seed_run(repo, images=[SeedImage("registry.example.com/b:2", {"ns-b": "b@example.com"}, two_fixes)])
    opener = Opener()
    result = _run(conn, _settings(tmp_path), opener)
    assert result.run_id == run_id
    owner = next(o for o in result.outcomes if o.recipient == "b@example.com")
    assert owner.fixable == 1 and _rows(conn)["b@example.com"]["run_id"] == run_id


def test_admin_who_is_also_an_owner_still_gets_the_summary_on_resume(conn, repo, tmp_path):
    run_id = _seed(repo)
    _finished_round(conn)
    _crashed_after_a(conn, run_id)
    opener = Opener()
    _run(conn, _settings(tmp_path, admin_recipient="a@example.com"), opener)
    sent = [(m["To"], m["Subject"]) for m in opener.sender.sent]
    assert sent == [
        ("b@example.com", "kubedelos: 1 fixable Critical/High in my-cluster (ns-b)"),
        ("a@example.com", "kubedelos: owner report summary for my-cluster"),
    ]


def test_resumed_round_summary_lists_every_recipient(conn, repo, tmp_path):
    run_id = _seed(repo)
    _finished_round(conn)
    _crashed_after_a(conn, run_id)
    opener = Opener()
    result = _run(conn, _settings(tmp_path), opener)
    summary = opener.sender.sent[-1].get_body(("plain",)).get_content()
    assert "a@example.com (owner): sent, 1 fixable" in summary
    assert "b@example.com (owner): sent, 1 fixable" in summary
    assert [o.recipient for o in result.outcomes] == ["b@example.com", "ops@example.com"]


def test_unreachable_server_stops_the_round(conn, repo, tmp_path, monkeypatch):
    connects = []
    real_connect = SmtpSender._connect
    monkeypatch.setattr(SmtpSender, "_connect", lambda self: connects.append(1) or real_connect(self))
    _seed(repo)
    _finished_round(conn)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    settings = _settings(tmp_path, smtp_host="127.0.0.1", smtp_port=port, smtp_security="none")
    opens = []

    def open_sender():
        opens.append(1)
        return from_settings(settings)

    run_round(conn, settings, fire=FIRE, open_sender=open_sender, now=lambda: NOW)
    assert {a: (r["status"], r["error_class"]) for a, r in _rows(conn).items()} == {
        "a@example.com": ("failed", "ConnectionRefusedError"),
        "b@example.com": ("failed", "ConnectionRefusedError"),
        "ops@example.com": ("failed", "ConnectionRefusedError"),
    }
    assert len(opens) == 1 and len(connects) == 1


NEXT = FIRE + timedelta(days=7)


def test_failed_dry_run_summary_keeps_the_gate_shut(conn, repo, tmp_path):
    _seed(repo)
    first = _run(conn, _settings(tmp_path), Opener(error=ConnectionRefusedError("refused")))
    assert first.mode == "dry-run" and _rows(conn)["ops@example.com"]["status"] == "failed"
    opener = Opener()
    assert _run(conn, _settings(tmp_path), opener, fire=NEXT).mode == "dry-run"
    assert [m["To"] for m in opener.sender.sent] == ["ops@example.com"]


def test_admin_outside_allowed_domains_is_skipped_and_keeps_the_gate_shut(conn, repo, tmp_path):
    _seed(repo)
    settings = _settings(tmp_path, admin_recipient="ops@other.example.org", reports_allowed_domains=["example.com"])
    opener = Opener()
    _run(conn, settings, opener)
    row = _rows(conn)["ops@other.example.org"]
    assert (row["kind"], row["status"], row["reason"]) == ("admin", "skipped", "outside allowed domains")
    assert opener.sender.sent == []
    assert _run(conn, settings, opener, fire=NEXT).mode == "dry-run" and opener.sender.sent == []


def test_delivered_dry_run_summary_opens_the_gate(conn, repo, tmp_path):
    _seed(repo)
    opener = Opener()
    assert _run(conn, _settings(tmp_path), opener).mode == "dry-run"
    assert _run(conn, _settings(tmp_path), opener, fire=NEXT).mode == "send"


def test_no_admin_configured_still_opens_the_gate(conn, repo, tmp_path):
    _seed(repo)
    opener = Opener()
    assert _run(conn, _settings(tmp_path, admin_recipient=None), opener).mode == "dry-run"
    assert _run(conn, _settings(tmp_path, admin_recipient=None), opener, fire=NEXT).mode == "send"


def test_masked_address():
    assert _masked("alice@example.com") == "a***@example.com"
    assert _masked("not-an-address") == "***"


def _five_owners(repo):
    return seed_run(
        repo,
        images=[SeedImage(f"registry.example.com/{n}:1", {f"ns-{n}": f"{n}@example.com"}, FIXABLE) for n in "abcde"],
    )


def test_three_dropped_connections_in_a_row_stop_the_round(conn, repo, tmp_path):
    _five_owners(repo)
    _finished_round(conn)
    sender = FakeSender(raise_from=(2, ConnectionRefusedError("refused")))
    _run(conn, _settings(tmp_path), Opener(sender))
    rows = _rows(conn)
    assert {a: (r["status"], r["error_class"]) for a, r in rows.items()} == {
        "a@example.com": ("sent", None),
        "b@example.com": ("failed", "ConnectionRefusedError"),
        "c@example.com": ("failed", "ConnectionRefusedError"),
        "d@example.com": ("failed", "ConnectionRefusedError"),
        "e@example.com": ("failed", "ConnectionRefusedError"),
        "ops@example.com": ("failed", "ConnectionRefusedError"),
    }
    assert sender.calls == 4


def test_refused_recipients_do_not_stop_the_round(conn, repo, tmp_path):
    _five_owners(repo)
    _finished_round(conn)
    sender = FakeSender(fail_for={"a@example.com", "b@example.com", "c@example.com"})
    _run(conn, _settings(tmp_path), Opener(sender))
    assert [m["To"] for m in sender.sent] == ["d@example.com", "e@example.com", "ops@example.com"]


def test_an_address_smtp_cannot_send_to_fails_only_that_recipient(conn, repo, tmp_path):
    _five_owners(repo)
    _finished_round(conn)
    sender = FakeSender(unsupported_for={"b@example.com"})
    result = _run(conn, _settings(tmp_path), Opener(sender))
    assert [m["To"] for m in sender.sent] == [
        "a@example.com",
        "c@example.com",
        "d@example.com",
        "e@example.com",
        "ops@example.com",
    ]
    assert {o.recipient: o.status for o in result.outcomes}["b@example.com"] == "failed"
    assert _rows(conn)["b@example.com"]["error_class"] == "SMTPNotSupportedError"
