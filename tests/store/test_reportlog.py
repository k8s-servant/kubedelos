from datetime import UTC, datetime

import pytest

from kubedelos.store import reportlog
from kubedelos.store.db import connect

NOW = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
FIRE = "2026-12-01T08:00:00+00:00"


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "k.db")
    yield c
    c.close()


def _run(conn, run_id):
    conn.execute(
        "INSERT INTO scan_run (id, started_at, status, context, cluster, number) VALUES (?, 'now', 'ok', 'a', 'a', ?)",
        (run_id, run_id),
    )
    conn.commit()


def test_fire_key_is_utc_iso_in_seconds():
    assert reportlog.fire_key(datetime(2026, 12, 1, 10, 0, 0, 5, tzinfo=UTC)) == FIRE.replace("08", "10", 1)


def test_start_round_keeps_the_first_mode(conn):
    assert reportlog.start_round(conn, FIRE, "dry-run", None, NOW) == "dry-run"
    assert reportlog.start_round(conn, FIRE, "send", None, NOW) == "dry-run"


def test_round_mode_new_unfinished_finished(conn):
    assert reportlog.round_mode(conn, FIRE) is None
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    assert reportlog.round_mode(conn, FIRE) == ("send", False)
    reportlog.finish_round(conn, FIRE, NOW)
    assert reportlog.round_mode(conn, FIRE) == ("send", True)


def test_any_finished_round(conn):
    assert reportlog.any_finished_round(conn) is False
    reportlog.start_round(conn, FIRE, "send", 1, NOW)
    assert reportlog.any_finished_round(conn) is False
    reportlog.finish_round(conn, FIRE, NOW)
    assert reportlog.any_finished_round(conn) is True


def test_recorded_lists_every_status(conn):
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    reportlog.record(conn, FIRE, "a@example.com", "owner", None, "sent", now=NOW)
    reportlog.record(conn, FIRE, "b@example.com", "fallback", None, "failed", error_class="SMTPException", now=NOW)
    reportlog.record(conn, FIRE, "c@example.com", "owner", None, "skipped", reason="limit", now=NOW)
    assert reportlog.recorded(conn, FIRE) == {"a@example.com", "b@example.com", "c@example.com"}
    assert reportlog.recorded(conn, "other") == set()


def test_baseline_is_newest_sent_dry_run_or_nothing_fixable(conn):
    for n in (1, 2, 3, 4):
        _run(conn, n)
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    who = "a@example.com"
    reportlog.record(conn, FIRE, who, "owner", 1, "sent", now=NOW)
    reportlog.record(conn, FIRE, who, "owner", 2, "failed", error_class="OSError", now=NOW)
    reportlog.record(conn, FIRE, who, "owner", 3, "skipped", reason="limit", now=NOW)
    assert reportlog.baseline_run(conn, who) == 1
    reportlog.record(conn, FIRE, who, "owner", 4, "skipped", reason="nothing fixable", now=NOW)
    assert reportlog.baseline_run(conn, who) == 4
    assert reportlog.baseline_run(conn, "nobody@example.com") is None


def test_baseline_of_a_deleted_run_is_none(conn):
    _run(conn, 1)
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    reportlog.record(conn, FIRE, "a@example.com", "owner", 1, "dry-run", now=NOW)
    assert reportlog.baseline_run(conn, "a@example.com") == 1
    conn.execute("DELETE FROM scan_run WHERE id = 1")
    conn.commit()
    assert reportlog.baseline_run(conn, "a@example.com") is None


def test_recent_rounds_counts(conn):
    older = "2026-11-24T08:00:00+00:00"
    reportlog.start_round(conn, older, "dry-run", None, NOW)
    reportlog.record(conn, older, "a@example.com", "owner", None, "dry-run", now=NOW)
    reportlog.finish_round(conn, older, NOW)
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    for n, (status, reason) in enumerate((("sent", None), ("sent", None), ("skipped", "limit"), ("failed", None))):
        reportlog.record(conn, FIRE, f"u{n}@example.com", "owner", None, status, reason=reason, now=NOW)
    rounds = reportlog.recent_rounds(conn)
    assert [r.fire_time for r in rounds] == [FIRE, older]
    assert rounds[0] == reportlog.RoundSummary(FIRE, "send", None, sent=2, dry_run=0, skipped=1, failed=1)
    assert rounds[1].finished_at == NOW.isoformat() and rounds[1].dry_run == 1
    assert len(reportlog.recent_rounds(conn, limit=1)) == 1


def test_recorded_by_kind_group(conn):
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    reportlog.record(conn, FIRE, "ops@example.com", "owner", None, "sent", now=NOW)
    reportlog.record(conn, FIRE, "b@example.com", "fallback", None, "sent", now=NOW)
    reportlog.record(conn, FIRE, "c@example.com", "admin", None, "sent", now=NOW)
    assert reportlog.recorded(conn, FIRE, ("owner", "fallback")) == {"ops@example.com", "b@example.com"}
    assert reportlog.recorded(conn, FIRE, ("admin",)) == {"c@example.com"}


def test_round_run(conn):
    _run(conn, 7)
    assert reportlog.round_run(conn, FIRE) is None
    reportlog.start_round(conn, FIRE, "send", 7, NOW)
    assert reportlog.round_run(conn, FIRE) == 7
    reportlog.start_round(conn, "2026-12-08T08:00:00+00:00", "send", None, NOW)
    assert reportlog.round_run(conn, "2026-12-08T08:00:00+00:00") is None


def test_round_sends_lists_every_row_in_order(conn):
    reportlog.start_round(conn, FIRE, "send", None, NOW)
    reportlog.record(conn, FIRE, "a@example.com", "owner", None, "sent", now=NOW)
    reportlog.record(conn, FIRE, "b@example.com", "fallback", None, "failed", error_class="OSError", now=NOW)
    reportlog.record(conn, FIRE, "c@example.com", "owner", None, "skipped", reason="limit", now=NOW)
    reportlog.start_round(conn, "other", "send", None, NOW)
    reportlog.record(conn, "other", "d@example.com", "owner", None, "sent", now=NOW)
    assert reportlog.round_sends(conn, FIRE) == [
        reportlog.SendRow("a@example.com", "owner", "sent", None, None),
        reportlog.SendRow("b@example.com", "fallback", "failed", None, "OSError"),
        reportlog.SendRow("c@example.com", "owner", "skipped", "limit", None),
    ]


def test_a_finished_round_without_a_run_does_not_count(conn):
    reportlog.start_round(conn, FIRE, "dry-run", None, NOW)
    reportlog.finish_round(conn, FIRE, NOW)
    assert reportlog.any_finished_round(conn) is False


@pytest.mark.parametrize(
    ("status", "counts"), [("sent", True), ("dry-run", True), ("failed", False), ("skipped", False)]
)
def test_a_round_whose_admin_summary_did_not_go_out_does_not_count(conn, status, counts):
    reportlog.start_round(conn, FIRE, "dry-run", 1, NOW)
    reportlog.record(conn, FIRE, "a@example.com", "owner", 1, "dry-run", now=NOW)
    reportlog.record(conn, FIRE, "ops@example.com", "admin", 1, status, now=NOW)
    reportlog.finish_round(conn, FIRE, NOW)
    assert reportlog.any_finished_round(conn) is counts
