"""Tests for the sweep scheduler: cron validation, the configured time zone, the master switch and the job options."""

import threading
import time
from datetime import UTC, datetime

import pytest

from kubedelos.config import Settings
from kubedelos.scheduler import ReportScheduler, Sweeper, cron_error, cron_trigger, due_fire


@pytest.fixture
def sweepers():
    made: list[Sweeper] = []
    yield made
    for sweeper in made:
        sweeper.stop()


def _sweeper(sweepers, tmp_path, **kw):
    settings = Settings(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache", **kw)
    sweeper = Sweeper(settings, on_fire=lambda: None)
    sweepers.append(sweeper)
    return sweeper


def test_cron_error_names_the_setting():
    error = cron_error("61 * * * *", "UTC")
    assert error is not None and "KUBEDELOS_SWEEP_SCHEDULE" in error and "\n" not in error
    assert cron_error("0 3 * * *", "UTC") is None


def test_cron_error_names_the_given_setting():
    assert cron_error("bad", "UTC", "KUBEDELOS_REPORTS_SCHEDULE").startswith("KUBEDELOS_REPORTS_SCHEDULE:")


def test_cron_error_names_a_bad_time_zone():
    error = cron_error("0 3 * * *", "Mars/Olympus")
    assert error is not None and "KUBEDELOS_SWEEP_TIMEZONE" in error


def test_next_run_in_the_configured_zone(sweepers, tmp_path):
    sweeper = _sweeper(sweepers, tmp_path, sweep_schedule="0 3 * * *", sweep_timezone="Europe/Vilnius")
    sweeper.start()
    nxt = sweeper.next_run()
    assert nxt.hour == 3 and nxt.minute == 0
    assert nxt.tzinfo.key == "Europe/Vilnius"


def test_disabled_sweeps_schedule_nothing(sweepers, tmp_path):
    sweeper = _sweeper(sweepers, tmp_path, sweep_enabled=False)
    sweeper.start()
    assert sweeper.next_run() is None


def test_next_run_is_none_once_stopped(sweepers, tmp_path):
    sweeper = _sweeper(sweepers, tmp_path)
    assert sweeper.next_run() is None  # not started yet
    sweeper.start()
    assert sweeper.next_run() is not None
    sweeper.stop()
    assert sweeper.next_run() is None
    sweeper.stop()  # twice is fine


def test_job_options(sweepers, tmp_path):
    sweeper = _sweeper(sweepers, tmp_path)
    sweeper.start()
    job = sweeper._scheduler.get_job("sweep")
    assert job.coalesce is True and job.max_instances == 1 and job.misfire_grace_time == 3600


def test_due_fire_inside_grace():
    now = datetime(2026, 12, 7, 7, 30, tzinfo=UTC)
    assert due_fire("0 7 * * 1", "UTC", now) == datetime(2026, 12, 7, 7, 0, tzinfo=UTC)


def test_due_fire_outside_grace_is_none():
    assert due_fire("0 7 * * 1", "UTC", datetime(2026, 12, 7, 8, 1, tzinfo=UTC)) is None


def test_due_fire_grace_is_half_open():
    assert due_fire("0 7 * * 1", "UTC", datetime(2026, 12, 7, 8, 0, tzinfo=UTC)) is None
    assert due_fire("0 7 * * 1", "UTC", datetime(2026, 12, 7, 7, 0, tzinfo=UTC)) is not None


def test_due_fire_picks_the_newest_fire():
    now = datetime(2026, 12, 7, 7, 40, tzinfo=UTC)
    assert due_fire("*/10 * * * *", "UTC", now) == datetime(2026, 12, 7, 7, 40, tzinfo=UTC)


def test_due_fire_in_the_zone():
    # 07:00 in Vilnius (UTC+2 in December) is 05:00 UTC
    now = datetime(2026, 12, 7, 5, 30, tzinfo=UTC)
    fire = due_fire("0 7 * * 1", "Europe/Vilnius", now)
    assert fire is not None and fire == datetime(2026, 12, 7, 5, 0, tzinfo=UTC)
    assert fire.utcoffset().total_seconds() == 7200
    assert due_fire("0 7 * * 1", "Europe/Vilnius", datetime(2026, 12, 7, 7, 30, tzinfo=UTC)) is None


@pytest.fixture
def reporters():
    made: list[ReportScheduler] = []
    yield made
    for reporter in made:
        reporter.stop()


def _reporter(reporters, tmp_path, on_due, now, **kw):
    settings = Settings(data_dir=tmp_path / "data", cache_dir=tmp_path / "cache", **kw)
    reporter = ReportScheduler(settings, on_due, clock=lambda: now)
    reporters.append(reporter)
    return reporter


def test_report_scheduler_off_schedules_nothing(reporters, tmp_path):
    calls = []
    reporter = _reporter(reporters, tmp_path, calls.append, datetime(2026, 12, 7, 7, 20, tzinfo=UTC))
    reporter.start()
    assert reporter.next_run() is None and calls == []


def test_report_scheduler_start_tick_recovers_a_missed_round(reporters, tmp_path):
    got = []
    done = threading.Event()

    def on_due(fire):
        got.append(fire)
        done.set()

    reporter = _reporter(reporters, tmp_path, on_due, datetime(2026, 12, 7, 7, 20, tzinfo=UTC), reports_mode="dry-run")
    reporter.start()
    assert done.wait(5)
    assert got == [datetime(2026, 12, 7, 7, 0, tzinfo=UTC)]
    assert reporter.next_run() is not None


def _watch_ticks(reporter):
    """Wrap ``_tick`` so a test can wait for a tick to finish."""
    finished = threading.Event()
    real = reporter._tick

    def tick():
        try:
            real()
        finally:
            finished.set()

    reporter._tick = tick
    return finished


def test_report_scheduler_start_tick_does_nothing_outside_grace(reporters, tmp_path):
    calls = []
    reporter = _reporter(
        reporters, tmp_path, calls.append, datetime(2026, 12, 7, 12, 0, tzinfo=UTC), reports_mode="dry-run"
    )
    finished = _watch_ticks(reporter)
    reporter.start()
    assert finished.wait(5)
    assert calls == []


def test_report_scheduler_start_tick_survives_a_late_start(reporters, tmp_path, monkeypatch):
    got = []
    done = threading.Event()
    reporter = _reporter(
        reporters,
        tmp_path,
        lambda fire: (got.append(fire), done.set()),
        datetime(2026, 12, 7, 7, 20, tzinfo=UTC),
        reports_mode="dry-run",
    )
    real_start = reporter._scheduler.start

    def late_start(*args, **kwargs):
        time.sleep(2.5)  # longer than APScheduler's default 1 s misfire grace
        real_start(*args, **kwargs)

    monkeypatch.setattr(reporter._scheduler, "start", late_start)
    reporter.start()
    assert done.wait(5)
    assert got == [datetime(2026, 12, 7, 7, 0, tzinfo=UTC)]


def test_overlapping_ticks_run_once(reporters, tmp_path):
    entered, release = threading.Event(), threading.Event()
    calls = []

    def on_due(fire):
        calls.append(fire)
        entered.set()
        release.wait(5)

    reporter = _reporter(reporters, tmp_path, on_due, datetime(2026, 12, 7, 7, 20, tzinfo=UTC), reports_mode="dry-run")
    thread = threading.Thread(target=reporter._tick)
    thread.start()
    assert entered.wait(5)
    reporter._tick()  # dropped at once: one is running
    release.set()
    thread.join(5)
    assert len(calls) == 1
    reporter._tick()  # the lock is free again
    assert len(calls) == 2


def _fires(expr, days=8):
    from zoneinfo import ZoneInfo

    trigger = cron_trigger(expr, ZoneInfo("UTC"))
    out, fire = [], None
    start = datetime(2026, 12, 6, tzinfo=UTC)  # a Sunday
    for _ in range(days):
        fire = trigger.get_next_fire_time(fire, fire or start)
        out.append(fire.strftime("%a"))
        if len(out) > days:
            break
    return out


@pytest.mark.parametrize(
    ("expr", "weekdays"),
    [
        ("0 7 * * 1", {"Mon"}),
        ("0 7 * * 0", {"Sun"}),
        ("0 7 * * 7", {"Sun"}),
        ("0 7 * * 1-5", {"Mon", "Tue", "Wed", "Thu", "Fri"}),
        ("0 7 * * */2", {"Sun", "Tue", "Thu", "Sat"}),
        ("0 7 * * mon", {"Mon"}),
        ("0 7 * * 1,3", {"Mon", "Wed"}),
        ("0 7 * * 1-5/2", {"Mon", "Wed", "Fri"}),
    ],
)
def test_cron_weekday_numbers_read_as_cron_does(expr, weekdays):
    assert set(_fires(expr, 10)) == weekdays


def test_cron_error_rejects_a_weekday_number_out_of_range():
    for expr in ("0 7 * * 8", "0 7 * * 5-9"):
        error = cron_error(expr, "UTC")
        assert error is not None and "KUBEDELOS_SWEEP_SCHEDULE" in error and "\n" not in error


@pytest.mark.parametrize("expr", ["0 7 * * 1/", "0 7 * * 8", "0 7 * * 5-9", "0 7 * * 0-8", "0 7 * * 1/0"])
def test_cron_error_rejects_bad_weekday_tokens(expr):
    assert cron_error(expr, "UTC") is not None


@pytest.mark.parametrize(
    ("expr", "weekdays"),
    [
        ("0 7 * * mon,3", {"Mon", "Wed"}),
        ("0 7 * * 0-7", {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}),
        ("0 7 * * 5-7", {"Fri", "Sat", "Sun"}),
        ("0 7 * * 5/2", {"Fri", "Sun"}),
    ],
)
def test_cron_weekday_edge_forms(expr, weekdays):
    assert set(_fires(expr, 10)) == weekdays
