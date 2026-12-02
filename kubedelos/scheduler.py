"""The sweep schedule of ``kubedelos serve``: an APScheduler cron job that fires ``on_fire`` in the configured zone.

A sweep does not scan by itself: ``on_fire`` only adds a ``schedule`` request to the scan queue, and the queue worker
runs it in the one scan slot. The job coalesces missed fires into one, never overlaps itself and still fires up to an
hour late when the process was busy or briefly stalled, so such a sweep is neither lost nor doubled. The job store is
in memory, so a restarted process schedules from now: a pod that was down at the sweep time skips that day's sweep.
``cron_error`` checks the schedule up front, so ``serve`` can refuse a bad one with a message naming the setting to fix.

``ReportScheduler`` is a second, independent scheduler for the owner report rounds. Unlike a sweep, a round must not be
lost to a restart, so it also ticks once at start-up: ``due_fire`` finds the newest fire inside the grace window, and
``run_round`` (idempotent per fire) resumes or skips it. A tick that arrives while a round runs is dropped.
"""

import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from kubedelos.config import Settings

JOB_ID = "sweep"
REPORT_JOB_ID = "reports"
MISFIRE_GRACE_S = 3600


_DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def _weekday_names(field: str) -> str:
    """Rewrite a cron day-of-week field that uses numbers (0 and 7 are Sunday, 1 is Monday) as day names.

    APScheduler 3 counts 0 as Monday, so a numeric field is expanded here with standard cron meaning; a token without
    digits (``*``, ``mon-fri``) is left for APScheduler. A bad number raises ValueError."""
    out: list[str] = []
    for token in field.split(","):
        base, slash, step_text = token.partition("/")
        if base == "*" and slash:
            base = "0-6"
        if not any(ch.isdigit() for ch in base):
            out.append(token)
            continue
        try:
            step = int(step_text) if slash else 1
            lo, _, hi = base.partition("-")
            first = int(lo)
            last = int(hi) if hi else (7 if slash else first)
        except ValueError:
            raise ValueError(f"unreadable weekday {token!r}") from None
        if not (0 <= first <= last <= 7) or step < 1:
            raise ValueError(f"weekday {token!r} is out of range 0-7")
        out.extend(_DAYS[n % 7] for n in range(first, last + 1, step))
    return ",".join(dict.fromkeys(out))


def cron_trigger(expr: str, zone: ZoneInfo) -> CronTrigger:
    """A trigger for the 5-field cron ``expr`` in ``zone``, reading weekday numbers as cron does."""
    fields = expr.split()
    if len(fields) == 5 and any(ch.isdigit() for ch in fields[4]):
        fields[4] = _weekday_names(fields[4])
        expr = " ".join(fields)
    return CronTrigger.from_crontab(expr, timezone=zone)


def cron_error(expr: str, timezone: str, setting: str = "KUBEDELOS_SWEEP_SCHEDULE") -> str | None:
    """None when ``expr`` is a valid 5-field cron in ``timezone``, else one line naming the setting to fix (``setting``
    for the schedule, the time zone setting for a bad zone)."""
    try:
        zone = ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError):
        return f"KUBEDELOS_SWEEP_TIMEZONE: unknown time zone {timezone!r}"
    try:
        cron_trigger(expr, zone)
    except ValueError as exc:
        reason = " ".join(str(exc).split())
        return f"{setting}: {expr!r} is not a valid 5-field cron expression ({reason})"
    return None


class Sweeper:
    """Calls ``on_fire`` on the sweep schedule, on a background thread, while started and sweeps are enabled."""

    def __init__(self, settings: Settings, on_fire: Callable[[], None]) -> None:
        self._settings = settings
        self._on_fire = on_fire
        zone = ZoneInfo(settings.sweep_timezone)
        self._zone = zone
        self._scheduler = BackgroundScheduler(timezone=zone)

    def start(self) -> None:
        """Start the scheduler with the sweep job; with sweeps disabled, schedule nothing."""
        if not self._settings.sweep_enabled or self._scheduler.running:
            return
        self._scheduler.add_job(
            self._on_fire,
            cron_trigger(self._settings.sweep_schedule, self._zone),
            id=JOB_ID,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=MISFIRE_GRACE_S,
        )
        self._scheduler.start()

    def stop(self) -> None:
        """Stop the scheduler without waiting for a fire in progress (it only queues a request)."""
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def next_run(self) -> datetime | None:
        """When the next sweep fires, in the configured zone; None when sweeps are disabled or the scheduler stopped."""
        if not self._scheduler.running:
            return None
        job = self._scheduler.get_job(JOB_ID)
        return job.next_run_time if job is not None else None


def due_fire(expr: str, timezone: str, now: datetime, grace_s: int = MISFIRE_GRACE_S) -> datetime | None:
    """The newest cron fire time in ``(now - grace_s, now]`` (aware, in ``timezone``), or None when there is none."""
    zone = ZoneInfo(timezone)
    trigger = cron_trigger(expr, zone)
    start = now.astimezone(zone) - timedelta(seconds=grace_s)
    latest: datetime | None = None
    fire = trigger.get_next_fire_time(None, start)
    while fire is not None and fire <= now:
        if fire > start:  # a fire exactly at the window's start is outside it
            latest = fire
        fire = trigger.get_next_fire_time(fire, fire)
    return latest


class ReportScheduler:
    """Calls ``on_due(fire)`` for each owner report round that is due, on a background thread of its own."""

    def __init__(self, settings: Settings, on_due: Callable[[datetime], None], clock: Callable[[], datetime]) -> None:
        self._settings = settings
        self._on_due = on_due
        self._clock = clock
        self._zone = ZoneInfo(settings.sweep_timezone)
        self._scheduler = BackgroundScheduler(timezone=self._zone)
        self._lock = threading.Lock()

    def start(self) -> None:
        """Start the scheduler with the cron job and one start-up tick; with reports off, schedule nothing."""
        if self._settings.reports_mode == "off" or self._scheduler.running:
            return
        self._scheduler.add_job(
            self._tick,
            cron_trigger(self._settings.reports_schedule, self._zone),
            id=REPORT_JOB_ID,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=MISFIRE_GRACE_S,
        )
        # No trigger: runs once, now (the restart recovery). It keeps the grace of the cron job, since APScheduler's
        # default of 1 s would drop it when starting the scheduler is slow.
        self._scheduler.add_job(
            self._tick, id=f"{REPORT_JOB_ID}-start", coalesce=True, misfire_grace_time=MISFIRE_GRACE_S
        )
        self._scheduler.start()

    def stop(self) -> None:
        """Stop the scheduler without waiting for a round in progress."""
        if self._scheduler.running:
            self._scheduler.shutdown(wait=False)

    def next_run(self) -> datetime | None:
        """When the next round fires; None when reports are off or the scheduler stopped."""
        if not self._scheduler.running:
            return None
        job = self._scheduler.get_job(REPORT_JOB_ID)
        return job.next_run_time if job is not None else None

    def _tick(self) -> None:
        fire = due_fire(self._settings.reports_schedule, self._settings.sweep_timezone, self._clock())
        if fire is None or not self._lock.acquire(blocking=False):
            return
        try:
            self._on_due(fire)
        finally:
            self._lock.release()
