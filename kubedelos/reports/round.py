"""One scheduled owner report round: pick the run, plan the emails, then send, dry-run or skip each one, and record it.

A round is keyed by its fire time, and every recipient gets a ``report_send`` row before the round moves on, so a
restart or a misfire resumes the round instead of mailing anyone twice. A resumed round reads the run it was started on
and treats an email as done when the round has a row of that kind for the address (owner and fallback emails apart from
the admin summary, since one address can be both). The first round on a run after reports are turned on is always a dry
run: owners get nothing and the admin summary (when set) is sent marked as a dry run. A fire with no sweep run yet
records nothing, so it cannot stand in for that dry run. ``preview`` shows the UI the same plan, order, skips and limit
as a round would use, from the same code, and writes nothing.

The sender is opened (and connects) only when something is sent, once per round. A failure that is about the
connection or the login (``CONNECTION_ERRORS``, or failing to open the sender) stops sending for the rest of the round,
since retrying a login per recipient could lock the account; any other failure is that recipient's and the round goes
on, though three lost connections in a row stop it too. Only an exception's class name is stored or logged, never its
message, which can echo addresses or credentials. Logs name a recipient only in a masked form (``a***@example.com``);
the full address is kept in ``report_send`` alone.
"""

import contextlib
import logging
import smtplib
import sqlite3
import ssl
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from email.message import EmailMessage

from kubedelos.config import Settings
from kubedelos.notify.base import Sender
from kubedelos.notify.smtp import SmtpSecurityError
from kubedelos.reports.addresses import domain_allowed
from kubedelos.reports.build import OwnerReport, admin_namespaces, csv_rows, owner_report
from kubedelos.reports.recipients import Recipient, RecipientPlan, namespace_owners, plan
from kubedelos.reports.render import AdminSummary, Outcome, admin_message, owner_message
from kubedelos.store import reportlog
from kubedelos.store.queries import Run, RunNotShown, get_run, newest_sweep_run
from kubedelos.store.reportlog import Mode

log = logging.getLogger("kubedelos.reports")

NOTHING_FIXABLE = "nothing fixable"
LIMIT = "limit"
OUTSIDE = "outside allowed domains"
DROPS_TO_STOP = 3  # consecutive dropped or refused connections that stop the round
CONNECTION_ERRORS = (
    smtplib.SMTPAuthenticationError,
    SmtpSecurityError,
    ssl.SSLError,
)  # SMTPNotSupportedError is per recipient on a send


def _masked(address: str) -> str:
    """The address for a log line: the local part's first character and the domain."""
    local, at, domain = address.rpartition("@")
    return f"{local[:1]}***@{domain}" if at else "***"


@dataclass(frozen=True)
class RoundResult:
    """``outcomes`` are what this call did; a resumed round's earlier rows are in ``report_send`` (and the summary)."""

    fire_time: str
    mode: Mode
    run_id: int | None
    outcomes: tuple[Outcome, ...]


Planned = tuple[Recipient, OwnerReport, str | None]


def _planned(
    conn: sqlite3.Connection, settings: Settings, run: Run, *, today: date
) -> tuple[RecipientPlan, list[Planned]]:
    """Every email the run plans, in order, with its report and why it would be skipped (None: it goes out).

    The limit counts the emails that would go out from the start of the plan, whoever already has a row, so a resumed
    round makes the same calls as the first pass did.
    """
    recipients = plan(
        namespace_owners(conn, run.id),
        fallback=settings.fallback_recipient,
        allowed_domains=settings.reports_allowed_domains,
    )
    planned: list[Planned] = []
    going = 0
    for recipient in recipients.emails:
        report = owner_report(
            conn, run, recipient, today=today, baseline_run_id=reportlog.baseline_run(conn, recipient.address)
        )
        reason = None
        if report.fixable == 0 and settings.reports_skip_empty:
            reason = NOTHING_FIXABLE
        elif going >= settings.reports_max_per_round:
            reason = LIMIT
        else:
            going += 1
        planned.append((recipient, report, reason))
    return recipients, planned


def preview(conn: sqlite3.Connection, settings: Settings, run: Run, *, today: date) -> list[Planned]:
    """What a round for ``run`` would do with each email, for the UI. Reads only."""
    return _planned(conn, settings, run, today=today)[1]


def preview_plan(
    conn: sqlite3.Connection, settings: Settings, run: Run, *, today: date
) -> tuple[RecipientPlan, list[Planned]]:
    """``preview`` with the recipient plan too: the namespaces and values that cannot be mailed, for the UI."""
    return _planned(conn, settings, run, today=today)


class _Round:
    """The sending half of a round: the lazily opened sender, the stop after a connection failure, and the records."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        settings: Settings,
        key: str,
        run: Run,
        stack: contextlib.ExitStack,
        open_sender: Callable[[], AbstractContextManager[Sender]],
        now: Callable[[], datetime],
    ) -> None:
        self.conn, self.settings, self.key, self.run = conn, settings, key, run
        self._stack, self._open, self._now = stack, open_sender, now
        self._sender: Sender | None = None
        self.stopped: str | None = None  # the class of the connection failure that stopped sending
        self._drops = 0  # dropped or refused connections in a row
        self.outcomes: list[Outcome] = []

    def record(
        self,
        address: str,
        kind: reportlog.Kind,
        status: reportlog.Status,
        *,
        reason: str | None = None,
        error: str | None = None,
        fixable: int = 0,
    ) -> None:
        reportlog.record(
            self.conn, self.key, address, kind, self.run.id, status,
            reason=reason, error_class=error, now=self._now().astimezone(UTC),
        )  # fmt: skip
        self.outcomes.append(Outcome(address, kind, status, reason or error, fixable))

    def _sender_or_stop(self) -> Sender | None:
        """The round's sender, opened on first use; None once sending has stopped (opening failing stops it)."""
        if self.stopped is None and self._sender is None:
            try:
                if not self.settings.smtp_from_address:
                    raise ValueError("smtp_from_address is not set")
                self._sender = self._stack.enter_context(self._open())
            except Exception as exc:  # any failure to open stops the round's sending
                self.stopped = type(exc).__name__
                log.warning("owner reports: could not open the mail sender: %s", self.stopped)
        return None if self.stopped else self._sender

    def send(self, address: str, kind: reportlog.Kind, build: Callable[[str], EmailMessage], fixable: int) -> None:
        """Send one email and record how it went; after a connection failure only record it as failed."""
        sender = self._sender_or_stop()
        if sender is not None:
            try:
                sender.send(build(self.settings.smtp_from_address or ""))
            except CONNECTION_ERRORS as exc:
                self.stopped = type(exc).__name__
                log.warning("owner reports: sending stopped for this round: %s", self.stopped)
            except Exception as exc:  # one recipient's failure, the round goes on
                log.warning("owner reports: %s report to %s failed: %s", kind, _masked(address), type(exc).__name__)
                self.record(address, kind, "failed", error=type(exc).__name__, fixable=fixable)
                self._drops = self._drops + 1 if _dropped(exc) else 0
                if self._drops >= DROPS_TO_STOP:
                    self.stopped = type(exc).__name__
                    log.warning(
                        "owner reports: sending stopped after %d lost connections: %s", self._drops, self.stopped
                    )
                return
            else:
                self._drops = 0
                self.record(address, kind, "sent", fixable=fixable)
                return
        self.record(address, kind, "failed", error=self.stopped, fixable=fixable)


def _dropped(exc: Exception) -> bool:
    """A lost or refused connection, not the server's answer about one recipient (SMTPException is an OSError too)."""
    return isinstance(exc, smtplib.SMTPServerDisconnected) or (
        isinstance(exc, OSError) and not isinstance(exc, smtplib.SMTPException)
    )


def run_round(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    fire: datetime,
    open_sender: Callable[[], AbstractContextManager[Sender]],
    now: Callable[[], datetime],
) -> RoundResult | None:
    """Run (or resume) the round for ``fire``. None when reports are off or the round already finished."""
    if settings.reports_mode == "off":
        return None
    key = reportlog.fire_key(fire)
    existing = reportlog.round_mode(conn, key)
    if existing is not None and existing[1]:
        return None
    if existing is not None:
        mode: Mode = existing[0]
        run = _round_run(conn, settings, key)
    else:
        mode = "dry-run" if settings.reports_mode == "dry-run" or not reportlog.any_finished_round(conn) else "send"
        run = newest_sweep_run(conn, settings.cluster_name) if settings.cluster_name else None
    if run is None:
        if existing is None:  # nothing recorded: a round with no run must not count as the first-round dry run
            log.info("owner reports: no completed sweep yet")
        else:
            reportlog.finish_round(conn, key, now().astimezone(UTC))
        return RoundResult(key, mode, None, ())
    mode = reportlog.start_round(conn, key, mode, run.id, now().astimezone(UTC))

    today = now().astimezone(UTC).date()
    done = reportlog.recorded(conn, key, ("owner", "fallback"))
    recipients, planned = _planned(conn, settings, run, today=today)
    with contextlib.ExitStack() as stack:
        state = _Round(conn, settings, key, run, stack, open_sender, now)
        for recipient, report, reason in planned:
            address, kind = recipient.address, recipient.kind
            if address in done:
                continue
            if reason is not None:
                state.record(address, kind, "skipped", reason=reason, fixable=report.fixable)
            elif mode == "dry-run":
                log.info("owner reports (dry run): %s report to %s, %d fixable", kind, _masked(address), report.fixable)
                state.record(address, kind, "dry-run", fixable=report.fixable)
            else:
                state.send(address, kind, _owner_builder(conn, settings, run, report, today), report.fixable)
        _admin(conn, settings, state, recipients, planned, mode)
    reportlog.finish_round(conn, key, now().astimezone(UTC))
    counts = {
        status: sum(o.status == status for o in state.outcomes) for status in ("sent", "dry-run", "skipped", "failed")
    }
    log.info(
        "owner reports: round %s (%s) done: %d sent, %d dry run, %d skipped, %d failed",
        key, mode, counts["sent"], counts["dry-run"], counts["skipped"], counts["failed"],
    )  # fmt: skip
    return RoundResult(key, mode, run.id, tuple(state.outcomes))


def _owner_builder(
    conn: sqlite3.Connection, settings: Settings, run: Run, report: OwnerReport, today: date
) -> Callable[[str], EmailMessage]:
    def build(from_address: str) -> EmailMessage:
        return owner_message(
            report, cluster=run.cluster, from_address=from_address, ui_url=settings.ui_url,
            owner_annotation=settings.owner_annotation,
            csv=csv_rows(conn, run.id, report.recipient.namespaces, today=today), today=today,
        )  # fmt: skip

    return build


def _round_run(conn: sqlite3.Connection, settings: Settings, key: str) -> Run | None:
    """The run a resumed round was started on; None when it had none or the run is gone."""
    run_id = reportlog.round_run(conn, key)
    if run_id is None or not settings.cluster_name:
        return None
    try:
        return get_run(conn, settings.cluster_name, run_id)
    except RunNotShown:
        log.warning("owner reports: the run of round %s is gone, the round ends", key)
        return None


def _admin(
    conn: sqlite3.Connection,
    settings: Settings,
    state: _Round,
    recipients: RecipientPlan,
    planned: list[Planned],
    mode: Mode,
) -> None:
    """The admin summary: sent in a send round and in a forced first-round dry run, only recorded in a configured one.

    It lists every owner and fallback row of the round, earlier passes included; the fixable counts come from this
    pass's reports, which are built from the same run.
    """
    address = settings.admin_recipient
    if not address or address in reportlog.recorded(conn, state.key, ("admin",)):
        return
    if not domain_allowed(address, settings.reports_allowed_domains):
        log.warning("owner reports: admin_recipient is outside the allowed domains, no summary sent")
        state.record(address, "admin", "skipped", reason=OUTSIDE)  # keeps the first-round gate shut
        return
    if mode == "dry-run" and settings.reports_mode == "dry-run":
        log.info("owner reports (dry run): admin summary to %s", _masked(address))
        state.record(address, "admin", "dry-run")
        return
    summary = AdminSummary(
        cluster=state.run.cluster,
        run=state.run,
        namespaces=tuple(admin_namespaces(conn, state.run.id)),
        plan=recipients,
        outcomes=_round_outcomes(conn, state.key, planned),
        dry_run=mode == "dry-run",
    )
    state.send(address, "admin", lambda from_address: admin_message(summary, to=address, from_address=from_address), 0)


def _round_outcomes(conn: sqlite3.Connection, key: str, planned: list[Planned]) -> tuple[Outcome, ...]:
    fixable = {recipient.address: report.fixable for recipient, report, _ in planned}
    return tuple(
        Outcome(row.recipient, row.kind, row.status, row.reason or row.error_class, fixable.get(row.recipient, 0))
        for row in reportlog.round_sends(conn, key)
        if row.kind != "admin"
    )
