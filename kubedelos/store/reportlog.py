"""The owner report log: which scheduled report rounds ran and what each recipient got.

A round is keyed by its fire time, so a restart or a second pod that sees the same fire resumes the round instead of
mailing it twice: ``recorded`` tells who already has a row, and the first mode a round was started with sticks. A send
row also marks the last run a recipient was told about (``baseline_run``), so the next report shows only what changed.
Rows name runs without a foreign key; a baseline whose run was pruned is simply gone. Only the exception class of a
failure is stored, never its message.
"""

import sqlite3
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

Mode = Literal["send", "dry-run"]
Status = Literal["sent", "dry-run", "skipped", "failed"]
Kind = Literal["owner", "fallback", "admin"]


@dataclass(frozen=True)
class RoundSummary:
    fire_time: str
    mode: Mode
    finished_at: str | None
    sent: int
    dry_run: int
    skipped: int
    failed: int


@dataclass(frozen=True)
class SendRow:
    recipient: str
    kind: Kind
    status: Status
    reason: str | None
    error_class: str | None


def fire_key(fire: datetime) -> str:
    """The round key for a fire time: UTC ISO, seconds precision."""
    return fire.astimezone(UTC).isoformat(timespec="seconds")


def round_mode(conn: sqlite3.Connection, fire_time: str) -> tuple[Mode, bool] | None:
    """The mode a round was recorded with and whether it finished; None if the round is new."""
    row = conn.execute("SELECT mode, finished_at FROM report_round WHERE fire_time = ?", (fire_time,)).fetchone()
    return None if row is None else (row["mode"], row["finished_at"] is not None)


def start_round(conn: sqlite3.Connection, fire_time: str, mode: Mode, run_id: int | None, now: datetime) -> Mode:
    """Record the round and return its mode; the first one recorded wins, so a resumed round keeps its mode."""
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO report_round (fire_time, mode, run_id, started_at) VALUES (?, ?, ?, ?)",
            (fire_time, mode, run_id, now.isoformat()),
        )
    return conn.execute("SELECT mode FROM report_round WHERE fire_time = ?", (fire_time,)).fetchone()["mode"]


def finish_round(conn: sqlite3.Connection, fire_time: str, now: datetime) -> None:
    with conn:
        conn.execute("UPDATE report_round SET finished_at = ? WHERE fire_time = ?", (now.isoformat(), fire_time))


# A round that someone could have seen (see any_finished_round); ``r`` is the report_round row.
GATE_ROUND = """r.finished_at IS NOT NULL AND r.run_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM report_send s WHERE s.fire_time = r.fire_time AND s.kind = 'admin'
                            AND s.status IN ('failed', 'skipped'))"""


def any_finished_round(conn: sqlite3.Connection) -> bool:
    """Whether a round that someone could have seen has finished: it ran on a run, and its admin summary (when it had
    one) was not failed or skipped. Otherwise nobody saw the dry run's list, so the next round must be a dry run too.
    """
    row = conn.execute(f"SELECT 1 FROM report_round r WHERE {GATE_ROUND} LIMIT 1")  # noqa: S608 (constant)
    return row.fetchone() is not None


def round_run(conn: sqlite3.Connection, fire_time: str) -> int | None:
    """The run a round was started on, so a resumed round reads the same run; None for a new round or no run."""
    row = conn.execute("SELECT run_id FROM report_round WHERE fire_time = ?", (fire_time,)).fetchone()
    return None if row is None else row[0]


def recorded(conn: sqlite3.Connection, fire_time: str, kinds: Collection[Kind] | None = None) -> set[str]:
    """Addresses with a row in the round, whatever its status; only rows of ``kinds`` when given, since the admin
    address can also be an owner and each email is done on its own."""
    rows = conn.execute("SELECT recipient, kind FROM report_send WHERE fire_time = ?", (fire_time,))
    return {r[0] for r in rows if kinds is None or r[1] in kinds}


def round_sends(conn: sqlite3.Connection, fire_time: str) -> list[SendRow]:
    """Every row of the round in the order it was recorded, for the admin summary of a resumed round."""
    rows = conn.execute(
        "SELECT recipient, kind, status, reason, error_class FROM report_send WHERE fire_time = ? ORDER BY id",
        (fire_time,),
    )
    return [SendRow(r[0], r[1], r[2], r[3], r[4]) for r in rows]


def record(
    conn: sqlite3.Connection,
    fire_time: str,
    recipient: str,
    kind: Kind,
    run_id: int | None,
    status: Status,
    *,
    reason: str | None = None,
    error_class: str | None = None,
    now: datetime,
) -> None:
    with conn:
        conn.execute(
            "INSERT INTO report_send (fire_time, recipient, kind, run_id, status, reason, error_class, at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (fire_time, recipient, kind, run_id, status, reason, error_class, now.isoformat()),
        )


def baseline_run(conn: sqlite3.Connection, recipient: str) -> int | None:
    """The run the recipient was last brought up to date with, if that run still exists.

    That is their newest row that sent, dry-ran, or skipped because nothing was fixable; a failed row or a skip for the
    limit told them nothing. If the run was pruned, there is no baseline (the next report is a full one).
    """
    row = conn.execute(
        """
        SELECT s.run_id FROM report_send s
        WHERE s.recipient = ? AND s.run_id IS NOT NULL
          AND (s.status IN ('sent', 'dry-run') OR (s.status = 'skipped' AND s.reason = 'nothing fixable'))
        ORDER BY s.id DESC LIMIT 1
        """,
        (recipient,),
    ).fetchone()
    if row is None:
        return None
    return row[0] if conn.execute("SELECT 1 FROM scan_run WHERE id = ?", (row[0],)).fetchone() else None


def recent_rounds(conn: sqlite3.Connection, limit: int = 10) -> list[RoundSummary]:
    """The newest rounds with a count of each outcome."""
    rows = conn.execute(
        """
        SELECT r.fire_time, r.mode, r.finished_at,
               COALESCE(SUM(s.status = 'sent'), 0) AS sent, COALESCE(SUM(s.status = 'dry-run'), 0) AS dry_run,
               COALESCE(SUM(s.status = 'skipped'), 0) AS skipped, COALESCE(SUM(s.status = 'failed'), 0) AS failed
        FROM report_round r LEFT JOIN report_send s ON s.fire_time = r.fire_time
        GROUP BY r.fire_time ORDER BY r.fire_time DESC LIMIT ?
        """,
        (limit,),
    )
    return [RoundSummary(r[0], r[1], r[2], r[3], r[4], r[5], r[6]) for r in rows]
