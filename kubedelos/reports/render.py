"""The emails themselves: owner reports and the admin summary as ``EmailMessage`` objects.

Each message has a plain-text body and an HTML alternative, both rendered from the templates beside this module
(inline styles only, since mail clients drop style sheets; the HTML environment escapes everything, so a package name
written by an image's author cannot inject markup). The owner email carries the recipient's Critical/High findings as a
formula-safe CSV attachment. The cluster name and namespaces come from the cluster, so they pass through a one-line
filter before they reach a header or a file name. Nothing here sends mail or reads the database.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote, urlencode

import jinja2

from kubedelos.reports.build import NamespaceSummary, OwnerReport
from kubedelos.reports.csvfile import COLUMNS, csv_line
from kubedelos.reports.recipients import RecipientPlan
from kubedelos.store.queries import Run

_TEMPLATES = Path(__file__).parent / "templates"
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_NAMESPACES_IN_SUBJECT = 3

# One environment: ``.html`` templates are escaped, ``.txt`` ones are plain text and stay as written.
_TEMPLATES_ENV = jinja2.Environment(
    loader=jinja2.FileSystemLoader(_TEMPLATES),
    autoescape=jinja2.select_autoescape(enabled_extensions=("html",), default=False),
    keep_trailing_newline=True,
)


@dataclass(frozen=True)
class Outcome:
    """What a round did for one recipient: ``status`` is sent, skipped, failed or dry-run, ``reason`` says why."""

    recipient: str
    kind: str
    status: str
    reason: str | None
    fixable: int


@dataclass(frozen=True)
class AdminSummary:
    cluster: str
    run: Run
    namespaces: tuple[NamespaceSummary, ...]
    plan: RecipientPlan
    outcomes: tuple[Outcome, ...]
    dry_run: bool


def _one_line(value: object) -> str:
    return " ".join(str(value).split())


def _when(run: Run) -> str:
    moment = run.finished_at
    if moment is None:
        return "an unknown time"
    if moment.tzinfo is not None:
        moment = moment.astimezone(UTC)
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def subject(report: OwnerReport, cluster: str) -> str:
    names = sorted(_one_line(line.namespace) for line in report.lines)
    shown = ", ".join(names[:_NAMESPACES_IN_SUBJECT])
    if len(names) > _NAMESPACES_IN_SUBJECT:
        shown += f" and {len(names) - _NAMESPACES_IN_SUBJECT} more"
    return f"kubedelos: {report.fixable} fixable Critical/High in {_one_line(cluster)} ({shown})"


def _links(report: OwnerReport, ui_url: str | None) -> tuple[list[tuple[str, str]], str | None]:
    """The per-namespace findings links and the run-level link, empty without a ``ui_url``."""
    if not ui_url:
        return [], None
    base = ui_url.rstrip("/") + "/findings?"
    run_id = report.run.id
    per_namespace = []
    for line in report.lines:
        query = urlencode(
            [
                ("run_id", run_id),
                ("severity", "CRITICAL"),
                ("severity", "HIGH"),
                ("has_fix", "yes"),
                ("namespace", line.namespace),
            ],
            quote_via=quote,
        )
        per_namespace.append((line.namespace, base + query))
    return per_namespace, (base + urlencode({"run_id": run_id}) if len(report.lines) > 1 else None)


def _owner_context(report: OwnerReport, cluster: str, ui_url: str | None, owner_annotation: str) -> dict:
    links, run_link = _links(report, ui_url)
    return {
        "report": report,
        "cluster": _one_line(cluster),
        "when": _when(report.run),
        "links": dict(links),
        "run_link": run_link,
        "annotation": owner_annotation,
        "namespaces": ", ".join(line.namespace for line in report.lines),
        "hidden_images": report.images_total - len(report.images),
    }


def owner_text(report: OwnerReport, *, cluster: str, ui_url: str | None, owner_annotation: str) -> str:
    """The plain-text body of the owner email, which the UI preview shows too."""
    return _TEMPLATES_ENV.get_template("owner.txt").render(_owner_context(report, cluster, ui_url, owner_annotation))


def owner_message(
    report: OwnerReport,
    *,
    cluster: str,
    from_address: str,
    ui_url: str | None,
    owner_annotation: str,
    csv: Iterable[list[object]],
    today: date | None = None,
) -> EmailMessage:
    """The owner email: text and HTML bodies and the CSV of every Critical/High unit in ``csv`` (data rows only)."""
    context = _owner_context(report, cluster, ui_url, owner_annotation)
    message = EmailMessage()
    message["Subject"] = subject(report, cluster)
    message["From"] = from_address
    message["To"] = report.recipient.address
    message.set_content(_TEMPLATES_ENV.get_template("owner.txt").render(context))
    message.add_alternative(_TEMPLATES_ENV.get_template("owner.html").render(context), subtype="html")
    day = today or (report.run.finished_at or datetime.now(UTC)).date()
    name = f"kubedelos-{_UNSAFE_NAME.sub('_', _one_line(cluster))}-{day.isoformat()}.csv"
    body = csv_line(list(COLUMNS)) + "".join(csv_line(row) for row in csv)
    message.add_attachment(body, subtype="csv", filename=name)
    return message


def admin_message(summary: AdminSummary, *, to: str, from_address: str) -> EmailMessage:
    """The admin summary: counts per namespace, who cannot be mailed and what the round did. No finding details."""
    context = {"s": summary, "cluster": _one_line(summary.cluster), "when": _when(summary.run)}
    message = EmailMessage()
    prefix = "[dry run] " if summary.dry_run else ""
    message["Subject"] = f"{prefix}kubedelos: owner report summary for {context['cluster']}"
    message["From"] = from_address
    message["To"] = to
    message.set_content(_TEMPLATES_ENV.get_template("admin.txt").render(context))
    message.add_alternative(_TEMPLATES_ENV.get_template("admin.html").render(context), subtype="html")
    return message
