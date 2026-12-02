"""Owner emails preview: which emails a report round would send for a run, and each one's text and ``.eml``.

Read-only, in both modes (``kubedelos ui`` previews; only ``kubedelos serve`` sends). The plan comes from
``reports.round.preview_plan``, the same code a round uses, so the page shows its order, skips and limit. The run is
``run_id``, else the newest sweep run, else the newest cluster-scope run. ``to`` must be one of the planned addresses
(compared lowercased), and anything else is a 404. The full message, HTML and CSV included, is only offered as an
attachment: the UI's CSP blocks the inline styles mail needs, and an attachment avoids weakening it.
"""

import re

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, Response

from kubedelos.reports.addresses import plausible
from kubedelos.reports.build import csv_rows
from kubedelos.reports.render import owner_message, owner_text, subject
from kubedelos.reports.round import Planned, preview_plan
from kubedelos.store import reportlog
from kubedelos.store.queries import RunNotShown, get_run, newest_run, newest_sweep_run
from kubedelos.web.pages import MAX_ID, open_db, render, shown_context

router = APIRouter()

DEFAULT_FROM = "kubedelos@localhost"
ROUNDS_SHOWN = 10
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _not_found(request: Request, message: str) -> HTMLResponse:
    return render(request, "error.html", {"title": "Not found", "message": message}, 404)


def _pick(conn, cluster: str, run_id: int | None):
    """The run to preview; raises RunNotShown for a ``run_id`` that is not this cluster's result run."""
    if run_id:
        return get_run(conn, cluster, run_id)
    return newest_sweep_run(conn, cluster) or newest_run(conn, cluster, cluster_scope=True)


def _find(planned: list[Planned], to: str) -> Planned | None:
    wanted = to.strip().lower()
    return next((item for item in planned if item[0].address == wanted), None) if plausible(wanted) else None


@router.get("/reports/owners", response_class=HTMLResponse)
def owner_reports(request: Request, run_id: int | None = Query(None, ge=1, le=MAX_ID)) -> HTMLResponse:
    settings = request.app.state.settings
    now = request.app.state.clock()
    serving = request.app.state.serve
    ctx: dict = {"now": now, "run": None, "shown": None, "planned": [], "plan": None, "serving": serving}
    with open_db(request) as conn:
        shown_context(request, conn)
        cluster = request.state.cluster
        try:
            run = _pick(conn, cluster, run_id)
        except RunNotShown as exc:
            return _not_found(request, exc.reason)
        ctx["run"] = newest_run(conn, cluster, cluster_scope=False)  # the sidebar's "scanned N ago"
        if run is not None:
            plan, planned = preview_plan(conn, settings, run, today=now.date())
            ctx.update(shown=run, plan=plan, planned=planned)
        first_gate_open = reportlog.any_finished_round(conn) if serving else True
        if serving:
            ctx["rounds"] = reportlog.recent_rounds(conn, ROUNDS_SHOWN)
    ctx["mode"] = settings.reports_mode
    ctx["first_dry_run"] = serving and settings.reports_mode == "send" and not first_gate_open
    return render(request, "owner_reports.html", ctx)


def _one(request: Request, run_id: int, to: str, *, eml: bool) -> Response:
    settings = request.app.state.settings
    now = request.app.state.clock()
    with open_db(request) as conn:
        shown_context(request, conn)
        cluster = request.state.cluster
        try:
            run = get_run(conn, cluster, run_id)
        except RunNotShown as exc:
            return _not_found(request, exc.reason)
        found = _find(preview_plan(conn, settings, run, today=now.date())[1], to)
        if found is None:
            return _not_found(request, "that address is not among the emails this run would send")
        recipient, report, reason = found
        if eml:
            message = owner_message(
                report, cluster=run.cluster, from_address=settings.smtp_from_address or DEFAULT_FROM,
                ui_url=settings.ui_url, owner_annotation=settings.owner_annotation,
                csv=csv_rows(conn, run.id, recipient.namespaces, today=now.date()), today=now.date(),
            )  # fmt: skip
            local = _UNSAFE_NAME.sub("_", recipient.address.rpartition("@")[0])
            name = f"kubedelos-{_UNSAFE_NAME.sub('_', run.cluster)}-{local}.eml"
            return Response(
                message.as_bytes(), media_type="message/rfc822",
                headers={"content-disposition": f'attachment; filename="{name}"'},
            )  # fmt: skip
    text = owner_text(report, cluster=run.cluster, ui_url=settings.ui_url, owner_annotation=settings.owner_annotation)
    ctx = {
        "now": now, "run": None, "shown": run, "recipient": recipient, "reason": reason, "to": recipient.address,
        "subject": subject(report, run.cluster), "text": text, "report": report,
    }  # fmt: skip
    return render(request, "owner_email.html", ctx)


@router.get("/reports/owners/email", response_class=HTMLResponse)
def owner_email(request: Request, run_id: int = Query(ge=1, le=MAX_ID), to: str = Query(max_length=300)) -> Response:
    return _one(request, run_id, to, eml=False)


@router.get("/reports/owners/email.eml", response_class=Response)
def owner_email_eml(
    request: Request, run_id: int = Query(ge=1, le=MAX_ID), to: str = Query(max_length=300)
) -> Response:
    return _one(request, run_id, to, eml=True)
