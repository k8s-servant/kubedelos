"""The `kubedelos` command line, a Typer app.

Scanning lives in the web UI (`kubedelos ui`) and the in-cluster schedule (`kubedelos serve`), not here: CI gating is
left to plain Trivy. The CLI serves the UI and keeps two helpers, `trivy install` and `registry test`.
"""

import contextlib
import logging
import os
import re
import secrets
import shutil
import signal
import sqlite3
import sys
import threading
import webbrowser
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
from pydantic import ValidationError

from kubedelos import __version__, threatintel
from kubedelos.config import Settings
from kubedelos.hints import login_hint
from kubedelos.kube import client as kube_client
from kubedelos.kube.inventory import parse_user_ref
from kubedelos.models import InventoryItem, registry_host
from kubedelos.notify import smtp
from kubedelos.registry import dockerconfig
from kubedelos.registry.access import RegistryAccess
from kubedelos.reports import round as reports_round
from kubedelos.scheduler import ReportScheduler, Sweeper, cron_error
from kubedelos.store import queue, retention, runlock
from kubedelos.store.clusters import merge_contexts
from kubedelos.store.db import connect
from kubedelos.trivy.binary import TrivyVerificationError, ensure_trivy
from kubedelos.trivy.cache import TrivyCache
from kubedelos.trivy.pins import TRIVY_VERSION
from kubedelos.trivy.runner import error_cause, scan_image
from kubedelos.web import server
from kubedelos.web.app import create_app, create_serve_app
from kubedelos.web.jobs import ScanRunner
from kubedelos.web.pages import plural
from kubedelos.web.worker import QueueWorker

app = typer.Typer(
    help="Scan the container images running in a Kubernetes cluster with Trivy, from a local web UI.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Keep `app` a command group, so `version` stays a subcommand."""


@app.command()
def version() -> None:
    """Print the kubedelos version."""
    typer.echo(f"kubedelos {__version__}")


trivy_app = typer.Typer(help="Manage the pinned Trivy binary.", no_args_is_help=True)
app.add_typer(trivy_app, name="trivy")
registry_app = typer.Typer(help="Check access to container registries.", no_args_is_help=True)
app.add_typer(registry_app, name="registry")
data_app = typer.Typer(help="Manage the local scan database and cache.", no_args_is_help=True)
app.add_typer(data_app, name="data")


def _load_settings(**flags: Any) -> Settings:
    """Settings from the flags that were passed (``None`` means not passed) and ``KUBEDELOS_*`` variables.

    A bad value exits 2 with one line per problem, naming the flag or the variable it came from.
    """
    passed = {k: v for k, v in flags.items() if v is not None}
    try:
        return Settings(**passed)
    except ValidationError as exc:
        for problem in exc.errors():
            field = str(problem["loc"][0]) if problem["loc"] else ""
            if field in passed:
                source = "--" + field.replace("_", "-")
            else:
                source = f"KUBEDELOS_{field.upper()}" if field else "settings"
            typer.echo(f"error: {source}: {problem['msg']}", err=True)
        raise typer.Exit(2) from exc


@trivy_app.command("install")
def trivy_install() -> None:
    """Download and verify the pinned Trivy release, unless it is already installed."""
    settings = _load_settings()
    try:
        path = ensure_trivy(settings)
    except (TrivyVerificationError, RuntimeError, OSError, httpx.HTTPError) as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(1) from exc
    if settings.trivy_path is not None:
        typer.echo(f"Using Trivy at {path} (from KUBEDELOS_TRIVY_PATH; kubedelos pins {TRIVY_VERSION})")
    else:
        typer.echo(f"Trivy {TRIVY_VERSION} installed at {path}")


_ERROR_LINE_CHARS = 200


def _flat(exc: BaseException) -> str:
    """``exc`` as one printable line; some messages carry a multi-line Trivy or validation report."""
    return "".join(ch if ch.isprintable() else "?" for ch in " ".join(str(exc).split()))


@contextlib.contextmanager
def _signals_as_interrupt() -> Iterator[None]:
    """Turn SIGTERM and SIGHUP into ``KeyboardInterrupt`` so they stop Trivy like Ctrl-C does.

    Trivy runs in its own process groups, so without this a ``timeout``, a ``kill`` or a closed terminal would end
    Python without unwinding and leave Trivy scans running. Signal handlers can only be set on the
    main thread; elsewhere this does nothing.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def interrupt(signum: int, frame: object) -> None:
        raise KeyboardInterrupt

    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGTERM, getattr(signal, "SIGHUP", None)) if sig}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


_PLATFORM_RE = re.compile(r"[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?")  # os/arch[/variant], as Trivy's --platform takes it


def _one_line(text: str | None, limit: int = _ERROR_LINE_CHARS) -> str:
    """First line of ``text``, cut to ``limit`` characters, with control characters replaced."""
    first = (text or "").strip().splitlines()[:1]
    return "".join(ch if ch.isprintable() else "?" for ch in (first[0] if first else ""))[:limit]


# What --cache deletes: kubedelos's own entries only, since KUBEDELOS_CACHE_DIR may point at a directory others use too.
_CACHE_ENTRIES = (
    ("trivy", "the pinned Trivy binary"),
    ("trivy-cache", "Trivy's vulnerability and Java DBs"),
    ("trivy-layers", "the layer cache"),
)


def _size(path: Path) -> int:
    if path.is_file() or path.is_symlink():
        return path.lstat().st_size
    return sum(p.lstat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def _human(size: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size} B"  # unreachable


@data_app.command("reset")
def data_reset(
    cache: Annotated[bool, typer.Option("--cache", help="Also delete the Trivy binary, DBs and layer cache.")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete the local scan database (every run, finding and risk acceptance) and start fresh.

    Refused while a scan or kubedelos serve uses the data directory. Stop every kubedelos ui first: one left running
    would keep using the deleted file.
    """
    settings = _load_settings()
    if not settings.data_dir.exists() and not (cache and settings.cache_dir.exists()):
        typer.echo("nothing to delete")  # and no lock file left behind on a machine that never ran kubedelos
        return
    try:
        with runlock.hold_serve(settings.data_dir):  # held while deleting, so serve can't start meanwhile
            _refuse_while_scanning(settings)
            deleted = _reset(settings, cache=cache, yes=yes)
    except runlock.AlreadyServing as exc:
        typer.echo("error: kubedelos serve is running on this data directory; stop it first", err=True)
        raise typer.Exit(2) from exc
    if deleted:
        typer.echo(f"deleted {deleted} {plural(deleted, 'item')}; the next start creates an empty database")


def _refuse_while_scanning(settings: Settings) -> None:
    """Exit 2 when a scan holds a run lock: a scan an open kubedelos ui starts takes no serve lock."""
    if runlock.any_live_run(settings.data_dir):
        typer.echo("error: a scan is running on this data directory; wait for it or cancel it first", err=True)
        raise typer.Exit(2)


def _reset(settings: Settings, *, cache: bool, yes: bool) -> int:
    """List what ``data reset`` deletes, ask unless ``yes``, delete it, and return how many paths went."""
    db = settings.db_path
    targets = [p for p in (db, db.with_name(db.name + "-wal"), db.with_name(db.name + "-shm")) if p.exists()]
    lines = []
    if targets:
        lines.append(f"  {db} ({_human(sum(_size(p) for p in targets))}): every run, finding and risk acceptance")
    if cache:
        for name, what in _CACHE_ENTRIES:
            path = settings.cache_dir / name
            if path.exists():
                targets.append(path)
                lines.append(f"  {path} ({_human(_size(path))}): {what}, downloaded again by the next scan")
    if not targets:
        typer.echo("nothing to delete")
        return 0
    typer.echo("This deletes, and it cannot be undone:")
    for line in lines:
        typer.echo(line)
    typer.echo("Stop every kubedelos ui that uses this data directory first.")
    if not yes and not typer.confirm("Delete them?", default=False):
        typer.echo("nothing was deleted")
        raise typer.Exit(1)
    _refuse_while_scanning(settings)  # again: one may have started while the question was open
    for path in targets:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
    return len(targets)


@registry_app.command("test")
def registry_test(
    image: Annotated[str, typer.Argument(help="Image to check, e.g. registry.example/team/app:1")],
    platform: Annotated[str, typer.Option(help="Platform to resolve, as os/arch[/variant].")] = "linux/amd64",
    trivy_path: Annotated[Path | None, typer.Option(help="Use this Trivy binary instead of the pinned one.")] = None,
) -> None:
    """Check that kubedelos can read IMAGE with your current registry login, by scanning it once."""
    ref = parse_user_ref(image)
    if ref is None:
        typer.echo(f"error: invalid image reference: {_one_line(image, 512)}", err=True)
        raise typer.Exit(2)
    if not _PLATFORM_RE.fullmatch(platform):
        typer.echo(
            f"error: invalid platform {_one_line(platform, 64)!r}: use os/arch[/variant], e.g. linux/amd64", err=True
        )
        raise typer.Exit(2)
    host = registry_host(ref)
    settings = _load_settings(trivy_path=trivy_path)
    try:
        with _signals_as_interrupt():
            trivy = ensure_trivy(settings)
            # Only access is checked, so scan the smallest level and skip the Java DB.
            with (
                TrivyCache(trivy, settings.cache_dir, java_db=False) as cache,
                RegistryAccess(settings).for_item(InventoryItem(image=ref, platform=platform)) as access,
            ):
                result = scan_image(
                    trivy,
                    ref,
                    platform,
                    settings.scan_timeout_s,
                    cache_dir=cache.dir,
                    pkg_types=("os",),
                    docker_config=access.docker_config,
                )
    except KeyboardInterrupt:
        typer.echo("cancelled", err=True)
        raise typer.Exit(130) from None
    except Exception as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc

    if result.status == "ok":
        typer.echo(f"ok: {ref.ref} is readable ({len(result.findings)} findings)")
        return
    detail = error_cause(result.error)
    if result.error_kind == "auth":
        typer.echo(f"error: {ref.ref}: authentication failed on {host}: {detail}", err=True)
        typer.echo("hint: " + login_hint(host), err=True)
        raise typer.Exit(1)
    if result.error_kind == "not_found":
        typer.echo(f"error: {ref.ref}: not found on {host}: {detail}", err=True)
        raise typer.Exit(1)
    typer.echo(f"error: {ref.ref}: {result.error_kind}: {detail}", err=True)
    raise typer.Exit(2)


def _log_access() -> None:
    """With KUBEDELOS_LOG_LEVEL=info, print one access line per request on stderr."""
    if os.environ.get("KUBEDELOS_LOG_LEVEL", "").lower() == "info":
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(message)s"))
        web_log = logging.getLogger("kubedelos.web")
        web_log.addHandler(handler)
        web_log.setLevel(logging.INFO)


@app.command()
def mcp(
    context: Annotated[str | None, typer.Option(help="Cluster the tools use when called without one.")] = None,
    data_dir: Annotated[Path | None, typer.Option(help="Directory holding the kubedelos database.")] = None,
) -> None:
    """Serve a read-only MCP server over stdio, for your agent to query the local scan database.

    Stdout is the protocol channel, so this prints nothing there; errors go to stderr. It never reaches the cluster.
    """
    from kubedelos.mcp_server.server import run_stdio  # here, so other commands do not load the MCP SDK
    from kubedelos.mcp_server.tools import Db

    settings = _load_settings(data_dir=data_dir)
    run_stdio(Db(settings.db_path, context))


@app.command()
def ui(
    port: Annotated[int, typer.Option(min=1, max=65535, help="Port to listen on.")] = 9370,
    host: Annotated[
        str, typer.Option(help="Loopback address to listen on: 127.0.0.1, ::1 or localhost.")
    ] = "127.0.0.1",
    no_browser: Annotated[bool, typer.Option("--no-browser", help="Do not open the browser.")] = False,
    context: Annotated[str | None, typer.Option(help="Kubeconfig context to show.")] = None,
    kubeconfig: Annotated[Path | None, typer.Option(help="Path to the kubeconfig file.")] = None,
) -> None:
    """Serve the local web UI for the current kube-context, on loopback only.

    The address carries a startup token, valid until the server stops; the first visit swaps it for a session cookie.
    Set KUBEDELOS_LOG_LEVEL=info to print an access line per request on stderr.
    """
    if host not in server.LOOPBACK:
        typer.echo("error: --host must be 127.0.0.1, ::1 or localhost", err=True)
        raise typer.Exit(2)
    settings = _load_settings(context=context, kubeconfig=kubeconfig)
    try:
        name = _one_line(kube_client.load(settings).current_context())
        conn = connect(settings.db_path)  # creates the database and runs the migrations
        try:
            # A run left "running" by a killed scan stays that way for ever; close the ones no live process owns.
            stale = runlock.close_stale_runs(conn, settings.data_dir)
            # Runs recorded before a context's API server was known are keyed by its name; fold them into its cluster,
            # so contexts of one cluster share one history. An unreadable kubeconfig maps nothing, so nothing moves.
            merged = merge_contexts(conn, kube_client.cluster_keys(settings))
            # The same retention as serve's sweep, once per start, so a laptop database doesn't grow for ever. It is
            # housekeeping: a failure (a database another process keeps locked, say) is a note, not a failed start.
            try:
                pruned = retention.prune(conn, now=datetime.now(UTC), retention_days=settings.retention_days)
            except sqlite3.Error as exc:
                pruned = []
                typer.echo(f"note: old runs were not deleted: {_flat(exc)}")
        finally:
            conn.close()
    except Exception as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc
    if stale:
        typer.echo(f"note: closed {len(stale)} interrupted {plural(len(stale), 'run')}")
    if pruned:
        older = f"older than {settings.retention_days} {plural(settings.retention_days, 'day')}"
        typer.echo(f"note: deleted {len(pruned)} {plural(len(pruned), 'run')} {older}")
    for merged_context, key in merged:
        typer.echo(f"note: merged the runs of context {_one_line(merged_context)} into its cluster {_one_line(key)}")
    token = secrets.token_urlsafe(32)
    try:
        sock = server.bind(host, port)
    except server.PortInUse as exc:
        typer.echo(f"error: port {port} is in use; pass --port", err=True)
        raise typer.Exit(2) from exc
    except OSError as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc
    _log_access()
    address = server.url(host, port, token)
    typer.echo(f"kubedelos ui for context {name}: {address}")
    typer.echo("Press Ctrl-C to stop.")
    if not no_browser:
        webbrowser.open(address)
    flags = frozenset(k for k, v in {"context": context, "kubeconfig": kubeconfig}.items() if v is not None)
    threatintel.refresh_in_background(settings)  # at most once a day, and never in the way of the UI starting
    server.serve(create_app(settings, context=name, token=token, port=port, flags=flags), sock)


@app.command()
def serve(
    port: Annotated[int, typer.Option(min=1, max=65535, help="Port to listen on.")] = 8080,
    host: Annotated[str, typer.Option(help="Address to listen on.")] = "0.0.0.0",  # noqa: S104 - in-cluster default
    kubeconfig: Annotated[Path | None, typer.Option(help="Path to the kubeconfig file.")] = None,
) -> None:
    """Serve the UI of one cluster and sweep it on a schedule (the in-cluster mode).

    The cluster is named by KUBEDELOS_CLUSTER_NAME. Anyone who can reach the port can read every finding, so expose it
    only through an authenticating proxy or keep it cluster-internal. Writes are open unless KUBEDELOS_READ_ONLY=true.
    Set KUBEDELOS_LOG_LEVEL=info to print an access line per request on stderr.
    """
    settings = _load_settings(kubeconfig=kubeconfig)
    if not settings.cluster_name:
        typer.echo("error: KUBEDELOS_CLUSTER_NAME is required for kubedelos serve", err=True)
        raise typer.Exit(2)
    if problem := cron_error(settings.sweep_schedule, settings.sweep_timezone):
        typer.echo(f"error: {problem}", err=True)
        raise typer.Exit(2)
    if settings.reports_mode != "off" and (
        problem := cron_error(settings.reports_schedule, settings.sweep_timezone, "KUBEDELOS_REPORTS_SCHEDULE")
    ):
        typer.echo(f"error: {problem}", err=True)
        raise typer.Exit(2)
    try:
        with runlock.hold_serve(settings.data_dir):
            _serve(settings, host, port)
    except runlock.AlreadyServing as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc


def _serve(settings: Settings, host: str, port: int) -> None:
    """Start the queue worker and the sweeper, and serve until stopped; the caller holds the serve lock."""
    name = settings.cluster_name or ""
    try:
        kube_client.load(settings)  # a bad kubeconfig fails here, not at the first sweep
        conn = connect(settings.db_path)  # creates the database and runs the migrations
        try:
            stale = runlock.close_stale_runs(conn, settings.data_dir)
            queue.abandon_started(conn)
        finally:
            conn.close()
    except Exception as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc
    if settings.secrets_dir is not None:
        dockerconfig.clear(settings.secrets_dir)  # configs a crashed scan left behind
    if stale:
        typer.echo(f"note: closed {len(stale)} interrupted {plural(len(stale), 'run')}")
    try:
        sock = server.bind(host, port, public=True)
    except server.PortInUse as exc:
        typer.echo(f"error: port {port} is in use; pass --port", err=True)
        raise typer.Exit(2) from exc
    except OSError as exc:
        typer.echo(f"error: {_flat(exc)}", err=True)
        raise typer.Exit(2) from exc
    _log_access()
    clock = lambda: datetime.now(UTC)  # noqa: E731
    runner = ScanRunner(settings, name, fixed_cluster=True)
    worker = QueueWorker(settings, runner, clock=clock)
    sweeper = Sweeper(settings, worker.enqueue_sweep)

    def run_report_round(fire: datetime) -> None:
        conn = None
        try:
            conn = connect(settings.db_path)
            reports_round.run_round(
                conn, settings, fire=fire, open_sender=lambda: smtp.from_settings(settings), now=clock
            )
        except Exception as exc:
            logging.getLogger("kubedelos.reports").error("owner reports: round failed (%s)", type(exc).__name__)
        finally:
            if conn is not None:
                conn.close()

    reporter = ReportScheduler(settings, run_report_round, clock)
    web_app = create_serve_app(settings, runner=runner, worker=worker, sweeper=sweeper, reporter=reporter, clock=clock)
    shown = f"[{host}]" if ":" in host else host
    typer.echo(f"kubedelos serve for cluster {_one_line(name)} on http://{shown}:{port}")
    # Start the threads last, so a failure building the app leaves nothing running that could start a scan.
    worker.start()
    sweeper.start()
    next_sweep = sweeper.next_run()
    typer.echo(f"next sweep: {next_sweep.isoformat()}" if next_sweep else "sweeps are off")
    reporter.start()
    next_reports = reporter.next_run()
    typer.echo(f"next owner reports: {next_reports.isoformat()}" if next_reports else "owner reports are off")
    typer.echo("Press Ctrl-C to stop.")
    server.serve(web_app, sock)
