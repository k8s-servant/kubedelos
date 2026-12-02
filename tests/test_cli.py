import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import tomllib

import pytest
from typer.testing import CliRunner

from kubedelos import cli
from kubedelos.cli import app


def test_version_prints_package_version():
    r = CliRunner().invoke(app, ["version"])
    assert r.exit_code == 0
    assert r.stdout.strip().startswith("kubedelos ")


def test_kubedelos_is_the_only_console_script():
    scripts = tomllib.loads(pathlib.Path("pyproject.toml").read_text())["project"]["scripts"]
    assert scripts == {"kubedelos": "kubedelos.cli:app"}


def test_scanning_lives_in_the_ui_not_the_cli():
    # Scans start from the UI and the in-cluster schedule; CI gating is left to plain Trivy.
    commands = {c.name or c.callback.__name__ for c in app.registered_commands}
    groups = {g.name for g in app.registered_groups}
    assert commands | groups == {"version", "ui", "serve", "mcp", "trivy", "registry", "data"}
    r = CliRunner().invoke(app, ["scan"])
    assert r.exit_code == 2 and "No such command" in r.output


FAKE_TRIVY = pathlib.Path(__file__).parent / "trivy" / "fake_trivy.py"


@pytest.fixture
def fake_env(tmp_path, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("KUBEDELOS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("FAKE_TRIVY_RECORD", str(tmp_path / "record.json"))
    monkeypatch.setenv("FAKE_TRIVY_DOWNLOAD_LOG", str(tmp_path / "downloads.jsonl"))
    return tmp_path


def _registry_test(*args: str):
    return CliRunner().invoke(app, ["registry", "test", "--trivy-path", str(FAKE_TRIVY), *args])


def test_registry_test_ok(fake_env):
    r = _registry_test("nginx:1.19")
    assert r.exit_code == 0, r.output
    assert r.stdout.startswith("ok: docker.io/library/nginx:1.19 is readable")


def test_registry_test_uses_mounted_configs(fake_env, monkeypatch):
    secrets = fake_env / "secrets"
    secrets.mkdir()
    mounted = fake_env / "mounted.json"
    mounted.write_text(json.dumps({"auths": {"registry.example": {"auth": "YTpi"}}}))
    monkeypatch.setenv("KUBEDELOS_SECRETS_DIR", str(secrets))
    monkeypatch.setenv("KUBEDELOS_DOCKER_CONFIGS", str(mounted))
    r = _registry_test("registry.example/team/app:1")
    assert r.exit_code == 0, r.output
    used = json.loads((fake_env / "record.json").read_text())["FakeEnv"]["DOCKER_CONFIG"]
    assert used is not None and used.startswith(str(secrets))
    assert list(secrets.iterdir()) == []


def test_registry_test_auth_failure_prints_hint(fake_env, monkeypatch):
    monkeypatch.setenv("FAKE_TRIVY_STDERR", "UNAUTHORIZED: authentication required")
    monkeypatch.setenv("FAKE_TRIVY_EXIT", "1")
    r = _registry_test("registry.example/team/app:1")
    assert r.exit_code == 1
    assert "authentication failed on registry.example" in r.stderr
    assert "hint: log in to registry.example first" in r.stderr


def test_registry_test_not_found(fake_env, monkeypatch):
    monkeypatch.setenv("FAKE_TRIVY_STDERR", "MANIFEST_UNKNOWN: manifest unknown")
    monkeypatch.setenv("FAKE_TRIVY_EXIT", "1")
    r = _registry_test("registry.example/team/app:1")
    assert r.exit_code == 1
    assert "not found on registry.example" in r.stderr


@pytest.mark.parametrize("image", ["-oyaml", "", "team/app 1", "team/app:1\x07", "team/app:\n1", "a" * 513])
def test_registry_test_rejects_invalid_ref(fake_env, image):
    r = _registry_test("--", image)
    assert r.exit_code == 2
    assert "invalid image reference" in r.stderr
    assert not (fake_env / "record.json").exists()
    assert not (fake_env / "downloads.jsonl").exists()


def _gone(pid: int) -> bool:
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    return False


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_registry_test_cancel_exits_130(fake_env, sig):
    pid_file = fake_env / "scan.pid"
    env = {**os.environ, "FAKE_TRIVY_SLEEP": "30", "FAKE_TRIVY_PID_FILE": str(pid_file)}
    proc = subprocess.Popen(
        [sys.executable, "-c", "from kubedelos.cli import app; app(prog_name='kubedelos')",
         "registry", "test", "--trivy-path", str(FAKE_TRIVY), "nginx:1.19"],
        env=env,
    )  # fmt: skip
    try:
        for _ in range(100):
            if pid_file.exists():
                break
            time.sleep(0.1)
        assert pid_file.exists(), "the fake Trivy scan never started"
        proc.send_signal(sig)
        assert proc.wait(timeout=10) == 130
    finally:
        proc.kill()
    assert _gone(int(pid_file.read_text()))


@pytest.mark.parametrize(
    "platform", ["linux", "linux/", "/amd64", "linux/arm/v7/x", "Linux/AMD64", "-oyaml/x", "linux amd64"]
)
def test_registry_test_rejects_invalid_platform(fake_env, platform):
    r = _registry_test("--platform", platform, "nginx:1.19")
    assert r.exit_code == 2
    assert "invalid platform" in r.stderr
    assert not (fake_env / "record.json").exists()
    assert not (fake_env / "downloads.jsonl").exists()


@pytest.mark.parametrize("platform", ["linux/arm/v7", "windows/amd64", "linux/arm64"])
def test_registry_test_passes_a_valid_platform_to_trivy(fake_env, platform):
    r = _registry_test("--platform", platform, "nginx:1.19")
    assert r.exit_code == 0, r.stderr
    argv = json.loads((fake_env / "record.json").read_text())["FakeArgv"]
    assert argv[argv.index("--platform") + 1] == platform


@pytest.mark.parametrize("image", ["nginx@sha256:dead", "nginx@sha512:" + "a" * 128, "nginx@"])
def test_registry_test_rejects_bad_digest_instead_of_scanning_latest(fake_env, image):
    r = _registry_test(image)
    assert r.exit_code == 2
    assert "invalid image reference" in r.stderr
    assert not (fake_env / "record.json").exists()


@pytest.mark.parametrize(
    ("image", "command"),
    [
        ("registry.example/team/app:1", "docker login registry.example"),
        ("nginx:1.19", "docker login docker.io"),
        ("myregistry.azurecr.io/app:1", "az acr login --name myregistry"),
        ("europe-docker.pkg.dev/proj/repo/app:1", "gcloud auth configure-docker europe-docker.pkg.dev"),
        ("gcr.io/proj/app:1", "gcloud auth configure-docker gcr.io"),
        ("123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1", "aws ecr get-login-password --region eu-west-1"),
    ],
)
def test_registry_test_hint_matches_the_registry(fake_env, monkeypatch, image, command):
    monkeypatch.setenv("FAKE_TRIVY_STDERR", "UNAUTHORIZED: authentication required")
    monkeypatch.setenv("FAKE_TRIVY_EXIT", "1")
    hint = [line for line in _registry_test(image).stderr.splitlines() if line.startswith("hint: ")]
    assert len(hint) == 1 and command in hint[0]
    if "docker login" in command:
        assert "gcloud" not in hint[0] and "az acr" not in hint[0]


def test_registry_test_scans_os_only(fake_env):
    r = _registry_test("nginx:1.19")
    assert r.exit_code == 0, r.output
    argv = json.loads((fake_env / "record.json").read_text())["FakeArgv"]
    assert argv[argv.index("--pkg-types") + 1] == "os"
    assert "--download-java-db-only" not in (fake_env / "downloads.jsonl").read_text()


def test_registry_test_bad_env_setting_exits_2_without_traceback(fake_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_PKG_TYPES", "foo")
    r = _registry_test("nginx:1.19")
    assert r.exit_code == 2
    assert "error: KUBEDELOS_PKG_TYPES:" in r.stderr
    assert r.exception is None or isinstance(r.exception, SystemExit)


def test_trivy_install_bad_env_setting_exits_2(monkeypatch):
    monkeypatch.setenv("KUBEDELOS_PARALLELISM", "0")
    r = CliRunner().invoke(app, ["trivy", "install"])
    assert r.exit_code == 2
    assert "error: KUBEDELOS_PARALLELISM:" in r.stderr


def test_registry_test_shows_the_trivy_cause(fake_env, monkeypatch):
    monkeypatch.setenv(
        "FAKE_TRIVY_STDERR",
        "2026-11-14T08:37:11+02:00\tFATAL\tFatal error\trun error: image scan error: scan error: unable to initialize "
        'a scan service: unable to find the specified image "registry.example/team/app:1" in ["remote"]: 1 error '
        "occurred:\n\t* remote error: GET https://registry.example/token: DENIED: requested access to the resource "
        "is denied\n\n",
    )
    monkeypatch.setenv("FAKE_TRIVY_EXIT", "1")
    r = _registry_test("registry.example/team/app:1")
    assert r.exit_code == 1
    assert (
        "error: registry.example/team/app:1: authentication failed on registry.example: "
        "remote error: GET https://registry.example/token: DENIED: requested access to the resource is denied\n"
    ) in r.stderr
    assert "FATAL" not in r.stderr


class _FakeApi:
    def __init__(self, context="my-cluster", error=None):
        self._context, self._error = context, error

    def current_context(self):
        if self._error:
            raise self._error
        return self._context


@pytest.fixture
def ui_env(fake_env, monkeypatch):
    """Fake out kube, the socket, the server and the browser; record what ``ui`` hands them."""
    from kubedelos import cli
    from kubedelos.web import server

    calls = {"opened": [], "served": [], "app": {}}
    monkeypatch.setattr(cli.kube_client, "load", lambda settings: _FakeApi())
    monkeypatch.setattr(server, "bind", lambda host, port: ("sock", host, port))
    monkeypatch.setattr(server, "serve", lambda app, sock: calls["served"].append((app, sock)))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: calls["opened"].append(url))

    def fake_create_app(settings, **kwargs):
        calls["app"] = kwargs
        return "the-app"

    monkeypatch.setattr(cli, "create_app", fake_create_app)
    return calls


def test_ui_leaves_the_secrets_dir_alone(ui_env, fake_env, monkeypatch):
    secrets = fake_env / "secrets"
    live = secrets / "docker-live"
    live.mkdir(parents=True)
    monkeypatch.setenv("KUBEDELOS_SECRETS_DIR", str(secrets))
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert live.is_dir()


def test_ui_rejects_non_loopback_host(ui_env):
    r = CliRunner().invoke(app, ["ui", "--host", "0.0.0.0"])  # noqa: S104 - checks the rejection
    assert r.exit_code == 2
    assert "error: --host must be 127.0.0.1, ::1 or localhost" in r.output
    assert ui_env["served"] == []


def test_ui_port_in_use_exits_2(ui_env, monkeypatch):
    from kubedelos.web import server

    def busy(host, port):
        raise server.PortInUse(port)

    monkeypatch.setattr(server, "bind", busy)
    r = CliRunner().invoke(app, ["ui", "--port", "9444"])
    assert r.exit_code == 2
    assert "error: port 9444 is in use; pass --port" in r.output


def test_ui_bad_context_exits_2(ui_env, monkeypatch):
    from kubedelos import cli

    monkeypatch.setattr(cli.kube_client, "load", lambda settings: _FakeApi(error=RuntimeError("no such\ncontext")))
    r = CliRunner().invoke(app, ["ui"])
    assert r.exit_code == 2
    assert "error: no such context" in r.output


def test_ui_prints_url_and_opens_browser(ui_env):
    r = CliRunner().invoke(app, ["ui", "--port", "9444"])
    assert r.exit_code == 0, r.output
    token = ui_env["app"]["token"]
    expected = f"http://127.0.0.1:9444/?token={token}"
    assert f"kubedelos ui for context my-cluster: {expected}" in r.stdout
    assert "Ctrl-C" in r.stdout
    assert ui_env["opened"] == [expected]
    assert ui_env["app"]["context"] == "my-cluster"
    assert ui_env["app"]["port"] == 9444
    assert ui_env["served"] == [("the-app", ("sock", "127.0.0.1", 9444))]


def test_ui_tells_the_app_which_settings_came_from_flags(ui_env):
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert ui_env["app"]["flags"] == frozenset()
    r = CliRunner().invoke(app, ["ui", "--no-browser", "--context", "my-cluster"])
    assert r.exit_code == 0, r.output
    assert ui_env["app"]["flags"] == frozenset({"context"})


def test_ui_no_browser_does_not_open_one(ui_env):
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert ui_env["opened"] == []


def test_ui_creates_and_migrates_db(ui_env):
    import sqlite3

    from kubedelos.config import Settings
    from kubedelos.store.db import MIGRATIONS

    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    conn = sqlite3.connect(Settings().db_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
    finally:
        conn.close()


def test_ui_closes_stale_runs_at_startup(ui_env):
    from kubedelos.config import Settings
    from kubedelos.store.db import connect
    from kubedelos.store.repo import Repo

    conn = connect(Settings().db_path)
    try:
        run_id = Repo(conn).start_run("my-cluster", "my-cluster", "cli", "0.76.1", scan_level="os", owner=None)
    finally:
        conn.close()
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "note: closed 1 interrupted run\n" in r.output
    conn = connect(Settings().db_path)
    try:
        assert Repo(conn).get_run(run_id)["status"] == "failed"
    finally:
        conn.close()


def test_ui_counts_stale_runs_in_the_plural(ui_env):
    from kubedelos.config import Settings
    from kubedelos.store.db import connect
    from kubedelos.store.repo import Repo

    conn = connect(Settings().db_path)
    try:
        for _ in range(2):
            Repo(conn).start_run("my-cluster", "my-cluster", "cli", "0.76.1", scan_level="os", owner=None)
    finally:
        conn.close()
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "note: closed 2 interrupted runs\n" in r.output


def test_ui_prints_no_note_without_stale_runs(ui_env):
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "interrupted run" not in r.output


def test_ui_merges_existing_runs_into_their_cluster_on_start(ui_env, monkeypatch):
    from kubedelos.config import Settings
    from kubedelos.store.db import connect
    from kubedelos.store.repo import Repo

    server = "https://prod.example.com:6443"
    conn = connect(Settings().db_path)
    try:
        for context in ("prod", "prod-admin", "dev"):
            run_id = Repo(conn).start_run(context, context, "ui", "0.76.1", scan_level="os", owner=None)
            Repo(conn).finish_run(run_id, "ok")
    finally:
        conn.close()
    keys = {"prod": server, "prod-admin": server, "dev": "dev"}
    monkeypatch.setattr(cli.kube_client, "cluster_keys", lambda settings: dict(keys))
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert f"note: merged the runs of context prod into its cluster {server}\n" in r.output
    assert f"note: merged the runs of context prod-admin into its cluster {server}\n" in r.output
    assert "context dev" not in r.output
    conn = connect(Settings().db_path)
    try:
        rows = conn.execute("SELECT cluster, context, number FROM scan_run ORDER BY id").fetchall()
    finally:
        conn.close()
    assert [tuple(r) for r in rows] == [(server, "prod", 1), (server, "prod-admin", 2), ("dev", "dev", 1)]
    r = CliRunner().invoke(app, ["ui", "--no-browser"])  # nothing left to merge on the next start
    assert r.exit_code == 0 and "merged" not in r.output


def test_ui_starts_when_the_kubeconfig_has_no_clusters(ui_env, monkeypatch):
    monkeypatch.setattr(cli.kube_client, "cluster_keys", lambda settings: {})
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "merged" not in r.output


@pytest.fixture
def serve_env(fake_env, monkeypatch):
    """Fake out kube, the socket, the server, the worker and the sweeper; record what ``serve`` hands them."""
    from datetime import UTC, datetime

    from kubedelos import cli
    from kubedelos.web import server

    monkeypatch.setenv("KUBEDELOS_CLUSTER_NAME", "my-cluster")
    calls = {"bind": [], "served": [], "started": [], "fired": [], "app": {}, "at_serve": {}}
    monkeypatch.setattr(cli.kube_client, "load", lambda settings: _FakeApi())

    def fake_bind(host, port, *, public=False):
        calls["bind"].append((host, port, public))
        return "sock"

    def fake_serve(app, sock):
        from kubedelos.config import Settings
        from kubedelos.store.db import connect

        conn = connect(Settings().db_path)
        try:
            calls["at_serve"] = {
                "runs": [r[0] for r in conn.execute("SELECT status FROM scan_run")],
                "requests": [r[0] for r in conn.execute("SELECT state FROM scan_request")],
            }
        finally:
            conn.close()
        calls["served"].append((app, sock))

    class FakeWorker:
        def __init__(self, settings, runner, *, clock, poll_s=2.0):
            self.runner = runner

        def enqueue_sweep(self):
            calls["fired"].append("sweep")

        def start(self):
            calls["started"].append("worker")

    class FakeSweeper:
        def __init__(self, settings, on_fire):
            self.on_fire, self.enabled = on_fire, settings.sweep_enabled

        def start(self):
            calls["started"].append("sweeper")

        def next_run(self):
            return datetime(2026, 11, 19, 3, 0, tzinfo=UTC) if self.enabled else None

    class FakeReporter:
        def __init__(self, settings, on_due, clock):
            self.on_due, self.mode = on_due, settings.reports_mode

        def start(self):
            calls["started"].append("reporter")

        def next_run(self):
            return datetime(2026, 11, 23, 7, 0, tzinfo=UTC) if self.mode != "off" else None

    def fake_create_serve_app(settings, **kwargs):
        calls["app"] = kwargs
        return "the-app"

    monkeypatch.setattr(server, "bind", fake_bind)
    monkeypatch.setattr(server, "serve", fake_serve)
    monkeypatch.setattr(cli, "QueueWorker", FakeWorker)
    monkeypatch.setattr(cli, "Sweeper", FakeSweeper)
    monkeypatch.setattr(cli, "ReportScheduler", FakeReporter)
    monkeypatch.setattr(cli, "create_serve_app", fake_create_serve_app)
    return calls


def test_serve_clears_secrets_dir_at_start(serve_env, fake_env, monkeypatch):
    secrets = fake_env / "secrets"
    leftover = secrets / "kubedelos-docker-crashed"
    leftover.mkdir(parents=True)
    (leftover / "config.json").write_text("{}")
    monkeypatch.setenv("KUBEDELOS_SECRETS_DIR", str(secrets))
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert secrets.is_dir() and list(secrets.iterdir()) == []


def test_serve_requires_cluster_name(serve_env, monkeypatch):
    monkeypatch.delenv("KUBEDELOS_CLUSTER_NAME")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "error: KUBEDELOS_CLUSTER_NAME is required for kubedelos serve" in r.output
    assert serve_env["served"] == []


def test_serve_rejects_bad_cron(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_SWEEP_SCHEDULE", "every day")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "error: KUBEDELOS_SWEEP_SCHEDULE" in r.output
    assert serve_env["served"] == []


def test_serve_rejects_bad_timezone(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_SWEEP_TIMEZONE", "Mars/Olympus")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "KUBEDELOS_SWEEP_TIMEZONE" in r.output
    assert serve_env["served"] == []


def test_serve_refuses_a_second_instance(serve_env):
    from kubedelos.config import Settings
    from kubedelos.store import runlock

    with runlock.hold_serve(Settings().data_dir):
        r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "error: another kubedelos serve" in r.output
    assert serve_env["served"] == []


def test_serve_startup_closes_stale_state(serve_env):
    from kubedelos.config import Settings
    from kubedelos.store.db import connect
    from kubedelos.store.repo import Repo

    conn = connect(Settings().db_path)
    try:
        run_id = Repo(conn).start_run("my-cluster", "my-cluster", "cli", "0.76.1", scan_level="os", owner=None)
        conn.execute(
            "INSERT INTO scan_request (kind, trigger, requested_at, overrides, state) "
            "VALUES ('scan', 'schedule', '2026-11-18T00:00:00+00:00', '{}', 'started')"
        )
        conn.commit()
    finally:
        conn.close()
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert "note: closed 1 interrupted run\n" in r.output
    assert serve_env["at_serve"] == {"runs": ["failed"], "requests": ["cancelled"]}
    conn = connect(Settings().db_path)
    try:
        assert Repo(conn).get_run(run_id)["status"] == "failed"
    finally:
        conn.close()


def test_serve_prints_address_and_next_sweep(serve_env):
    r = CliRunner().invoke(app, ["serve", "--port", "9444"])
    assert r.exit_code == 0, r.output
    assert "kubedelos serve for cluster my-cluster on http://0.0.0.0:9444\n" in r.stdout
    assert "next sweep: 2026-11-19T03:00:00+00:00\n" in r.stdout
    assert serve_env["started"] == ["worker", "sweeper", "reporter"]
    assert serve_env["served"] == [("the-app", "sock")]
    assert {"runner", "worker", "sweeper", "reporter"} <= serve_env["app"].keys()
    assert "owner reports are off\n" in r.stdout


def test_serve_brackets_an_ipv6_host_in_the_address(serve_env):
    r = CliRunner().invoke(app, ["serve", "--host", "::", "--port", "9444"])
    assert r.exit_code == 0, r.output
    assert "on http://[::]:9444\n" in r.stdout


def test_serve_starts_nothing_when_the_app_cannot_be_built(serve_env, monkeypatch):
    from kubedelos import cli

    def boom(settings, **kwargs):
        raise RuntimeError("no app")

    monkeypatch.setattr(cli, "create_serve_app", boom)
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code != 0
    assert serve_env["started"] == []


def test_serve_says_when_sweeps_are_off(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_SWEEP_ENABLED", "false")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert "sweeps are off\n" in r.stdout


def test_serve_prints_reports_off(serve_env):
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert "owner reports are off\n" in r.stdout
    assert r.stdout.index("next sweep") < r.stdout.index("owner reports are off")


def test_serve_prints_the_next_owner_reports(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_REPORTS_MODE", "dry-run")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert "next owner reports: 2026-11-23T07:00:00+00:00\n" in r.stdout


def test_serve_refuses_a_bad_reports_schedule(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_REPORTS_MODE", "dry-run")
    monkeypatch.setenv("KUBEDELOS_REPORTS_SCHEDULE", "61 * * * *")
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "KUBEDELOS_REPORTS_SCHEDULE:" in r.output
    assert serve_env["started"] == []


def test_serve_ignores_a_bad_reports_schedule_when_reports_are_off(serve_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_REPORTS_SCHEDULE", "61 * * * *")
    assert CliRunner().invoke(app, ["serve"]).exit_code == 0


def test_serve_report_callback_runs_a_round_and_survives_failure(serve_env, monkeypatch, caplog):
    from datetime import UTC, datetime

    from kubedelos import cli

    monkeypatch.setenv("KUBEDELOS_REPORTS_MODE", "dry-run")
    seen = []
    monkeypatch.setattr(cli.reports_round, "run_round", lambda conn, settings, **kw: seen.append((conn, kw)))
    assert CliRunner().invoke(app, ["serve"]).exit_code == 0
    reporter_cls_on_due = serve_env["app"]["reporter"].on_due
    fire = datetime(2026, 11, 23, 7, 0, tzinfo=UTC)
    reporter_cls_on_due(fire)
    conn, kw = seen[0]
    assert kw["fire"] == fire
    with pytest.raises(Exception):  # noqa: B017 - the connection was closed
        conn.execute("SELECT 1")

    def boom(conn, settings, **kw):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(cli.reports_round, "run_round", boom)
    with caplog.at_level("ERROR"):
        reporter_cls_on_due(fire)
    assert "owner reports: round failed (RuntimeError)" in caplog.text
    assert "secret detail" not in caplog.text


def test_serve_report_callback_logs_a_database_error_by_class(serve_env, monkeypatch, caplog):
    from datetime import UTC, datetime

    from kubedelos import cli

    monkeypatch.setenv("KUBEDELOS_REPORTS_MODE", "dry-run")
    assert CliRunner().invoke(app, ["serve"]).exit_code == 0
    on_due = serve_env["app"]["reporter"].on_due

    def broken(path):
        raise OSError("disk /secret/path")

    monkeypatch.setattr(cli, "connect", broken)
    with caplog.at_level("ERROR"):
        on_due(datetime(2026, 11, 23, 7, 0, tzinfo=UTC))
    assert "owner reports: round failed (OSError)" in caplog.text
    assert "/secret/path" not in caplog.text


def test_serve_binds_public_by_default(serve_env):
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 0, r.output
    assert serve_env["bind"] == [("0.0.0.0", 8080, True)]  # noqa: S104 - the in-cluster default


def test_serve_port_in_use_exits_2(serve_env, monkeypatch):
    from kubedelos.web import server

    def busy(host, port, *, public=False):
        raise server.PortInUse(port)

    monkeypatch.setattr(server, "bind", busy)
    r = CliRunner().invoke(app, ["serve", "--port", "9444"])
    assert r.exit_code == 2
    assert "error: port 9444 is in use; pass --port" in r.output


def test_serve_bad_kubeconfig_exits_2(serve_env, monkeypatch):
    from kubedelos import cli

    def broken(settings):
        raise RuntimeError("no such\nconfig")

    monkeypatch.setattr(cli.kube_client, "load", broken)
    r = CliRunner().invoke(app, ["serve"])
    assert r.exit_code == 2
    assert "error: no such config" in r.output


# registry test (and anything else that scans from the CLI) turns SIGTERM and SIGHUP into Ctrl-C.
def test_sigterm_and_sighup_become_keyboard_interrupt_and_handlers_are_restored():
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP)}
    for sig in before:
        with pytest.raises(KeyboardInterrupt), cli._signals_as_interrupt():
            os.kill(os.getpid(), sig)
            time.sleep(5)  # the handler interrupts this
    assert {sig: signal.getsignal(sig) for sig in before} == before


_SIGTERM_SCRIPT = """
import os, signal, sys, threading, time
from pathlib import Path
from kubedelos import cli
from kubedelos.config import Settings
from kubedelos.models import ImageRef, InventoryItem
from kubedelos.trivy.runner import scan_many
trivy, tmp = Path(sys.argv[1]), Path(sys.argv[2])
pid_file = tmp / "scan.pid"
def kill_once_scanning():
    while not pid_file.exists():
        time.sleep(0.05)
    os.kill(os.getpid(), signal.SIGTERM)
threading.Thread(target=kill_once_scanning, daemon=True).start()
items = [InventoryItem(image=ImageRef(ref=f"registry.example/app:{i}", repo="registry.example/app", tag=str(i)),
                       platform="linux/amd64") for i in range(2)]
try:
    with cli._signals_as_interrupt():
        scan_many(items, cache_dir=tmp, trivy=trivy, settings=Settings(cache_dir=tmp, parallelism=1),
                  on_result=lambda r: None, cancel=threading.Event())
except KeyboardInterrupt:
    sys.exit(130)
"""


def test_sigterm_stops_running_scans(tmp_path):
    pid_file, child_file = tmp_path / "scan.pid", tmp_path / "child.pid"
    env = {
        **os.environ,
        "FAKE_TRIVY_PID_FILE": str(pid_file),
        "FAKE_TRIVY_CHILD_PID_FILE": str(child_file),
        "FAKE_TRIVY_SLEEP": "30",
    }
    proc = subprocess.run(
        [sys.executable, "-c", _SIGTERM_SCRIPT, str(FAKE_TRIVY), str(tmp_path)], env=env, timeout=60, check=False
    )
    assert proc.returncode == 130
    assert _gone(int(pid_file.read_text()))
    assert _gone(int(child_file.read_text()))


def test_mcp_command_builds_server_from_settings(tmp_path, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr("kubedelos.mcp_server.server.run_stdio", seen.append)
    monkeypatch.delenv("KUBEDELOS_DATA_DIR", raising=False)
    r = CliRunner().invoke(app, ["mcp", "--context", "my-cluster", "--data-dir", str(tmp_path)])
    assert r.exit_code == 0 and r.stdout == ""
    assert len(seen) == 1
    assert seen[0].path == tmp_path / "kubedelos.db" and seen[0].default_cluster == "my-cluster"
    assert capsys.readouterr().out == ""


def test_importing_the_cli_does_not_load_the_mcp_sdk():
    code = "import kubedelos.cli, sys; print(any(m == 'mcp' or m.startswith('mcp.') for m in sys.modules))"
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert proc.stdout.strip() == "False"


def test_ui_refreshes_the_threat_feeds_in_the_background_before_serving(ui_env, monkeypatch):
    from kubedelos import cli

    order = []
    monkeypatch.setattr(cli.threatintel, "refresh_in_background", lambda settings: order.append("feeds"))
    monkeypatch.setattr(cli.server, "serve", lambda *args: order.append("serve"))
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert order == ["feeds", "serve"]


def _old_runs(count, days_ago):
    from datetime import UTC, datetime, timedelta

    from kubedelos.config import Settings
    from kubedelos.store.db import connect
    from kubedelos.store.repo import Repo

    then = datetime.now(UTC) - timedelta(days=days_ago)
    conn = connect(Settings().db_path)
    try:
        repo = Repo(conn, clock=lambda: then)
        ids = []
        for _ in range(count):
            run_id = repo.start_run("my-cluster", "my-cluster", "ui", "0.76.1", scan_level="os", scope=Settings().scope)
            repo.finish_run(run_id, "ok")
            ids.append(run_id)
        return ids
    finally:
        conn.close()


def _run_ids():
    from kubedelos.config import Settings
    from kubedelos.store.db import connect

    conn = connect(Settings().db_path)
    try:
        return [r[0] for r in conn.execute("SELECT id FROM scan_run ORDER BY id")]
    finally:
        conn.close()


def test_ui_applies_the_retention_at_startup(ui_env):
    _, newest = _old_runs(2, days_ago=200)
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "note: deleted 1 run older than 180 days\n" in r.output
    assert _run_ids() == [newest]  # the newest run of a comparable scan always stays


def test_ui_retention_of_zero_keeps_every_run(ui_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_RETENTION_DAYS", "0")
    ids = _old_runs(2, days_ago=200)
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "older than" not in r.output and _run_ids() == ids


def test_ui_starts_even_if_the_retention_fails(ui_env, monkeypatch):
    import sqlite3

    from kubedelos import cli

    def locked(conn, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(cli.retention, "prune", locked)
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert r.exit_code == 0, r.output
    assert "note: old runs were not deleted: database is locked\n" in r.output


def test_ui_retention_note_says_day_for_one(ui_env, monkeypatch):
    monkeypatch.setenv("KUBEDELOS_RETENTION_DAYS", "1")
    _old_runs(3, days_ago=2)
    r = CliRunner().invoke(app, ["ui", "--no-browser"])
    assert "note: deleted 2 runs older than 1 day\n" in r.output


def _data_files(fake_env):
    from kubedelos.store.db import connect

    data, cache = fake_env / "data", fake_env / "cache"
    connect(data / "kubedelos.db").close()
    for name in ("trivy/0.76.1/trivy", "trivy-cache/db/trivy.db", "trivy-layers/0/blob"):
        (cache / name).parent.mkdir(parents=True, exist_ok=True)
        (cache / name).write_bytes(b"x" * 10)
    (cache / "keep.txt").write_text("not ours")  # a cache dir may be shared: only kubedelos's own entries go
    return data, cache


def test_data_reset_lists_what_it_deletes_and_asks(fake_env):
    data, cache = _data_files(fake_env)
    r = CliRunner().invoke(app, ["data", "reset", "--cache"], input="n\n")
    assert r.exit_code == 1, r.output
    assert f"{data / 'kubedelos.db'}" in r.output and "every run, finding and risk acceptance" in r.output
    assert f"{cache / 'trivy-cache'}" in r.output and "Stop every kubedelos ui" in r.output
    assert "nothing was deleted" in r.output
    assert (data / "kubedelos.db").exists() and (cache / "trivy-cache").exists()


def test_data_reset_deletes_the_database_but_keeps_the_cache_by_default(fake_env):
    data, cache = _data_files(fake_env)
    r = CliRunner().invoke(app, ["data", "reset"], input="y\n")
    assert r.exit_code == 0, r.output
    assert not any(data.glob("kubedelos.db*"))
    assert (cache / "trivy-cache").exists() and "trivy-cache" not in r.output


def test_data_reset_with_cache_deletes_only_kubedelos_entries(fake_env):
    data, cache = _data_files(fake_env)
    r = CliRunner().invoke(app, ["data", "reset", "--cache", "--yes"])
    assert r.exit_code == 0, r.output
    assert sorted(p.name for p in cache.iterdir()) == ["keep.txt"]
    assert not (data / "kubedelos.db").exists()
    assert "deleted" in r.output


def test_data_reset_with_nothing_to_delete(fake_env):
    r = CliRunner().invoke(app, ["data", "reset", "--yes"])
    assert r.exit_code == 0 and "nothing to delete" in r.output


def test_data_reset_refuses_while_a_scan_runs(fake_env):
    from kubedelos.store import runlock

    data, _ = _data_files(fake_env)
    with runlock.hold(data):
        r = CliRunner().invoke(app, ["data", "reset", "--yes"])
    assert r.exit_code == 2 and "a scan is running" in r.output
    assert (data / "kubedelos.db").exists()


def test_data_reset_refuses_while_serve_runs(fake_env):
    from kubedelos.store import runlock

    data, _ = _data_files(fake_env)
    with runlock.hold_serve(data):
        r = CliRunner().invoke(app, ["data", "reset", "--yes"])
    assert r.exit_code == 2 and "kubedelos serve is running" in r.output
    assert (data / "kubedelos.db").exists()


def test_data_reset_on_a_clean_machine_creates_nothing(fake_env):
    r = CliRunner().invoke(app, ["data", "reset", "--cache", "--yes"])
    assert r.exit_code == 0 and "nothing to delete" in r.output
    assert not (fake_env / "data").exists()


def test_data_reset_checks_for_a_scan_again_after_the_question(fake_env, monkeypatch):
    from kubedelos import cli

    data, _ = _data_files(fake_env)
    answers = iter([False, True])  # no scan when it lists, one by the time it is confirmed
    monkeypatch.setattr(cli.runlock, "any_live_run", lambda data_dir: next(answers))
    r = CliRunner().invoke(app, ["data", "reset"], input="y\n")
    assert r.exit_code == 2 and "a scan is running" in r.output
    assert (data / "kubedelos.db").exists()
