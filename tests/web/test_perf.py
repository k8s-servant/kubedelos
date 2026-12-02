"""The UI's performance rule: indexed query plans, and every page under 300 ms on a 100,000-finding database.

The plan test runs by default on a small seed: ``EXPLAIN QUERY PLAN`` does not need the large data to show a full table
scan. The timing tests are marked ``perf`` (deselected by default) because they seed runs of 100,000 findings. The page
test seeds attack-surface facts and threat feeds the size of the real ones, so every page is timed with the risk score.
"""

import re
import statistics
import time
from datetime import date

import pytest
from fastapi.testclient import TestClient

from kubedelos.mcp_server import tools
from kubedelos.reports import build
from kubedelos.reports.recipients import Recipient
from kubedelos.store import diff, queries, workloads
from kubedelos.store.db import connect
from kubedelos.web.app import create_app
from tests.mcp_server.conftest import make_facts
from tests.web.conftest import BASE_URL, PORT, TOKEN
from tests.web.seed import CONTEXT, seed_acceptances, seed_intel, seed_large

BUDGET = 0.3
SORTS = ("severity", "cve", "package", "image", "namespace", "fixed", "risk")
# A full pass over a big table, also through a covering index. The queries alias these tables as f, r, w and ti.
FULL_SCAN = re.compile(r"^SCAN (finding|image_result|workload|scan_run|threat_intel|f|r|w|ti)\b")
REACHED = re.compile(r"^SEARCH (finding|f) ")
KEYED = re.compile(r"\(image_result_id=")
TODAY = date(2026, 12, 7)
PRIOR_RUNS = 4  # earlier runs that share the CVEs, so a lookup that reads every run's rows shows in the plan


def _seed_facts(conn) -> None:
    """v1 facts on every workload row, so the MCP timings include parsing them."""
    with conn:
        conn.execute("UPDATE workload SET facts = ?", (make_facts(level="external").model_dump_json(),))


def _plans(conn, call) -> list[str]:
    """The ``EXPLAIN QUERY PLAN`` detail lines of every statement ``call`` runs on ``conn``."""
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        call()
    finally:
        conn.set_trace_callback(None)
    return [row[3] for sql in statements for row in conn.execute(f"EXPLAIN QUERY PLAN {sql}")]


def test_query_plans_use_indexes(tmp_path):
    conn = connect(tmp_path / "small.db")
    for _ in range(PRIOR_RUNS):
        seed_large(conn, images=40, findings=2000, namespaces=5)
    run_id = seed_large(conn, images=40, findings=2000, namespaces=5)
    seed_acceptances(conn)
    with conn:  # feed rows for some of the run's CVEs, so the scored lists join threat_intel for real
        conn.execute(
            "INSERT INTO threat_intel (vuln_id, kev, epss) SELECT f.vuln_id, MAX(f.id % 2), 0.6"
            " FROM image_result r JOIN finding f ON f.image_result_id = r.id WHERE r.run_id = ? AND f.id % 3 = 0"
            " GROUP BY f.vuln_id",
            (run_id,),
        )
    run = queries.newest_run(conn, CONTEXT, cluster_scope=True)
    ref, vuln_id = conn.execute(
        "SELECT r.ref, f.vuln_id FROM image_result r JOIN finding f ON f.image_result_id = r.id WHERE r.run_id = ?",
        (run_id,),
    ).fetchone()
    calls = {
        "newest_run": lambda: queries.newest_run(conn, CONTEXT, cluster_scope=True),
        "previous_comparable": lambda: queries.previous_comparable(conn, run),
        "kpis": lambda: queries.kpis(conn, run_id),
        "fix_by_fix": lambda: queries.fix_by_fix(conn, run_id),
        "fix_by_image": lambda: queries.fix_by_image(conn, run_id),
        "fix_by_fix scored": lambda: queries.fix_by_fix(conn, run_id, scored=True),
        "fix_by_image scored": lambda: queries.fix_by_image(conn, run_id, scored=True),
        "worst_images": lambda: queries.worst_images(conn, run_id),
        "findings_page": lambda: queries.findings_page(conn, run_id, queries.FindingFilter(), 2, per_page=10),
        "findings_page risk": lambda: queries.findings_page(
            conn, run_id, queries.FindingFilter(sort="risk", scored=True), 2, per_page=10
        ),
        "findings_page scored": lambda: queries.findings_page(
            conn, run_id, queries.FindingFilter(scored=True), 2, per_page=10
        ),
        "findings_page accepted": lambda: queries.findings_page(
            conn, run_id, queries.FindingFilter(accepted="only"), 1
        ),
        "findings_page q": lambda: queries.findings_page(conn, run_id, queries.FindingFilter(q="lib"), 1),
        "failed_images": lambda: queries.failed_images(conn, run_id),
        "failure_kinds": lambda: queries.failure_kinds(conn, run_id),
        "scan_times": lambda: queries.scan_times(conn, run_id),
        "run_failures kind": lambda: queries.run_failures(conn, run_id, limit=100, kind="timeout"),
        "run_namespaces": lambda: queries.run_namespaces(conn, run_id),
        "namespace_counts": lambda: queries.namespace_counts(conn, run_id),
        "compare": lambda: diff.compare(conn, run_id - 1, run_id),
        "result_runs": lambda: queries.result_runs(conn, CONTEXT),
        "context_cluster": lambda: queries.context_cluster(conn, CONTEXT),
        "workloads": lambda: workloads.workloads(conn, run_id, namespace="ns-01", name="app1"),
        "workloads cve": lambda: workloads.workloads(conn, run_id, vuln_id=vuln_id),
        "cve_packages": lambda: workloads.cve_packages(conn, run_id, vuln_id),
        "cve_images": lambda: workloads.cve_images(conn, run_id, vuln_id),
        "top_findings": lambda: workloads.top_findings(conn, run_id, ref),
        "findings_export": lambda: queries.findings_export(conn, run_id, queries.FindingFilter()).fetchmany(10),
        "findings_export scored": lambda: queries.findings_export(
            conn, run_id, queries.FindingFilter(scored=True)
        ).fetchmany(10),
        "newest_sweep_run": lambda: queries.newest_sweep_run(conn, CONTEXT),
        "owner_report": lambda: build.owner_report(
            conn, run, Recipient("a@example.com", "owner", ("ns-01", "ns-02")), today=TODAY, baseline_run_id=run_id - 1
        ),
        "owner csv_rows": lambda: list(build.csv_rows(conn, run_id, ["ns-01"], today=TODAY)),
        "admin_namespaces": lambda: build.admin_namespaces(conn, run_id),
    }
    offenders = {}
    for name, call in calls.items():
        plan = _plans(conn, call)
        assert plan, name
        bad = [line for line in plan if FULL_SCAN.match(line)]
        # Findings are found through the run's image rows only: a CVE or severity index would read the matching rows of
        # every run kept, so the page would slow down as history grows.
        bad += [line for line in plan if REACHED.match(line) and not KEYED.search(line)]
        if bad:
            offenders[name] = bad
    conn.close()
    assert not offenders


def _median(client: TestClient, path: str) -> float:
    times = []
    for _ in range(3):
        start = time.perf_counter()
        response = client.get(path)
        times.append(time.perf_counter() - start)
        assert response.status_code == 200, path
    return statistics.median(times)


@pytest.mark.perf
def test_pages_under_300ms(settings):
    conn = connect(settings.db_path)
    for _ in range(PRIOR_RUNS):  # earlier comparable runs: the dashboard computes deltas and history is not free
        seed_large(conn, facts=True)
    run_id = seed_large(conn, facts=True)
    seed_acceptances(conn)
    seed_intel(conn)
    with conn:  # every image timed, so the times page sorts the whole run
        conn.execute("UPDATE image_result SET duration_s = id % 900 + 0.5")

    def pages_of(f: queries.FindingFilter) -> int:
        _, total, _ = queries.findings_page(conn, run_id, f, 1)
        return -(-total // 100)

    last = pages_of(queries.FindingFilter())
    middle = (last + 1) // 2
    by_q = (pages_of(queries.FindingFilter(q="lib")) + 1) // 2
    by_namespace = (pages_of(queries.FindingFilter(namespace="ns-07")) + 1) // 2
    conn.close()
    pages = ["/", "/?by=image", "/findings", "/findings?q=lib&sort=package", f"/findings?page={last}"]
    pages += [f"/findings?q=lib&page={by_q}", f"/findings?q=lib&sort=risk&dir=asc&page={by_q}"]
    pages += [
        f"/findings?namespace=ns-07&page={by_namespace}",
        f"/findings?namespace=ns-07&sort=risk&page={by_namespace}",
    ]
    pages += [f"/findings?sort={s}&dir={d}&page={middle}" for s in SORTS for d in ("asc", "desc")]
    pages += ["/namespaces", "/namespaces?sort=namespace&q=ns-1&has=HIGH"]
    pages += ["/report", "/reports", "/settings", f"/scans/{run_id}/times"]
    pages += ["/diff", f"/diff?from={run_id - PRIOR_RUNS}&to={run_id}"]
    pages += ["/accepted", "/findings?accepted=only", f"/findings?accepted=all&sort=cve&page={middle}"]
    app = create_app(
        settings,
        context=CONTEXT,
        token=TOKEN,
        port=PORT,
        list_contexts=lambda: [CONTEXT],
        cluster_keys=lambda: {CONTEXT: CONTEXT},
    )
    with TestClient(app, base_url=BASE_URL) as client:
        assert client.get(f"/?token={TOKEN}", follow_redirects=False).status_code == 303
        for path in pages:
            client.get(path)  # warm the page cache and the templates
        timings = {path: _median(client, path) for path in pages}
        page = client.get(f"/findings?sort=risk&page={middle}").text
        assert "risk-cell" in page and "risk-note" not in page  # the score is shown, with facts and feeds both
    report = ", ".join(f"{path} {seconds * 1000:.0f} ms" for path, seconds in timings.items())
    print(report)  # with -s, the times behind a passing run
    assert all(seconds < BUDGET for seconds in timings.values()), report


@pytest.mark.perf
def test_mcp_cve_lookup_under_300ms(tmp_path):
    """``find_vulnerability`` for a CVE that every scanned image has."""
    conn = connect(tmp_path / "large.db")
    for _ in range(PRIOR_RUNS):
        seed_large(conn)
    run_id = seed_large(conn)
    vuln_id = "CVE-2099-0001"
    with conn:  # a base-image CVE: every image that was scanned has it
        conn.execute(
            "INSERT INTO finding (image_result_id, vuln_id, pkg_name, installed_version, fixed_version, severity)"
            " SELECT id, ?, 'libc', '1.0', '1.1', 'HIGH' FROM image_result WHERE run_id = ? AND status = 'ok'",
            (vuln_id, run_id),
        )
    _seed_facts(conn)
    db = tools.Db(tmp_path / "large.db", CONTEXT)
    timings = []
    for _ in range(3):
        start = time.perf_counter()
        result = tools.find_vulnerability(conn, db, tools._now(), vuln_id, limit=100)
        timings.append(time.perf_counter() - start)
    conn.close()
    assert result["total"] > 100, result["total"]
    assert result["workloads"][0]["facts"] is not None
    assert statistics.median(timings) < BUDGET, timings


@pytest.mark.perf
def test_mcp_attack_surface_under_300ms(tmp_path):
    """``attack_surface`` with no filters loads every workload row of the run with its counts."""
    conn = connect(tmp_path / "large.db")
    for _ in range(PRIOR_RUNS):
        seed_large(conn)
    seed_large(conn)
    _seed_facts(conn)
    db = tools.Db(tmp_path / "large.db", CONTEXT)
    timings = []
    for _ in range(3):
        start = time.perf_counter()
        result = tools.attack_surface(conn, db, tools._now(), limit=100)
        timings.append(time.perf_counter() - start)
    conn.close()
    assert result["total"] > 0, result["total"]
    assert result["items"][0]["facts"] is not None
    assert statistics.median(timings) < BUDGET, timings
