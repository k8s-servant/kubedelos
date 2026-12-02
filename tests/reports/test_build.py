from datetime import UTC, date, datetime, timedelta

from kubedelos.reports.build import (
    IMAGE_CAP,
    FixLine,
    NamespaceLine,
    NamespaceSummary,
    admin_namespaces,
    csv_rows,
    owner_report,
)
from kubedelos.reports.csvfile import COLUMNS
from kubedelos.reports.recipients import Recipient
from kubedelos.store import accepted
from kubedelos.store.queries import get_run
from tests.reports.conftest import SeedImage, seed_run

TODAY = date(2026, 12, 7)
NOW = datetime(2026, 12, 7, 7, tzinfo=UTC)
A = Recipient("a@example.com", "owner", ("web",))
B = Recipient("b@example.com", "owner", ("api",))


def _report(conn, run_id, recipient=A, *, baseline=None, **kw):
    run = get_run(conn, "my-cluster", run_id)
    return owner_report(conn, run, recipient, today=TODAY, baseline_run_id=baseline, **kw)


def _accept(conn, vuln_id, **narrow):
    accepted.add(
        conn, vuln_id=vuln_id, reason="not reachable", owner="me", expires=TODAY + timedelta(days=30),
        cluster="my-cluster", context=None, now=NOW, **narrow,
    )  # fmt: skip


def test_image_cap_is_fifty():
    assert IMAGE_CAP == 50


def test_owner_report_counts_only_the_recipients_namespaces(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com"}, [
                ("CVE-1", "CRITICAL", "openssl", "3.0.1", "1.1"),
                ("CVE-2", "HIGH", "zlib", "1.2", None),
                ("CVE-9", "MEDIUM", "curl", "8.0", "8.1"),  # below High: never in a report
            ]),
            SeedImage("b", {"api": "b@example.com"}, [("CVE-3", "CRITICAL", "openssl", "3.0.1", "3.0.9")]),
        ],
    )  # fmt: skip
    r = _report(conn, run_id)
    assert (r.fixable, r.no_fix, r.no_fix_images, r.images_total, r.accepted) == (1, 1, 1, 1, 0)
    assert [i.ref for i in r.images] == ["a"] and r.images[0].namespaces == ("web",)
    assert (r.images[0].critical, r.images[0].high) == (1, 1)
    assert r.lines == (NamespaceLine("web", critical=1, high=1, fixable=1, new=0),)
    assert r.recipient == A and r.run.id == run_id


def test_shared_image_lists_only_the_recipients_namespace(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage(
                "a", {"web": "a@example.com", "api": "b@example.com"}, [("CVE-1", "HIGH", "openssl", "3.0.1", "3.0.9")]
            )
        ],
    )
    assert _report(conn, run_id).images[0].namespaces == ("web",)
    assert _report(conn, run_id, B).images[0].namespaces == ("api",)


def test_accepted_for_my_namespaces_is_left_out_even_if_not_for_others(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage(
                "a", {"web": "a@example.com", "api": "b@example.com"}, [("CVE-1", "HIGH", "openssl", "3.0.1", "3.0.9")]
            )
        ],
    )
    _accept(conn, "CVE-1", namespace="web")
    a_report, b_report = _report(conn, run_id), _report(conn, run_id, B)
    assert a_report.accepted == 1 and a_report.fixable == 0 and a_report.images == ()
    assert a_report.lines == (NamespaceLine("web", 0, 0, 0, 0),)
    assert b_report.accepted == 0 and b_report.fixable == 1


def test_fix_line_groups_cves_of_one_package_upgrade(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com"}, [
                ("CVE-2", "HIGH", "openssl", "3.0.1", "3.0.9"),
                ("CVE-1", "CRITICAL", "openssl", "3.0.1", "3.0.9"),
                ("CVE-5", "HIGH", "bash", "5.1", "5.2"),
                ("CVE-6", "HIGH", "zlib", "1.2", "1.3"),
            ]),
        ],
    )  # fmt: skip
    fixes = _report(conn, run_id).images[0].fixes
    assert fixes == (
        FixLine("openssl", "3.0.1", "3.0.9", "CRITICAL", ("CVE-1", "CVE-2"), False),
        FixLine("bash", "5.1", "5.2", "HIGH", ("CVE-5",), False),
        FixLine("zlib", "1.2", "1.3", "HIGH", ("CVE-6",), False),
    )


def test_new_against_baseline(conn, repo):
    old = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com"}, [("CVE-1", "CRITICAL", "openssl", "3.0.1", "3.0.9")]),
            SeedImage("c", {"api": "b@example.com"}, [("CVE-4", "HIGH", "curl", "8.0", "8.1")]),  # not a's namespace
        ],
    )
    now = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com"}, [
                ("CVE-1", "CRITICAL", "openssl", "3.0.1", "3.0.9"),
                ("CVE-4", "HIGH", "curl", "8.0", "8.1"),
                ("CVE-7", "HIGH", "zlib", "1.2", None),  # new but no fix: not counted as new
            ]),
        ],
    )  # fmt: skip
    r = _report(conn, now, baseline=old)
    assert r.has_baseline and r.new == 1
    assert [(f.pkg_name, f.new) for f in r.images[0].fixes] == [("openssl", False), ("curl", True)]
    assert r.lines[0].new == 1


def test_no_baseline_marks_nothing_new(conn, repo):
    run_id = seed_run(
        repo, images=[SeedImage("a", {"web": "a@example.com"}, [("CVE-1", "HIGH", "openssl", "3.0.1", "3.0.9")])]
    )
    r = _report(conn, run_id)
    assert r.new == 0 and not r.has_baseline and not r.images[0].fixes[0].new


def test_images_in_risk_order_capped_but_counted(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("c", {"web": "a@example.com"}, [("CVE-1", "HIGH", "openssl", "3.0.1", "3.0.9")]),
            SeedImage("a", {"web": "a@example.com"}, [("CVE-2", "HIGH", "openssl", "3.0.1", "3.0.9")]),
            SeedImage("b", {"web": "a@example.com"}, [("CVE-3", "CRITICAL", "openssl", "3.0.1", "3.0.9")]),
            SeedImage("d", {"web": "a@example.com"}, [("CVE-4", "HIGH", "zlib", "1.2", None)]),  # nothing fixable
        ],
    )
    r = _report(conn, run_id, cap=2)
    assert [i.ref for i in r.images] == ["b", "a"] and r.images_total == 3 and r.fixable == 3
    assert r.images[0].score > r.images[1].score
    assert (r.no_fix, r.no_fix_images) == (1, 1)


def test_csv_rows_cut_namespaces_and_mark_acceptance(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com", "db": "a@example.com", "api": "b@example.com"}, [
                ("CVE-1", "CRITICAL", "=openssl", "3.0.1", "3.0.9"),
                ("CVE-2", "HIGH", "zlib", "1.2", None),
                ("CVE-9", "LOW", "curl", "8.0", "8.1"),
            ]),
            SeedImage("b", {"api": "b@example.com"}, [("CVE-3", "CRITICAL", "openssl", "3.0.1", "3.0.9")]),
        ],
    )  # fmt: skip
    _accept(conn, "CVE-2", namespace="web")
    _accept(conn, "CVE-2", namespace="db")
    rows = [dict(zip(COLUMNS, row, strict=True)) for row in csv_rows(conn, run_id, ["db", "web"], today=TODAY)]
    assert [(r["cve"], r["image"], r["namespaces"], r["accepted"]) for r in rows] == [
        ("CVE-1", "a", "db; web", "no"),
        ("CVE-2", "a", "db; web", "yes"),  # accepted for both of the recipient's namespaces, not for api
    ]
    first = rows[0]
    assert (first["severity"], first["package"], first["installed"], first["fixed_in"]) == (
        "CRITICAL", "=openssl", "3.0.1", "3.0.9",
    )  # fmt: skip
    assert isinstance(first["risk"], int)
    assert rows[1]["fixed_in"] == ""


def test_admin_namespaces_raw_counts(conn, repo):
    run_id = seed_run(
        repo,
        images=[
            SeedImage("a", {"web": "a@example.com", "api": None}, [
                ("CVE-1", "CRITICAL", "openssl", "3.0.1", "3.0.9"),
                ("CVE-2", "HIGH", "zlib", "1.2", None),
                ("CVE-9", "MEDIUM", "curl", "8.0", "8.1"),
            ]),
            SeedImage("b", {"quiet": "q@example.com"}, []),
        ],
    )  # fmt: skip
    _accept(conn, "CVE-1")  # acceptance never changes a count
    assert admin_namespaces(conn, run_id) == [
        NamespaceSummary("api", None, None, critical=1, high=1, fixable=1),
        NamespaceSummary("quiet", "q@example.com", None, critical=0, high=0, fixable=0),
        NamespaceSummary("web", "a@example.com", None, critical=1, high=1, fixable=1),
    ]
