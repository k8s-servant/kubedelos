from datetime import UTC, datetime

from kubedelos.reports.build import FixLine, ImageFixes, NamespaceLine, NamespaceSummary, OwnerReport
from kubedelos.reports.csvfile import COLUMNS
from kubedelos.reports.recipients import Recipient, RecipientPlan
from kubedelos.reports.render import AdminSummary, Outcome, admin_message, owner_message, owner_text, subject
from kubedelos.store.queries import Run

RUN = Run(
    id=5, number=12, cluster="my-cluster", context="my-cluster", status="ok",
    finished_at=datetime(2026, 12, 7, 7, 3, tzinfo=UTC), pkg_types=None, scope=None, images=3, images_failed=0,
)  # fmt: skip
A = Recipient("a@example.com", "owner", ("web",))


def _report(recipient=A, *, pkg="openssl", namespaces=("web",), accepted=0, no_fix=0, run=RUN):
    image = ImageFixes(
        "registry.example.com/app:1", namespaces, 90, 1, 1,
        (FixLine(pkg, "3.0.1", "3.0.9", "CRITICAL", ("CVE-1", "CVE-2"), True),),
    )  # fmt: skip
    lines = tuple(NamespaceLine(ns, 1, 1, 2, 1) for ns in namespaces)
    return OwnerReport(recipient, run, lines, (image,), 1, 7, 1, no_fix, 2 if no_fix else 0, accepted, True)


def _message(report=None, *, cluster="my-cluster", ui_url=None, csv=(), annotation="example.com/owner"):
    return owner_message(
        report or _report(), cluster=cluster, from_address="kubedelos@example.com", ui_url=ui_url,
        owner_annotation=annotation, csv=csv,
    )  # fmt: skip


def _part(message, content_type):
    return next(p for p in message.walk() if p.get_content_type() == content_type).get_content()


def test_subject_lists_three_namespaces_then_more():
    report = _report(namespaces=("web", "api", "db", "x", "y"))
    assert subject(report, "my-cluster") == "kubedelos: 7 fixable Critical/High in my-cluster (api, db, web and 2 more)"
    assert subject(_report(), "my-cluster") == "kubedelos: 7 fixable Critical/High in my-cluster (web)"


def test_owner_message_has_text_html_and_csv():
    m = _message(csv=[["CRITICAL", "CVE-1"]])
    assert m["To"] == "a@example.com" and m["From"] == "kubedelos@example.com"
    assert m.get_content_type() == "multipart/mixed"
    assert {p.get_content_type() for p in m.walk()} >= {"text/plain", "text/html", "text/csv"}
    attachment = m.get_payload()[-1]
    assert attachment.get_filename() == "kubedelos-my-cluster-2026-12-07.csv"
    body = attachment.get_content().splitlines()
    assert body[0] == ",".join(COLUMNS) and body[1] == "CRITICAL,CVE-1"


def test_html_escapes_package_names():
    html = _part(_message(_report(pkg="<script>")), "text/html")
    assert "&lt;script&gt;" in html and "<script>" not in html


def test_csv_attachment_is_formula_safe():
    m = _message(csv=[["HIGH", "CVE-1", "=cmd"]])
    assert "'=cmd" in m.get_payload()[-1].get_content()


def test_cluster_name_with_newline_stays_one_header_line():
    m = _message(cluster="my\ncluster\r\nBcc: x@example.com")
    assert "\n" not in m["Subject"] and "\r" not in m["Subject"] and m["Bcc"] is None
    assert "my cluster Bcc: x@example.com" in m["Subject"]
    assert m.get_payload()[-1].get_filename().startswith("kubedelos-my_cluster_Bcc_x_example.com-")


def test_links_only_with_ui_url():
    assert "/findings" not in owner_text(_report(), cluster="my-cluster", ui_url=None, owner_annotation="a/owner")
    two = _report(Recipient("a@example.com", "owner", ("web", "my ns")), namespaces=("web", "my ns"))
    text = owner_text(two, cluster="my-cluster", ui_url="https://kubedelos.example.com/", owner_annotation="a/owner")
    base = "https://kubedelos.example.com/findings?run_id=5&severity=CRITICAL&severity=HIGH&has_fix=yes"
    assert f"{base}&namespace=web" in text and f"{base}&namespace=my%20ns" in text
    assert "\nhttps://kubedelos.example.com/findings?run_id=5\n" in text
    one = owner_text(_report(), cluster="my-cluster", ui_url="https://kubedelos.example.com", owner_annotation="a/o")
    assert one.count("https://kubedelos.example.com/findings") == 1


def test_body_copy():
    text = owner_text(_report(accepted=3, no_fix=4), cluster="my-cluster", ui_url=None, owner_annotation="a/o")
    assert "4 Critical/High findings have no fix yet, in 2 images" in text
    assert "3 accepted risks are not listed" in text
    assert "openssl 3.0.1 -> 3.0.9" in text and "CVE-1, CVE-2" in text and "new" in text
    assert "not listed" not in owner_text(_report(), cluster="my-cluster", ui_url=None, owner_annotation="a/o")


def test_footer_says_why():
    text = owner_text(_report(), cluster="my-cluster", ui_url=None, owner_annotation="example.com/owner")
    assert "run #12" in text and "2026-12-07 07:03 UTC" in text
    assert "You get this because you are an owner of namespace web via the annotation example.com/owner" in text
    assert "To stop it, remove the annotation or ask your kubedelos admin." in text
    fb = _report(Recipient("a@example.com", "fallback", ("web",)))
    text = owner_text(fb, cluster="my-cluster", ui_url=None, owner_annotation="example.com/owner")
    assert "You get this because you are the fallback recipient for namespaces with no owner" in text
    assert "via the annotation" not in text


def _summary(dry_run=False):
    return AdminSummary(
        "my-cluster", RUN, (NamespaceSummary("web", "a@example.com", "team-a", 2, 3, 4),),
        RecipientPlan((A,), ("orphan",), (("legacy", "not-an-address"),), (("web", "x@other.example"),)),
        (Outcome("a@example.com", "owner", "sent", None, 7), Outcome("b@example.com", "owner", "skipped", "limit", 2)),
        dry_run,
    )  # fmt: skip


def test_admin_message_dry_run_prefix_and_no_finding_details():
    m = admin_message(_summary(dry_run=True), to="admin@example.com", from_address="kubedelos@example.com")
    assert m["Subject"] == "[dry run] kubedelos: owner report summary for my-cluster"
    assert m["To"] == "admin@example.com"
    text = _part(m, "text/plain")
    assert "Dry run: this is what would have been sent." in text
    assert "orphan" in text and "not-an-address" in text and "x@other.example" in text and "limit" in text
    assert "CVE-" not in text and "openssl" not in text
    plain = admin_message(_summary(), to="admin@example.com", from_address="kubedelos@example.com")
    assert plain["Subject"] == "kubedelos: owner report summary for my-cluster"
    assert "Dry run" not in _part(plain, "text/plain")


def test_singular_counts_read_as_singular():
    report = _report(accepted=1, no_fix=1)
    text = owner_text(
        OwnerReport(A, RUN, report.lines, report.images, 1, 7, 1, 1, 1, 1, True),
        cluster="my-cluster", ui_url=None, owner_annotation="a/o",
    )  # fmt: skip
    assert "1 Critical/High findings have no fix yet, in 1 image\n" in text
    assert "1 accepted risk is not listed" in text
    html = _part(_message(OwnerReport(A, RUN, report.lines, report.images, 1, 7, 1, 1, 1, 1, True)), "text/html")
    assert "in 1 image<" in html and "1 accepted risk is not listed" in html


def test_fix_lines_follow_each_other_and_text_is_not_escaped():
    two = FixLine("zlib<1>", "1.2", "1.3", "HIGH", ("CVE-3",), False)
    image = _report().images[0]
    image = ImageFixes(image.ref, image.namespaces, image.score, image.critical, image.high, (*image.fixes, two))
    report = _report()
    report = OwnerReport(A, RUN, report.lines, (image,), 1, 7, 1, 0, 0, 0, True)
    text = owner_text(report, cluster="my-cluster", ui_url=None, owner_annotation="a/o")
    assert "CVE-1, CVE-2 [new]\n- zlib<1> 1.2 -> 1.3: CVE-3\n" in text
