import email
from datetime import UTC, datetime
from email.policy import default as default_policy

import pytest
from fastapi.testclient import TestClient

from kubedelos.config import Settings
from kubedelos.models import Finding, ImageRef, ImageResult, InventoryItem, Severity, Workload
from kubedelos.store import reportlog
from tests.web.conftest import SERVE_HOST, build_serve_app

PASSWORD = "smtp-secret-for-tests"


@pytest.fixture
def settings(tmp_path):
    return Settings(
        data_dir=tmp_path / "data", smtp_host="smtp.example.com", smtp_from_address="reports@example.com",
        smtp_password=PASSWORD, ui_url="https://kubedelos.example.com",
    )  # fmt: skip


def _image(seed, run_id, ref, namespaces, findings):
    image = ImageRef(ref=ref, repo=ref.rsplit(":", 1)[0], tag="1", digest=None)
    workloads = [Workload(namespace=ns, kind="Deployment", name="w", container="c", owner=o) for ns, o in namespaces]
    vulns = [
        Finding(
            vuln_id=v, pkg_name=pkg, installed_version="1", fixed_version=fixed, severity=Severity(s), target="t",
            pkg_type="os",
        )
        for v, s, pkg, fixed in findings
    ]  # fmt: skip
    item = InventoryItem(image=image, platform="linux/amd64", workloads=workloads)
    seed.repo.add_result(run_id, item, ImageResult(image=image, platform="linux/amd64", status="ok", findings=vulns))


def _run(seed, trigger="schedule"):
    run_id = seed.repo.start_run(
        seed.context, seed.context, trigger, "0.76.1", scan_level="library,os", scope=Settings().scope
    )
    _image(
        seed, run_id, "reg.example.com/a:1", [("web", "Alice@Example.com"), ("tools", "not an address")],
        [("CVE-1", "CRITICAL", "openssl", "2")],
    )  # fmt: skip
    _image(seed, run_id, "reg.example.com/b:1", [("api", "b@example.com")], [("CVE-2", "HIGH", "zlib", None)])
    _image(seed, run_id, "reg.example.com/c:1", [("lost", None)], [("CVE-3", "HIGH", "curl", "3")])
    seed.repo.finish_run(run_id, "ok")
    return run_id


def test_owner_preview_lists_emails_and_unowned(client, seed):
    _run(seed)
    page = client.get("/reports/owners").text
    assert "alice@example.com" in page and "b@example.com" in page
    assert "lost" in page  # unowned namespace
    assert "not an address" in page  # unusable owner value
    assert "/reports/owners/email?" in page


def test_preview_shows_skip_reason(client, seed):
    _run(seed)
    assert "nothing fixable" in client.get("/reports/owners").text


def test_email_page_shows_text_body(client, seed):
    run_id = _run(seed)
    page = client.get("/reports/owners/email", params={"run_id": run_id, "to": "Alice@example.com"})
    assert page.status_code == 200
    assert "kubedelos: 1 fixable Critical/High in my-cluster (web)" in page.text
    assert "<pre" in page.text and "openssl" in page.text
    assert "/reports/owners/email.eml?" in page.text


def test_eml_download_is_an_attachment_with_csv(client, seed):
    run_id = _run(seed)
    response = client.get("/reports/owners/email.eml", params={"run_id": run_id, "to": "alice@example.com"})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("message/rfc822")
    assert response.headers["content-disposition"] == 'attachment; filename="kubedelos-my-cluster-alice.eml"'
    message = email.message_from_bytes(response.content, policy=default_policy)
    assert message["To"] == "alice@example.com" and message["From"] == "reports@example.com"
    kinds = [part.get_content_type() for part in message.walk()]
    assert "text/html" in kinds and "text/csv" in kinds
    assert PASSWORD not in response.text


@pytest.mark.parametrize("to", ["nobody@example.com", "bad", "a b@example.com", ""])
def test_unknown_recipient_is_404(client, seed, to):
    run_id = _run(seed)
    for path in ("/reports/owners/email", "/reports/owners/email.eml"):
        assert client.get(path, params={"run_id": run_id, "to": to}).status_code == 404


def test_serve_preview_shows_recent_rounds_and_mode(seed, worker, sweeper):
    _run(seed)
    now = datetime(2026, 12, 7, 7, 0, tzinfo=UTC)
    reportlog.start_round(seed.repo._conn, reportlog.fire_key(now), "dry-run", None, now)
    app = build_serve_app(seed, worker, sweeper, reports_mode="dry-run", smtp_host="smtp.example.com")
    with TestClient(app, base_url=f"http://{SERVE_HOST}") as serve_client:
        page = serve_client.get("/reports/owners").text
    assert "dry-run" in page and "2026-12-07" in page
    assert "Failed</th>" in page and "<td>dry run</td>" in page


def test_ui_preview_says_only_serve_sends(client, seed):
    _run(seed)
    page = client.get("/reports/owners").text
    assert "kubedelos serve" in page and "Recent rounds" not in page


def test_ui_preview_works_without_a_sweep_run(client, seed):
    _run(seed, trigger="ui")
    page = client.get("/reports/owners")
    assert page.status_code == 200 and "alice@example.com" in page.text


def test_preview_without_any_run_says_so(client):
    assert client.get("/reports/owners").status_code == 200


def test_another_clusters_run_is_404(client, seed):
    other = seed.repo.start_run("other", "other", "schedule", "0.76.1", scan_level="library,os", scope=Settings().scope)
    seed.repo.finish_run(other, "ok")
    assert client.get("/reports/owners", params={"run_id": other}).status_code == 404


def test_preview_never_shows_the_smtp_password(client, seed):
    run_id = _run(seed)
    for path in ("/reports/owners", "/reports/owners/email"):
        assert PASSWORD not in client.get(path, params={"run_id": run_id, "to": "alice@example.com"}).text


def test_reports_page_links_owner_emails(client, seed):
    _run(seed)
    assert "/reports/owners" in client.get("/reports").text


def test_serve_preview_says_the_next_round_is_a_dry_run(seed, worker, sweeper):
    _run(seed)
    app = build_serve_app(seed, worker, sweeper, reports_mode="send", smtp_host="smtp.example.com",
                          smtp_from_address="reports@example.com")  # fmt: skip
    with TestClient(app, base_url=f"http://{SERVE_HOST}") as serve_client:
        assert "Next round: <strong>dry run</strong>" in serve_client.get("/reports/owners").text
        conn = seed.repo._conn
        now = datetime(2026, 12, 7, 7, 0, tzinfo=UTC)
        key = reportlog.fire_key(now)
        reportlog.start_round(conn, key, "dry-run", 1, now)
        reportlog.finish_round(conn, key, now)
        assert "Next round" not in serve_client.get("/reports/owners").text
