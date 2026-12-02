"""Fixtures and the seeding helper the owner-report tests share: a migrated database and runs with owned workloads."""

from dataclasses import dataclass, field

import pytest

from kubedelos.models import Finding, ImageRef, ImageResult, InventoryItem, Severity, Workload
from kubedelos.store.db import connect
from kubedelos.store.repo import Repo


@dataclass
class SeedImage:
    """One image: ``namespaces`` maps namespace to its owner annotation value (None for no annotation); each
    ``findings`` entry is (vuln, severity, pkg, installed, fixed)."""

    ref: str
    namespaces: dict[str, str | None]
    findings: list[tuple[str, str, str, str, str | None]] = field(default_factory=list)


@pytest.fixture
def conn(tmp_path):
    connection = connect(tmp_path / "k.db")
    yield connection
    connection.close()


@pytest.fixture
def repo(conn):
    return Repo(conn)


def seed_run(repo, *, cluster="my-cluster", trigger="schedule", status="ok", images: list[SeedImage]) -> int:
    run_id = repo.start_run(cluster, cluster, trigger, "0.76.1", scan_level="library,os")
    for index, seed in enumerate(images):
        image = ImageRef(ref=seed.ref, repo=seed.ref.rsplit(":", 1)[0], tag="1", digest=f"sha256:{index:064x}")
        workloads = [
            Workload(namespace=namespace, kind="Deployment", name=f"app-{index}", container="c", owner=owner)
            for namespace, owner in seed.namespaces.items()
        ]
        findings = [
            Finding(
                vuln_id=vuln, pkg_name=pkg, installed_version=installed, fixed_version=fixed,
                severity=Severity(severity), target="os", pkg_type="deb",
            )
            for vuln, severity, pkg, installed, fixed in seed.findings
        ]  # fmt: skip
        item = InventoryItem(image=image, platform="linux/amd64", workloads=workloads)
        repo.add_result(run_id, item, ImageResult(image=image, platform="linux/amd64", status="ok", findings=findings))
    repo.finish_run(run_id, status)
    return run_id
