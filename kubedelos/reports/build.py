"""What one owner's email holds: the Critical/High findings of the images that run in the recipient's namespaces.

Everything is cut to the recipient. A unit (ref, CVE, package, installed version) counts when its image runs in one of
their namespaces; acceptance is judged against their namespaces only (``SCOPED_ACCEPTED_CTES``), and every namespace
list names only theirs, so no email tells one owner about another's namespace. Accepted units are left out of the
lists and counted once. A unit is "new" when the recipient's baseline run (their previous report's run) did not have
it in their namespaces; with no baseline nothing is new.

``owner_report`` reads the recipient's units of the run once, in one statement keyed by the run's image rows and
``idx_finding_unit`` like the fix lists, and builds every part of the email from that one read, so the parts always
agree. ``csv_rows`` is the attachment and ``admin_namespaces`` the admin summary's raw counts.
"""

import json
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date

from kubedelos.reports.recipients import Recipient
from kubedelos.store.accepted import SCOPED_ACCEPTED_CTES
from kubedelos.store.queries import (
    _FIX_UNITS_SQL,
    _FIX_UNITS_TEMPLATE,
    _IS_ACCEPTED_SQL,
    _WP_CTE,
    SEVERITIES,
    Run,
    _scored,
)

IMAGE_CAP = 50


@dataclass(frozen=True)
class FixLine:
    """One package upgrade in one image: every unit it fixes, its highest severity, and whether any of them is new."""

    pkg_name: str | None
    installed_version: str | None
    fixed_version: str
    severity: str
    vuln_ids: tuple[str, ...]  # the CVEs it fixes, highest severity first
    new: bool


@dataclass(frozen=True)
class ImageFixes:
    ref: str
    namespaces: tuple[str, ...]  # the recipient's namespaces it runs in
    score: int  # its riskiest listed unit's score, as ``fix_by_image(scored=True)`` computes it
    critical: int
    high: int
    fixes: tuple[FixLine, ...]


@dataclass(frozen=True)
class NamespaceLine:
    namespace: str
    critical: int
    high: int
    fixable: int
    new: int  # new fixable units


@dataclass(frozen=True)
class OwnerReport:
    """The counts leave accepted units out (``accepted`` counts them); ``images`` is capped, ``images_total`` is not."""

    recipient: Recipient
    run: Run
    lines: tuple[NamespaceLine, ...]
    images: tuple[ImageFixes, ...]
    images_total: int
    fixable: int
    new: int
    no_fix: int
    no_fix_images: int
    accepted: int
    has_baseline: bool


@dataclass(frozen=True)
class NamespaceSummary:
    namespace: str
    owner: str | None
    team: str | None
    critical: int
    high: int
    fixable: int


# The images of run ``{run}`` that run in the recipient's namespaces (``:nss``, a JSON array), with each of those
# namespaces once, reached through the run's image rows.
_MINE_SQL = """
SELECT DISTINCT r.ref, w.namespace FROM image_result r JOIN workload w ON w.image_result_id = r.id
WHERE r.run_id = {run} AND w.namespace IN (SELECT value FROM json_each(:nss))
"""


def _units_of_mine(columns: str = "") -> str:
    """The Critical/High units of the images in ``mine`` (``_FIX_UNITS_TEMPLATE`` narrowed to them), scored."""
    return _scored(
        _FIX_UNITS_TEMPLATE.format(
            columns=columns,
            source="image_result r CROSS JOIN finding f ON f.image_result_id = r.id"
            " AND r.ref IN (SELECT ref FROM mine)",
        )
    )


# The recipient's units, each with its score, whether it is accepted for the recipient, and whether it is new against
# the baseline run ``:base`` (NULL: no baseline, nothing new). The baseline's units are its Critical/High units in the
# recipient's namespaces, whatever their acceptance: what that run held for them.
_OWNER_UNITS_SQL = f"""
WITH mine AS MATERIALIZED ({_MINE_SQL.format(run=":run")}),
{_WP_CTE},
every AS MATERIALIZED ({_units_of_mine()}),
base_mine AS MATERIALIZED ({_MINE_SQL.format(run=":base")}),
base AS MATERIALIZED (
  SELECT DISTINCT r.ref, f.vuln_id, f.pkg_name, f.installed_version
  FROM image_result r CROSS JOIN finding f ON f.image_result_id = r.id AND r.ref IN (SELECT ref FROM base_mine)
  WHERE r.run_id = :base AND f.severity IN ('CRITICAL', 'HIGH')),
{SCOPED_ACCEPTED_CTES}
SELECT x.ref, x.vuln_id, x.pkg_name, x.installed_version, x.fixed_version, x.sev_rank, x.score,
       {_IS_ACCEPTED_SQL.format(u="x")} AS accepted,
       :base IS NOT NULL AND NOT EXISTS (SELECT 1 FROM base b WHERE b.ref = x.ref AND b.vuln_id = x.vuln_id
         AND b.pkg_name IS x.pkg_name AND b.installed_version IS x.installed_version) AS new
FROM every x
"""  # noqa: S608 - only module constants are interpolated

# The CSV's rows: the recipient's units with their text columns, the recipient's namespaces of each image as a sorted
# JSON array, and whether the unit is accepted for the recipient. The findings page's default order.
_CSV_SQL = f"""
WITH mine AS MATERIALIZED ({_MINE_SQL.format(run=":run")}),
{_WP_CTE},
every AS MATERIALIZED ({
    _units_of_mine(",\n       MAX(f.pkg_class) AS pkg_class, MAX(f.title) AS title, MAX(f.primary_url) AS primary_url")
}),
nsl AS (SELECT ref, json_group_array(namespace) AS namespaces
        FROM (SELECT ref, namespace FROM mine ORDER BY ref, namespace) GROUP BY ref),
{SCOPED_ACCEPTED_CTES}
SELECT x.*, nsl.namespaces, {_IS_ACCEPTED_SQL.format(u="x")} AS accepted
FROM every x JOIN nsl ON nsl.ref = x.ref
ORDER BY x.sev_rank DESC, x.vuln_id, x.ref, x.pkg_name, x.installed_version
"""  # noqa: S608 - only module constants are interpolated

# Each namespace of the run with its owner and team and its Critical/High units, fixable ones apart. A namespace counts
# a unit when the unit's image runs in it, as the namespaces page counts; acceptance changes no count.
_ADMIN_SQL = f"""
WITH units AS MATERIALIZED ({_FIX_UNITS_SQL}),
ns AS MATERIALIZED (
  SELECT r.ref, w.namespace, MAX(w.owner) AS owner, MAX(w.team) AS team
  FROM image_result r JOIN workload w ON w.image_result_id = r.id
  WHERE r.run_id = :run GROUP BY r.ref, w.namespace)
SELECT ns.namespace, MAX(ns.owner) AS owner, MAX(ns.team) AS team,
       COUNT(CASE WHEN u.sev_rank = 4 THEN 1 END) AS critical, COUNT(CASE WHEN u.sev_rank = 3 THEN 1 END) AS high,
       COUNT(CASE WHEN u.fixed_version <> '' THEN 1 END) AS fixable
FROM ns LEFT JOIN units u ON u.ref = ns.ref
GROUP BY ns.namespace ORDER BY ns.namespace
"""  # noqa: S608 - only module constants are interpolated


def _severity(rank: int) -> str:
    return SEVERITIES[4 - rank]


def _fix_lines(units: list[sqlite3.Row]) -> tuple[FixLine, ...]:
    """The fixable ``units`` of one image grouped by upgrade, highest severity first, then by package."""
    groups: dict[tuple, list[sqlite3.Row]] = {}
    for u in units:
        groups.setdefault((u["pkg_name"], u["installed_version"], u["fixed_version"]), []).append(u)
    lines = []
    for (pkg, installed, fixed), members in groups.items():
        members.sort(key=lambda u: (-u["sev_rank"], u["vuln_id"]))
        rank = members[0]["sev_rank"]
        line = FixLine(
            pkg, installed, fixed, _severity(rank), tuple(u["vuln_id"] for u in members), any(u["new"] for u in members)
        )
        lines.append((-rank, pkg or "", installed or "", fixed, line))
    return tuple(entry[-1] for entry in sorted(lines, key=lambda entry: entry[:-1]))


def owner_report(
    conn: sqlite3.Connection,
    run: Run,
    recipient: Recipient,
    *,
    today: date,
    baseline_run_id: int | None,
    cap: int = IMAGE_CAP,
) -> OwnerReport:
    """The report ``recipient`` gets for ``run``: images with a fixable unit in risk order (capped at ``cap``), the
    per-namespace lines and the counts, all cut to the recipient's namespaces and judged by their acceptance."""
    params = {
        "run": run.id,
        "base": baseline_run_id,
        "nss": json.dumps(list(recipient.namespaces)),
        "today": today.isoformat(),
    }
    namespaces_of: dict[str, list[str]] = {}
    for row in conn.execute(f"{_MINE_SQL.format(run=':run')} ORDER BY w.namespace", params):
        namespaces_of.setdefault(row["ref"], []).append(row["namespace"])
    every = conn.execute(_OWNER_UNITS_SQL, params).fetchall()
    units = [u for u in every if not u["accepted"]]
    fixable = [u for u in units if u["fixed_version"]]
    no_fix = [u for u in units if not u["fixed_version"]]

    by_ref: dict[str, list[sqlite3.Row]] = {}
    for u in units:
        by_ref.setdefault(u["ref"], []).append(u)
    ranked = []
    for ref, image_units in by_ref.items():
        image_fixable = [u for u in image_units if u["fixed_version"]]
        if not image_fixable:
            continue
        score = max(u["score"] for u in image_units)
        critical = sum(u["sev_rank"] == 4 for u in image_units)
        high = sum(u["sev_rank"] == 3 for u in image_units)
        ranked.append(((-score, -critical, -high, ref), ref, score, critical, high, image_fixable))
    ranked.sort(key=lambda entry: entry[0])
    images = tuple(
        ImageFixes(ref, tuple(namespaces_of[ref]), score, critical, high, _fix_lines(image_fixable))
        for _, ref, score, critical, high, image_fixable in ranked[:cap]
    )

    lines = []
    for namespace in sorted(recipient.namespaces):
        here = [u for u in units if namespace in namespaces_of.get(u["ref"], ())]
        lines.append(
            NamespaceLine(
                namespace,
                critical=sum(u["sev_rank"] == 4 for u in here),
                high=sum(u["sev_rank"] == 3 for u in here),
                fixable=sum(1 for u in here if u["fixed_version"]),
                new=sum(1 for u in here if u["fixed_version"] and u["new"]),
            )
        )
    return OwnerReport(
        recipient=recipient,
        run=run,
        lines=tuple(lines),
        images=images,
        images_total=len(ranked),
        fixable=len(fixable),
        new=sum(1 for u in fixable if u["new"]),
        no_fix=len(no_fix),
        no_fix_images=len({u["ref"] for u in no_fix}),
        accepted=len(every) - len(units),
        has_baseline=baseline_run_id is not None,
    )


def csv_rows(
    conn: sqlite3.Connection, run_id: int, namespaces: Sequence[str], *, today: date
) -> Iterator[list[object]]:
    """The attachment's data rows (no header) in ``csvfile.COLUMNS`` order: every Critical/High unit of the images that
    run in ``namespaces``, accepted ones marked, each image's namespaces cut to ``namespaces``. Lazy: read it while
    ``conn`` is open."""
    params = {"run": run_id, "nss": json.dumps(list(namespaces)), "today": today.isoformat()}
    for r in conn.execute(_CSV_SQL, params):
        yield [
            _severity(r["sev_rank"]), r["vuln_id"], r["pkg_name"], r["installed_version"], r["fixed_version"],
            r["pkg_class"], r["ref"], "; ".join(json.loads(r["namespaces"])), "yes" if r["accepted"] else "no",
            r["title"], r["primary_url"], r["score"],
        ]  # fmt: skip


def admin_namespaces(conn: sqlite3.Connection, run_id: int) -> list[NamespaceSummary]:
    """Every namespace with a workload in the run, by name, with its owner and team and its raw Critical/High counts."""
    return [
        NamespaceSummary(r["namespace"], r["owner"], r["team"], r["critical"], r["high"], r["fixable"])
        for r in conn.execute(_ADMIN_SQL, {"run": run_id})
    ]
