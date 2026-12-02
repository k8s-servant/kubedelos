"""Who gets which owner report: the stored owner annotation turned into one email per address.

Each namespace carries an owner annotation (comma-separated addresses). ``plan`` groups namespaces by address, drops
what cannot be mailed (not a plausible address, or outside the operator's allowed domains) and hands the namespaces left
without a usable owner to the fallback recipient. It reads nothing and sends nothing, so it is easy to test and to show
in the UI before any mail goes out.
"""

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from kubedelos.reports.addresses import domain_allowed, plausible

FALLBACK_SETTING = "fallback_recipient"


@dataclass(frozen=True)
class Recipient:
    address: str
    kind: Literal["owner", "fallback"]
    namespaces: tuple[str, ...]


@dataclass(frozen=True)
class RecipientPlan:
    emails: tuple[Recipient, ...]
    unowned: tuple[str, ...]  # namespaces nobody can be mailed for
    unusable: tuple[tuple[str, str], ...]  # (namespace, owner part that is not an address)
    outside: tuple[tuple[str, str], ...]  # (namespace or setting name, address outside the allowed domains)


def parse_owner(value: str | None) -> tuple[list[str], list[str]]:
    """Split an owner annotation into (addresses, unusable parts): addresses trimmed, lowercased and deduplicated in
    first-seen order; unusable non-empty parts as written."""
    addresses: list[str] = []
    unusable: list[str] = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        if plausible(part):
            if part.lower() not in addresses:
                addresses.append(part.lower())
        else:
            unusable.append(part)
    return addresses, unusable


def namespace_owners(conn: sqlite3.Connection, run_id: int) -> dict[str, str | None]:
    """Each namespace with a workload in the run mapped to its owner annotation value, sorted by namespace."""
    rows = conn.execute(
        "SELECT w.namespace, MAX(w.owner) FROM workload w JOIN image_result r ON r.id = w.image_result_id"
        " WHERE r.run_id = ? GROUP BY w.namespace ORDER BY w.namespace",
        (run_id,),
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def plan(owners: Mapping[str, str | None], *, fallback: str | None, allowed_domains: Sequence[str]) -> RecipientPlan:
    """Group namespaces by owner address; namespaces with no usable owner go to ``fallback`` when it is allowed."""
    by_address: dict[str, set[str]] = {}
    unusable: list[tuple[str, str]] = []
    outside: list[tuple[str, str]] = []
    without_owner: list[str] = []
    for namespace in sorted(owners):
        addresses, bad = parse_owner(owners[namespace])
        unusable.extend((namespace, part) for part in bad)
        usable = []
        for address in addresses:
            if domain_allowed(address, allowed_domains):
                usable.append(address)
            else:
                outside.append((namespace, address))
        for address in usable:
            by_address.setdefault(address, set()).add(namespace)
        if not usable:
            without_owner.append(namespace)

    fallback_address = fallback.strip().lower() if fallback else None
    fallback_set: set[str] = set()
    unowned: tuple[str, ...] = tuple(without_owner)
    if without_owner and fallback_address:
        if domain_allowed(fallback_address, allowed_domains):
            fallback_set = set(without_owner)
            unowned = ()
        else:
            outside.append((FALLBACK_SETTING, fallback_address))

    recipients = []
    for address in sorted(set(by_address) | ({fallback_address} if fallback_set else set())):
        owned = by_address.get(address, set())
        kind: Literal["owner", "fallback"] = "owner" if owned else "fallback"
        recipients.append(
            Recipient(address, kind, tuple(sorted(owned | (fallback_set if address == fallback_address else set()))))
        )
    return RecipientPlan(tuple(recipients), unowned, tuple(unusable), tuple(outside))
