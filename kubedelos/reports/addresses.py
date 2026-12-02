"""Email address checks for owner reports.

An owner address comes from a cluster annotation anyone with write access can set, so it is checked before mail is
sent to it: ``plausible`` refuses anything that could smuggle a header or a second recipient, and ``domain_allowed``
applies the operator's domain allow-list. This module must not import ``kubedelos.config``, which imports it.
"""

import re
from collections.abc import Sequence

MAX_LENGTH = 254
_FORBIDDEN_LOCAL = set(',;<>"()[]\\')
_DOMAIN = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*")


def plausible(address: str) -> bool:
    """True for a single plain ASCII ``local@domain`` address: no whitespace or control characters, brackets, quotes, list separators or empty
    labels, at most 254 characters."""
    if not address or len(address) > MAX_LENGTH or not (address.isascii() and address.isprintable()):
        return False
    if address.count("@") != 1:
        return False
    local, domain = address.split("@")
    if not local or any(char.isspace() or char in _FORBIDDEN_LOCAL for char in local):
        return False
    return _DOMAIN.fullmatch(domain) is not None


def domain_allowed(address: str, allowed: Sequence[str]) -> bool:
    """Whether the address's domain is one of ``allowed`` or a subdomain of one; an empty list allows every domain."""
    if not allowed:
        return True
    domain = address.rpartition("@")[2].lower()
    return any(domain == entry or domain.endswith("." + entry) for entry in allowed)
