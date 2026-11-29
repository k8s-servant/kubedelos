"""The docs site config (zensical.toml) against docs/: every nav entry is a page, and every page is in the nav.

Zensical's strict build fails on a broken link inside a page, but not on a nav entry naming a missing file, and a page
left out of the nav is built yet hard to find. The generator itself is pinned in requirements/docs.in and docs.txt.
"""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _config() -> dict:
    return tomllib.loads((ROOT / "zensical.toml").read_text())["project"]


def _nav_pages(entries: list) -> list[str]:
    pages: list[str] = []
    for entry in entries:
        for value in entry.values():
            if isinstance(value, list):
                pages += _nav_pages(value)
            elif "://" not in value:  # an external link in the nav is not a page
                pages.append(value)
    return pages


def _excluded() -> list[str]:
    return [line.strip() for line in _config()["exclude_docs"].splitlines() if line.strip()]


def test_every_nav_entry_is_a_page():
    missing = [page for page in _nav_pages(_config()["nav"]) if not (DOCS / page).is_file()]
    assert missing == []


def test_every_page_is_in_the_nav():
    excluded = _excluded()
    pages = {
        path.relative_to(DOCS).as_posix()
        for path in DOCS.rglob("*.md")
        if not any(path.relative_to(DOCS).as_posix().startswith(prefix) for prefix in excluded)
    }
    assert sorted(pages - set(_nav_pages(_config()["nav"]))) == []


def test_the_design_notes_stay_out_of_the_site():
    assert "superpowers/" in _excluded()


def test_the_docs_lock_pins_the_generator_of_docs_in():
    wanted = re.search(r"^zensical==(\S+)$", (ROOT / "requirements/docs.in").read_text(), re.M)
    locked = re.search(r"^zensical==(\S+) \\$", (ROOT / "requirements/docs.txt").read_text(), re.M)
    assert wanted and locked and wanted.group(1) == locked.group(1)


def test_the_site_logo_is_the_ui_logo():
    assert (DOCS / "assets/logo.svg").read_bytes() == (ROOT / "kubedelos/web/static/logo.svg").read_bytes()
