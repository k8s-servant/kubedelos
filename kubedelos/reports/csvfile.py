"""The findings CSV format: its columns and the formula-safe cell text, shared by the UI's export and the owner reports.

A cell that a spreadsheet would run as a formula (one starting with ``=``, ``+``, ``-``, ``@``, a tab or a carriage
return) gets a leading ``'``, so a package name or title written by an image's author can never run in the reader's
spreadsheet. Kept here, outside the web package, so the owner reports build the same file without importing the UI.
"""

import csv
import io

COLUMNS = (
    "severity",
    "cve",
    "package",
    "installed",
    "fixed_in",
    "class",
    "image",
    "namespaces",
    "accepted",
    "title",
    "url",
    "risk",
)
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: object) -> str:
    """``value`` as CSV cell text that no spreadsheet runs as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def csv_line(cells: list[object]) -> str:
    """One CSV line (with its line ending) of formula-safe cells."""
    out = io.StringIO()
    csv.writer(out).writerow([safe_cell(c) for c in cells])
    return out.getvalue()
