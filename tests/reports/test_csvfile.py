from kubedelos.reports.csvfile import COLUMNS, csv_line, safe_cell


def test_safe_cell_defuses_spreadsheet_formulas():
    for text in ("=1+1", "+1", "-1", "@A1", "\t=1", "\r=1"):
        assert safe_cell(text) == "'" + text
    assert safe_cell("CVE-1") == "CVE-1" and safe_cell(None) == "" and safe_cell(3) == "3"


def test_csv_line_quotes_and_defuses_each_cell():
    assert csv_line(["=1", "a,b", None]) == '\'=1,"a,b",\r\n'
    assert COLUMNS[0] == "severity" and COLUMNS[-1] == "risk"
