"""DAT-532: compatibility matrix — the doc must stay machine-valid.

docs/COMPATIBILITY.md holds an AGE 1.5.x / 1.6.x x PostgreSQL 17/18/19 matrix.
Every cell must be either explicitly marked untested ("no build" or "untested")
or carry a checked date on its "tested" claim. This test parses the markdown
table so the file can't rot silently: a malformed table, a missing PG row, or a
tested cell without a date fails the suite.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "COMPATIBILITY.md"

DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def parse_matrix_rows(src: str) -> list[list[str]]:
    """Return the data rows of the first markdown table under a '## Matrix' heading."""
    m = re.search(r"^## Matrix.*?$\n(.*?)(?=^## |\Z)", src, re.S | re.M)
    if not m:
        raise AssertionError("docs/COMPATIBILITY.md has no '## Matrix' section")
    rows = []
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if all(re.fullmatch(r":?-+:?", c) for c in cells):  # separator row
            continue
        rows.append(cells)
    return rows


class TestCompatibilityMatrix(unittest.TestCase):
    def setUp(self):
        self.src = MATRIX.read_text()

    def test_matrix_file_exists_at_uppercase_path(self):
        self.assertTrue(MATRIX.exists(), "docs/COMPATIBILITY.md must exist")

    def test_table_header_covers_age_15x_16x(self):
        rows = parse_matrix_rows(self.src)
        self.assertGreaterEqual(len(rows), 1, "matrix table is missing")
        header = rows[0]
        self.assertEqual(header[0], "PostgreSQL")
        self.assertIn("AGE 1.5.x", header[1])
        self.assertIn("AGE 1.6.x", header[2])

    def test_one_row_per_tracked_postgres_version(self):
        rows = parse_matrix_rows(self.src)
        data = rows[1:]
        self.assertEqual([r[0] for r in data], ["17", "18", "19"])

    def test_every_cell_is_tested_with_a_date_or_explicitly_untested(self):
        rows = parse_matrix_rows(self.src)
        for row in rows[1:]:
            for cell in row[1:]:
                has_date = bool(DATE_RE.search(cell))
                is_tested = "tested" in cell and "untested" not in cell
                if is_tested:
                    self.assertTrue(
                        has_date,
                        f"tested cell without checked date: {cell!r}",
                    )
                else:
                    self.assertIn(
                        "untested",
                        cell.lower(),
                        f"cell is neither tested-dated nor explicitly untested: {cell!r}",
                    )

    def test_at_least_one_cell_is_actually_tested(self):
        rows = parse_matrix_rows(self.src)
        tested = [
            c
            for row in rows[1:]
            for c in row[1:]
            if "tested" in c and "untested" not in c and DATE_RE.search(c)
        ]
        self.assertGreaterEqual(len(tested), 1, "matrix claims no tested cell")

    def test_methodology_and_result_log_are_present(self):
        self.assertIn("## How cells are tested", self.src)
        self.assertIn("MATCH (a)-[e]->(b) RETURN a, e, b", self.src)
        self.assertIn("Recorded results", self.src)
        self.assertTrue(DATE_RE.search(self.src.split("Recorded results")[1]))

    def test_readme_links_the_matrix(self):
        self.assertIn("docs/COMPATIBILITY.md", (ROOT / "README.md").read_text())


if __name__ == "__main__":
    unittest.main()
