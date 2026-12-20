"""DAT-530: docs — README quickstart, comparison table and FAQ.

Docs are machine-checked for structure so they can't silently rot: the README
must keep its quickstart (install / server+port config / run) and the four-row
comparison table, and docs/FAQ.md must keep >= 5 answered entries covering the
tracked support topics.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
FAQ = ROOT / "docs" / "FAQ.md"


class TestReadmeDocs(unittest.TestCase):
    def setUp(self):
        self.src = README.read_text()

    def test_quickstart_covers_install_configure_run(self):
        self.assertIn("## Quickstart", self.src)
        self.assertIn("### Run from source", self.src)
        self.assertIn("pip install", self.src)  # install
        self.assertIn("AGEV_HOST=", self.src)  # server address
        self.assertIn("AGEV_PORT=", self.src)  # AGE (PostgreSQL) port
        self.assertIn("python3 app.py", self.src)  # run

    def test_comparison_table_rows(self):
        self.assertIn("## How AGEViz compares", self.src)
        m = re.search(r"## How AGEViz compares\n(.*?)\n## ", self.src, re.S)
        self.assertIsNotNone(m, "comparison section is empty")
        table = m.group(1)
        for tool in ("AGEViz", "pgAdmin", "Neo4j Browser", "GraphDB Workbench"):
            self.assertIn(tool, table)
        for row in ("Scope", "AGE support", "Price", "Self-host"):
            self.assertRegex(table, rf"\*\*{row}\*\*")


class TestFaqDocs(unittest.TestCase):
    def setUp(self):
        self.src = FAQ.read_text()

    def test_at_least_five_faq_entries(self):
        questions = re.findall(r"^## (.+)$", self.src, re.M)
        self.assertGreaterEqual(len(questions), 5, f"only {len(questions)} FAQ entries")

    def test_tracked_topics_are_covered(self):
        for topic in ("connection", "halfvec", "log in", "Kubernetes", "export"):
            self.assertIn(topic, self.src)

    def test_faq_linked_from_readme(self):
        self.assertIn("docs/FAQ.md", README.read_text())


if __name__ == "__main__":
    unittest.main()
