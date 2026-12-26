#!/usr/bin/env python3
"""DAT-529 browser smoke: auto-connect → run query → canvas has nodes → table matches.

CI-only: playwright is a dev dependency installed by the CI `smoke` job — it is
never in the runtime requirements. Requires a running AGEViz instance (the CI
job starts one against the seeded AGE service container); locally:

    AGEVIZ_SMOKE_URL=http://127.0.0.1:8901 python tests/smoke/test_smoke.py -v

The database expectations come from scripts/seed_graph.sql: graph "demo",
4 vertices, 3 edges.
"""

import os
import unittest
import urllib.error
import urllib.request

from playwright.sync_api import sync_playwright

BASE_URL = os.environ.get("AGEVIZ_SMOKE_URL", "http://127.0.0.1:8901")
TIMEOUT_MS = 20_000

# The default editor query: MATCH (a)-[e]->(b) RETURN a, e, b LIMIT 200 → 3 rows.
EXPECTED_ROWS = 3


def _app_up():
    try:
        with urllib.request.urlopen(f"{BASE_URL}/healthz", timeout=5) as r:
            return r.status == 200
    except (urllib.error.URLError, TimeoutError):
        return False


class TestBrowserSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not _app_up():
            # RuntimeError, not SkipTest: an all-skipped unittest run exits 0,
            # which would ship the smoke job green with a dead app (r2 fix).
            raise RuntimeError(
                f"no AGEViz at {BASE_URL} — start app.py (see module docstring)"
            )
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch()
        cls.page = cls.browser.new_context().new_page()
        cls.page.set_default_timeout(TIMEOUT_MS)
        # Auto-connect fires on page load (/api/config reports auto → connect(true)
        # → automatic first run). Done when the row counter is populated.
        cls.page.goto(BASE_URL, wait_until="domcontentloaded")
        cls.page.wait_for_selector('[data-testid="row-count"]', timeout=TIMEOUT_MS)
        cls.page.wait_for_function(
            "document.querySelector('[data-testid=\"row-count\"]').textContent.match(/rows$/)",
            timeout=TIMEOUT_MS,
        )

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()

    def setUp(self):
        # tests share one page; re-run the seed query so each test starts
        # from a known state regardless of execution order
        self.page.fill(
            '[data-testid="query-input"]', "MATCH (a)-[e]->(b) RETURN a, e, b LIMIT 200"
        )
        with self.page.expect_response("**/api/query", timeout=TIMEOUT_MS):
            self.page.click('[data-testid="run-button"]')
        self.page.wait_for_function(
            "document.querySelector('[data-testid=\"row-count\"]').textContent === '3 rows'",
            timeout=TIMEOUT_MS,
        )
        # hint + table are written in the same synchronous render(); waiting on
        # the hint settles both and closes the expect_response processing race
        self.page.wait_for_function(
            "document.querySelector('#hint').textContent.trim() === '4 nodes · 3 edges'",
            timeout=TIMEOUT_MS,
        )

    def test_canvas_has_nodes(self):
        canvas = self.page.wait_for_selector(
            '[data-testid="graph-canvas"] canvas', timeout=TIMEOUT_MS
        )
        box = canvas.bounding_box()
        self.assertIsNotNone(box)
        self.assertGreater(box["width"], 0)
        self.assertGreater(box["height"], 0)
        # vis-network sizes a canvas even with zero nodes — assert the hint
        self.assertEqual(
            self.page.locator("#hint").text_content().strip(), "4 nodes · 3 edges"
        )

    def test_row_count_matches_seed(self):
        self.assertEqual(
            self.page.locator('[data-testid="row-count"]').text_content().strip(),
            f"{EXPECTED_ROWS} rows",
        )

    def test_table_matches_row_count(self):
        # the table tab is hidden by default — wait for attach, not visibility
        self.page.wait_for_selector(
            '[data-testid="results-table-body"] tr', state="attached"
        )
        self.assertEqual(
            self.page.locator('[data-testid="results-table-body"] tr').count(),
            EXPECTED_ROWS,
        )

    def test_run_button_requeries(self):
        self.page.fill('[data-testid="query-input"]', "MATCH (n) RETURN n LIMIT 10")
        with self.page.expect_response("**/api/query", timeout=TIMEOUT_MS):
            self.page.click('[data-testid="run-button"]')
        self.page.wait_for_function(
            "document.querySelector('[data-testid=\"row-count\"]').textContent === '4 rows'",
            timeout=TIMEOUT_MS,
        )
        self.assertEqual(
            self.page.locator('[data-testid="results-table-body"] tr').count(), 4
        )


if __name__ == "__main__":
    unittest.main()
