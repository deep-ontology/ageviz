"""DAT-566: the connection status must be colour-coded by state.

Merged PR #4 added labelled connection fields and a green connected status.
What was still wrong: *any* failure (including a failed Cypher query on a
healthy connection) painted the status bar red and rewrote it to "error",
falsely implying the DB connection died.  The template now distinguishes:

  ok   green   connected
  busy muted   connecting…
  err  red     connection failed (connect itself failed)
  warn amber   query failed but the connection is alive

These tests pin the CSS state classes, the connFail/queryFail split, and that
the checked-in built index.html is in sync with the template + vendor bundle.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def fresh_build():
    """Mirror build_html.main() without writing files."""
    tpl = (ROOT / "index.template.html").read_text()
    vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
    return tpl.replace("__VIS__", vendor)


class TestStatusStates(unittest.TestCase):
    def setUp(self):
        self.tpl = (ROOT / "index.template.html").read_text()

    def _assert_in(self, snippet):
        self.assertIn(snippet, self.tpl)

    def test_colour_coded_status_classes_exist(self):
        for css in (
            "#s-conn.ok",
            "#s-conn.err",
            "#s-conn.warn",
            "#s-conn.busy",
            "#status .err",
            "#status .warn",
        ):
            self._assert_in(css)

    def test_connection_and_query_failures_are_split(self):
        self._assert_in("function connFail(")
        self._assert_in("function queryFail(")
        self.assertNotIn(
            "function fail(", self.tpl, "old single fail() conflated query and connection errors"
        )

    def test_connect_uses_busy_then_red_on_failure(self):
        self._assert_in('status("connecting…", "busy")')
        self._assert_in("connFail(e.message)")

    def test_query_failure_keeps_connection_green(self):
        # queryFail must not touch the s-conn status element
        fn_start = self.tpl.index("function queryFail(")
        fn_body = self.tpl[fn_start : self.tpl.index("}", fn_start)]
        self.assertNotIn("s-conn", fn_body)
        self._assert_in("queryFail(e.message)")

    def test_built_index_html_is_in_sync(self):
        built = (ROOT / "index.html").read_text()
        self.assertEqual(
            built,
            fresh_build(),
            "index.html is stale — run `make build` after editing index.template.html",
        )


if __name__ == "__main__":
    unittest.main()
