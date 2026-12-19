"""DAT-526: viewer navigation, filters and path highlighting.

The template gains:

  - clickable legend chips that hide/show nodes per label (state.hiddenLabels)
  - a toolbar filter that dims nodes whose label/properties don't match
  - click a node -> neighbourhood highlight (focusHighlight), everything else
    dims; shift-click a second node -> shortest-path highlight (shortestPath)
  - double-click zooms to a node; Esc / empty-space click clears the view

Structural assertions are parsed straight out of index.template.html (same
approach as test_dat566/test_label_contrast). The graph algorithms are
extracted from the template and *executed* under node so the BFS and the
neighbourhood set are behaviourally pinned, not just present.
"""

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "index.template.html"


def template_source() -> str:
    return TEMPLATE.read_text()


def extract_function(src: str, name: str) -> str:
    """Pull a balanced `function name(...) {...}` body out of the template."""
    m = re.search(r"\bfunction %s\s*\(" % re.escape(name), src)
    if not m:
        raise AssertionError(f"function {name}() not found in index.template.html")
    i = src.index("{", m.end() - 1)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[m.start() : j + 1]
    raise AssertionError(f"function {name}() is unbalanced")


def run_node_js(script: str) -> dict:
    """Execute JS under node and JSON-parse the printed result."""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"node failed: {r.stderr.strip()[:500]}")
    return json.loads(r.stdout.strip())


class TestNavigationStructure(unittest.TestCase):
    """The wiring must exist in the template (parse-level assertions)."""

    def setUp(self):
        self.src = template_source()

    def test_filter_controls_exist(self):
        for snippet in (
            '<input id="q-filter"',
            '<button id="btn-clearview"',
            '$("q-filter").oninput',
            '$("btn-clearview").onclick',
        ):
            self.assertIn(snippet, self.src)

    def test_label_filter_state_and_chips(self):
        self.assertIn("hiddenLabels:{}", self.src)
        self.assertIn("chip", extract_function(self.src, "buildLegend"))
        self.assertIn("data-label", self.src)
        self.assertIn('$("legend").onclick', self.src)
        self.assertIn("state.hiddenLabels[n.nlabel]", extract_function(self.src, "applyView"))

    def test_shortest_path_and_focus_wiring(self):
        self.assertIn("function shortestPath(", self.src)
        self.assertIn("function focusHighlight(", self.src)
        self.assertIn("srcEvent", self.src)
        self.assertIn("ev.srcEvent.shiftKey === true", self.src)
        self.assertIn('state.net.on("click", onNetClick)', self.src)
        self.assertIn('state.net.on("doubleClick"', self.src)
        self.assertIn("state.net.focus(", self.src)

    def test_escape_and_reset_clear_the_view(self):
        self.assertIn('e.key === "Escape"', self.src)
        self.assertIn("function clearView(", self.src)
        clear = extract_function(self.src, "clearView")
        self.assertIn("state.highlight = null", clear)
        self.assertIn("state.pathFrom = null", clear)

    def test_fresh_query_resets_view_state(self):
        render = extract_function(self.src, "render")
        self.assertIn("state.highlight = null", render)
        self.assertIn("state.pathFrom = null", render)

    def test_dimming_does_not_use_node_opacity(self):
        # vis-network 9.1.2 (vendored) predates nodes.opacity; dimming must
        # recolour instead of setting an option the bundle would ignore.
        styled = extract_function(self.src, "styledNode")
        self.assertNotIn("opacity", styled)
        self.assertIn("#16202c", styled)


class TestGraphAlgorithms(unittest.TestCase):
    """shortestPath / focusHighlight are extracted and executed under node."""

    def _run(self, fn_name, fn_src, edges, src, dst=None):
        _emit = json.dumps(fn_name)  # kept for parity with the app-side emit shape
        harness = (
            "let state = {allEdges: "
            + json.dumps(edges)
            + "};\n"
            + fn_src
            + "\n"
            + f"console.log(JSON.stringify({fn_name}("
            + json.dumps(src)
            + (", " + json.dumps(dst) if dst is not None else "")
            + ")));"
        )
        return run_node_js(harness)

    def setUp(self):
        if shutil.which("node") is None:
            self.skipTest("node not available")
        src = template_source()
        self.shortest_path = extract_function(src, "shortestPath")
        self.focus_highlight = extract_function(src, "focusHighlight")
        # chain: 1 -e0- 2 -e1- 3, plus a detached spur 3 -e2- 4 and 5 alone
        self.edges = [
            {"from": 1, "to": 2},
            {"from": 2, "to": 3},
            {"from": 3, "to": 4},
            {"from": 1, "to": 3},
        ]

    def test_shortest_path_finds_two_hop_route(self):
        path = self._run("shortestPath", self.shortest_path, self.edges, 1, 3)
        self.assertEqual(set(path["nodes"]), {"1", "3"})
        # the direct edge 1->3 (index 3) beats the 1-2-3 route
        self.assertEqual(set(path["edges"]), {"3"})

    def test_shortest_path_visits_intermediate_nodes(self):
        edges = [{"from": "a", "to": "b"}, {"from": "b", "to": "c"}, {"from": "c", "to": "d"}]
        path = self._run("shortestPath", self.shortest_path, edges, "a", "d")
        self.assertEqual(set(path["nodes"]), {"a", "b", "c", "d"})
        self.assertEqual(set(path["edges"]), {"0", "1", "2"})

    def test_shortest_path_returns_null_when_unreachable(self):
        edges = [{"from": 1, "to": 2}, {"from": 3, "to": 4}]
        path = self._run("shortestPath", self.shortest_path, edges, 1, 4)
        self.assertIsNone(path)

    def test_shortest_path_same_node(self):
        path = self._run("shortestPath", self.shortest_path, self.edges, 2, 2)
        self.assertEqual(set(path["nodes"]), {"2"})
        self.assertEqual(set(path["edges"]), set())

    def test_focus_highlight_covers_node_and_neighbours(self):
        hi = self._run("focusHighlight", self.focus_highlight, self.edges, 2)
        self.assertEqual(set(hi["nodes"]), {"1", "2", "3"})
        # every edge touching 2: 1->2 (0) and 2->3 (1); 3->4 and 1->3 do not
        self.assertEqual(set(hi["edges"]), {"0", "1"})

    def test_focus_highlight_isolated_node(self):
        hi = self._run("focusHighlight", self.focus_highlight, self.edges, 9)
        self.assertEqual(set(hi["nodes"]), {"9"})
        self.assertEqual(set(hi["edges"]), set())


class TestBuiltArtifact(unittest.TestCase):
    def test_built_index_html_is_in_sync(self):
        tpl = (ROOT / "index.template.html").read_text()
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        self.assertEqual(
            (ROOT / "index.html").read_text(),
            tpl.replace("__VIS__", vendor),
            "index.html is stale — run `make build` after editing index.template.html",
        )


if __name__ == "__main__":
    unittest.main()
