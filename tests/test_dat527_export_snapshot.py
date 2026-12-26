"""DAT-527: export & sharing — PNG/SVG export and shareable snapshots.

The graph toolbar gains an Export dropdown (Download PNG / Download SVG /
Copy shareable snapshot):

  - PNG  : canvas.toDataURL on the live vis-network canvas (pre-existing
           behaviour, moved into the dropdown)
  - SVG  : vis-network draws to canvas with no SVG serializer, so the SVG is
           generated from the graph data itself (svgFromGraph: positions,
           per-label colours, labels) — behaviourally pinned under node
  - snap : the current view (server fields, graph, query, filters, node
           layout) is serialized base64url into a #snap= hash that the app
           parses on load to restore the view; the password is NEVER included

Structural assertions parse index.template.html (same approach as
test_dat526/test_label_contrast); snapshotEncode/snapshotDecode/svgFromGraph
are extracted from the template and *executed* under node so the round-trip
and the SVG payload are behaviourally pinned, not just present.
"""

import json
import re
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


def run_node_js(script: str):
    """Execute JS under node and JSON-parse the printed result."""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"node failed: {r.stderr.strip()[:500]}")
    return json.loads(r.stdout.strip())


class TestExportStructure(unittest.TestCase):
    """The dropdown and its wiring must exist in the template."""

    def setUp(self):
        self.src = template_source()

    def test_export_dropdown_exists_in_toolbar(self):
        for snippet in (
            '<button id="btn-export"',
            '<button id="btn-export-png"',
            '<button id="btn-export-svg"',
            '<button id="btn-export-snap"',
            ">Download PNG<",
            ">Download SVG<",
            ">Copy shareable snapshot<",
            'class="dropdown"',
            'id="dd-export"',
        ):
            self.assertIn(snippet, self.src)

    def test_old_flat_png_button_is_gone(self):
        self.assertNotIn('id="btn-png"', self.src)

    def test_dropdown_wiring(self):
        for snippet in (
            '$("btn-export").onclick',
            '$("btn-export-png").onclick',
            '$("btn-export-svg").onclick',
            '$("btn-export-snap").onclick',
        ):
            self.assertIn(snippet, self.src)

    def test_png_export_uses_canvas_todataurl(self):
        self.assertIn('canvas.toDataURL("image/png")', self.src)

    def test_snapshot_functions_exist(self):
        for name in (
            "snapshotEncode",
            "snapshotDecode",
            "buildSnapshot",
            "applySnapshot",
            "restoreSnapshotFromHash",
        ):
            self.assertIn(f"function {name}(", self.src)

    def test_hash_is_parsed_on_load_and_connect_pins_graph(self):
        self.assertIn("restoreSnapshotFromHash();", self.src)
        self.assertIn("#snap=", self.src)
        # DAT-525: the pin-graph step moved from connect() into the shared
        # onConnected() handler (manual + vault one-click both go through it)
        self.assertIn("state.pendingGraph", extract_function(self.src, "onConnected"))

    def test_snapshot_never_serializes_the_password(self):
        body = extract_function(self.src, "buildSnapshot")
        self.assertNotIn("c-pw", body, "snapshot must not include the password field")
        self.assertNotIn("password", body)


class TestExportBehaviour(unittest.TestCase):
    """snapshotEncode/Decode round-trip and svgFromGraph payload, under node."""

    HELPERS = (
        "function xmlEsc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;')"
        ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;');}\n"
    )

    def _func(self, name):
        return extract_function(template_source(), name)

    def test_snapshot_round_trips_through_encoder_and_decoder(self):
        payload = {
            "v": 1,
            "server": {"host": "10.0.0.7", "port": "5432", "database": "my db", "user": "anaïs"},
            "graph": "problémy_graph",
            "query": "MATCH (a)-[e]->(b) RETURN a, e, b LIMIT 200",
            "sqlMode": True,
            "filters": {
                "q": "name ~ 'x&y'",
                "hiddenLabels": {"PROBLEM": 1},
                "hiddenEdges": {"MUTATED_FROM": 1},
            },
            "layout": {"1": {"x": -120.5, "y": 33.25}, "2": {"x": 400, "y": -7}},
        }
        script = (
            self._func("snapshotEncode") + "\n" + self._func("snapshotDecode") + "\n"
            "var p = " + json.dumps(payload) + ";\n"
            "var enc = snapshotEncode(p);\n"
            "var dec = snapshotDecode(enc);\n"
            "console.log(JSON.stringify({"
            "enc: enc, dec: dec, eq: JSON.stringify(dec) === JSON.stringify(p), "
            "urlSafe: !/[+/=]/.test(enc)}));"
        )
        out = run_node_js(script)
        self.assertTrue(out["enc"], "encoded snapshot must be non-empty")
        self.assertTrue(out["urlSafe"], "hash payload must be URL-safe (no + / =)")
        self.assertTrue(out["eq"], "decode(encode(payload)) must equal the payload")

    def test_decoder_rejects_garbage_without_throwing_uncontrolled(self):
        script = (
            self._func("snapshotEncode") + "\n" + self._func("snapshotDecode") + "\n"
            "var ok = true;\n"
            "try { snapshotDecode('!!!not-base64!!!'); } catch (e) { ok = false; }\n"
            "console.log(JSON.stringify({threw: !ok}));"
        )
        out = run_node_js(script)
        self.assertTrue(out["threw"], "garbage input must fail loudly so the caller can ignore it")

    def test_svg_export_produces_nonempty_payload(self):
        nodes = [
            {"id": 1, "label": "P1", "nlabel": "PROBLEM"},
            {"id": 2, "label": "H&<2>", "nlabel": "HYPOTHESIS"},
        ]
        edges = [{"from": 1, "to": 2, "etype": "ADDRESSES"}]
        positions = {"1": {"x": 0, "y": 0}, "2": {"x": 300, "y": 120}}
        script = (
            self._func("svgFromGraph") + "\n" + self.HELPERS + "\n"
            "var svg = svgFromGraph("
            + json.dumps(nodes)
            + ", "
            + json.dumps(edges)
            + ", "
            + json.dumps(positions)
            + ", {PROBLEM:'#4a90d9', HYPOTHESIS:'#e8a13a'}, {});\n"
            "console.log(JSON.stringify({svg: svg, len: svg.length,"
            " hasSvgOpen: svg.indexOf('<svg xmlns=\"http://www.w3.org/2000/svg\"') === 0,"
            " hasSvgClose: svg.slice(-6) === '</svg>',"
            " circles: (svg.match(/<circle /g) || []).length,"
            " lines: (svg.match(/<line /g) || []).length,"
            " escaped: svg.indexOf('H&amp;&lt;2&gt;') !== -1}));"
        )
        out = run_node_js(script)
        self.assertGreater(out["len"], 200, "SVG payload must be non-trivial")
        self.assertTrue(out["hasSvgOpen"] and out["hasSvgClose"])
        self.assertEqual(out["circles"], 2)
        self.assertEqual(out["lines"], 1)
        self.assertTrue(out["escaped"], "labels must be XML-escaped")

    def test_svg_survives_missing_positions(self):
        nodes = [{"id": 1, "label": "lonely", "nlabel": "PROBLEM"}]
        script = (
            self._func("svgFromGraph") + "\n" + self.HELPERS + "\n"
            "var svg = svgFromGraph(" + json.dumps(nodes) + ", [], {}, {}, {});\n"
            "console.log(JSON.stringify({len: svg.length, ok: svg.slice(-6) === '</svg>'}));"
        )
        out = run_node_js(script)
        self.assertGreater(out["len"], 50)
        self.assertTrue(out["ok"])

    def test_svg_has_dark_background_and_size(self):
        script = (
            self._func("svgFromGraph") + "\n" + self.HELPERS + "\n"
            "var svg = svgFromGraph([{id:1,label:'a',nlabel:'X'}], [], {1:{x:1,y:1}}, {X:'#111111'}, {width:800, height:600});\n"
            "console.log(JSON.stringify({bg: svg.indexOf('fill=\"#0d1117\"') !== -1,"
            " sized: svg.indexOf('width=\"800\"') !== -1 && svg.indexOf('height=\"600\"') !== -1}));"
        )
        out = run_node_js(script)
        self.assertTrue(out["bg"] and out["sized"])


if __name__ == "__main__":
    unittest.main()
