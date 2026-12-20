"""DAT-636: built-in example queries, AI-adaptable, never auto-run.

EXAMPLES is a JS data structure [{title, desc, mode, text}] rendered as a
panel in the query editor toolbar. Clicking an example loads it into the
editor WITHOUT running it; the "Adapt with AI" affordance opens the DAT-635
dialog with the example text pre-filled as context. Hybrid examples are a
generic search_path + AGE / tsvector + AGE join pattern (no personal graphs).
"""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TPL = ROOT / "index.template.html"


def extract_examples(source):
    """Pull the EXAMPLES array literal out of the IIFE and parse it as JSON."""
    marker = "var EXAMPLES = ["
    start = source.index(marker) + len(marker) - 1  # at the "["
    depth, end = 0, start
    while end < len(source):
        if source[end] == "[":
            depth += 1
        elif source[end] == "]":
            depth -= 1
            if depth == 0:
                break
        end += 1
    return json.loads(source[start : end + 1])


def js_function(source, name):
    m = source.index("function " + name + "(")
    i = source.index("{", m)
    depth, j = 0, i
    while j < len(source):
        if source[j] == "{":
            depth += 1
        elif source[j] == "}":
            depth -= 1
            if depth == 0:
                return source[i : j + 1]
        j += 1
    raise AssertionError(f"unbalanced braces in function {name}")


class TestExamplesData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = TPL.read_text().split("<script>")[2]
        cls.examples = extract_examples(cls.js)

    def test_structure_exists_and_is_well_formed(self):
        self.assertGreaterEqual(len(self.examples), 5)
        for ex in self.examples:
            self.assertEqual(
                set(ex.keys()), {"title", "desc", "mode", "text"}, f"bad entry: {ex['title']}"
            )
            self.assertTrue(ex["title"] and ex["desc"] and ex["text"])
            self.assertIn(ex["mode"], ("cypher", "hybrid"))

    def test_has_both_cypher_and_hybrid_entries(self):
        modes = {ex["mode"] for ex in self.examples}
        self.assertIn("cypher", modes)
        self.assertIn("hybrid", modes)

    def test_generic_graph_examples_cover_the_required_patterns(self):
        cypher_texts = [ex["text"] for ex in self.examples if ex["mode"] == "cypher"]
        joined = "\n".join(cypher_texts)
        self.assertIn("shortestPath", joined)  # shortest path
        self.assertIn("labels(n)", joined)  # per-label counts
        self.assertIn("type(e)", joined)  # per-etype edge counts
        self.assertIn("CONTAINS", joined)  # property filter
        self.assertTrue(any("-[e1]-(b)-[e2]-" in t for t in cypher_texts))  # 2-hop

    def test_hybrid_examples_follow_the_generic_hybrid_search_pattern(self):
        hybrids = [ex["text"] for ex in self.examples if ex["mode"] == "hybrid"]
        joined = "\n".join(hybrids)
        self.assertIn("SET search_path", joined)  # SQL wrapper
        self.assertIn("cypher(", joined)  # AGE inside SQL
        self.assertIn("to_tsquery", joined)  # tsvector full-text join
        self.assertIn("ag_catalog", joined)
        # generic values only — no personal graphs/tables
        self.assertNotIn("hermes", joined.lower())
        self.assertIn("mygraph", joined)

    def test_examples_are_parseable_and_nonempty_queries(self):
        for ex in self.examples:
            self.assertLess(len(ex["text"]), 1200)


class TestExamplesPanelWiring(unittest.TestCase):
    def setUp(self):
        self.tpl = TPL.read_text()
        self.js = self.tpl.split("<script>")[2]

    def test_panel_and_toolbar_button_present(self):
        self.assertIn('id="btn-examples"', self.tpl)
        self.assertIn('id="examples-panel"', self.tpl)
        self.assertIn('id="ex-list"', self.tpl)
        self.assertIn('id="ex-close"', self.tpl)

    def test_render_builds_rows_from_examples(self):
        fn = js_function(self.js, "renderExamples")
        self.assertIn("EXAMPLES.forEach", fn)
        self.assertIn('className = "ex-load"', fn)
        self.assertIn('className = "ex-adapt"', fn)
        self.assertIn("loadExample(ex)", fn)
        self.assertIn("adaptExample(ex)", fn)

    def test_load_example_never_runs(self):
        fn = js_function(self.js, "loadExample")
        self.assertIn('$("query").value = ex.text', fn)
        self.assertNotIn("run(", fn)
        self.assertIn("setSqlMode", fn)  # hybrid entries switch to SQL mode

    def test_no_click_chain_to_the_run_button(self):
        # loading an example must not end in a programmatic click on Run
        # (DAT-527 removed the old btn-png anchor this test used to bound the
        # scanned region with — pin the example functions directly instead)
        self.assertNotIn('$("btn-run").click', self.js)
        for fn_name in ("renderExamples", "loadExample", "adaptExample"):
            self.assertNotIn(".click()", js_function(self.js, fn_name))

    def test_old_auto_running_example_buttons_removed(self):
        self.assertNotIn("data-q=", self.tpl)
        self.assertNotIn('querySelectorAll(".examples button")', self.js)

    def test_adapt_affordance_prefills_the_ai_dialog(self):
        fn = js_function(self.js, "adaptExample")
        self.assertIn("openAiDialog(", fn)
        self.assertIn("ex.text", fn)  # example text as context
        self.assertIn("Adapt this example query", fn)
        # and the AI dialog accepts a prefill (DAT-635 hook)
        ai_open = js_function(self.js, "openAiDialog")
        self.assertIn("prefill", ai_open)
        self.assertIn('id="ai-ask"', self.tpl)

    def test_built_index_html_is_in_sync(self):
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        built = (ROOT / "index.html").read_text()
        self.assertEqual(
            built,
            self.tpl.replace("__VIS__", vendor),
            "index.html is stale — run `make build` after editing index.template.html",
        )


if __name__ == "__main__":
    unittest.main()
