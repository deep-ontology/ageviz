"""DAT-633: edges coloured + labelled by relationship type, attributes on click.

Follows the template-parsing conventions of tests/test_label_contrast.py and
test_dat526_nav_filters.py: assertions read index.template.html (the sync test
elsewhere guarantees index.html is rebuilt from it).
"""

import re
import unittest
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent.parent / "index.template.html"


def template_js():
    t = TEMPLATE.read_text()
    m = re.search(r"<script>\n(.*?)\n</script>\n</body>", t, __import__("re").S)
    return m.group(1)


class TestEdgeTypeStyling(unittest.TestCase):
    def setUp(self):
        self.js = template_js()

    def test_edge_style_map_has_known_types_with_distinct_colours(self):
        self.assertIn("EDGE_STYLE", self.js)
        produced = re.search(r"PRODUCED:\s*\{color:\"(#[0-9a-f]{6})\"", self.js)
        addresses = re.search(r"ADDRESSES:\s*\{color:\"(#[0-9a-f]{6})\"", self.js)
        mutated = re.search(r"MUTATED_FROM:\s*\{color:\"(#[0-9a-f]{6})\"", self.js)
        self.assertTrue(produced and addresses and mutated, "known etypes must be mapped")
        self.assertNotEqual(produced.group(1), addresses.group(1))
        self.assertNotEqual(produced.group(1), mutated.group(1))

    def test_mutated_from_keeps_dash_signature(self):
        m = re.search(r"MUTATED_FROM:\s*\{color:\"#[0-9a-f]{6}\",\s*dashes:\[", self.js)
        self.assertTrue(m, "MUTATED_FROM must stay dashed")

    def test_unknown_types_hash_pick_from_edge_palette(self):
        self.assertIn("function edgeStyleOf", self.js)
        self.assertIn("EDGE_PALETTE", self.js)

    def test_styled_edge_uses_the_type_style_not_a_hardcoded_teal(self):
        self.assertNotIn('"#c9962c" : "#2a7f7f"', self.js)
        self.assertIn("edgeStyleOf(e.etype)", self.js)


class TestEdgeLabelsAndAttributes(unittest.TestCase):
    def setUp(self):
        self.js = template_js()

    def test_edge_label_is_the_relationship_type(self):
        self.assertIn('label:cell.label+(props.outcome?(" · "+props.outcome):"")', self.js)
        self.assertNotIn('label:props.outcome||""', self.js)

    def test_edge_hover_title_carries_the_properties(self):
        # build() edge creation: title = etype + pretty property JSON (300 cap)
        m = re.search(
            r'etype:cell\.label, title:cell\.label\+"\\n"\+JSON\.stringify\(props', self.js
        )
        self.assertTrue(m, "edge hover must include its attributes")

    def test_edge_click_opens_detail_panel_with_full_attributes(self):
        self.assertIn("function showDetailEdge", self.js)
        self.assertIn("p.edges && p.edges.length", self.js)
        # the panel body is the full property JSON, never truncated by the caller
        m = re.search(
            r"function showDetailEdge\(e\)\{.*?JSON\.stringify\(props,null,2\)",
            self.js,
            __import__("re").S,
        )
        self.assertTrue(m, "detail panel must render complete attribute JSON")


class TestEdgeLegendAndFilters(unittest.TestCase):
    def setUp(self):
        self.js = template_js()

    def test_state_tracks_hidden_edges(self):
        self.assertIn("hiddenEdges:{}", self.js)

    def test_legend_renders_per_etype_chips(self):
        self.assertIn("data-etype=", self.js)
        self.assertIn("edgeStyleOf(k)", self.js)

    def test_legend_click_toggles_edge_types(self):
        self.assertIn("state.hiddenEdges[ety]", self.js)

    def test_apply_view_hides_edges_of_hidden_types(self):
        self.assertIn("if(state.hiddenEdges[e.etype]) return;", self.js)

    def test_reset_view_clears_edge_filters_too(self):
        self.assertIn("state.hiddenLabels = {}; state.hiddenEdges = {};", self.js)


if __name__ == "__main__":
    unittest.main()
