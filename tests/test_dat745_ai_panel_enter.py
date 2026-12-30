"""DAT-745: Enter in the AI panel ask box submits the AI query call.

Bug: pressing Enter in the AGEViz AI dialog's #ai-ask textarea sent nothing
to /api/ai/query — only clicking the Ask button (#ai-go) worked, because no
keydown handler was wired to the textarea (the query editor has Ctrl+Enter,
the dialog input had nothing).

Expected behaviour: Enter submits through the SAME path as the Ask button
(aiAsk); Shift+Enter still inserts a newline; an IME composition
(isComposing) is never submitted mid-composition.

The handler logic is EXTRACTED from index.template.html and EXECUTED under
node (same approach as test_dat526_nav_filters) so the key handling is
behaviourally pinned, not just present; the one structural assert pins the
listener to the #ai-ask element (not the button, not the editor).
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


def run_node_js(script: str):
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(f"node failed: {r.stderr.strip()[:500]}")
    return json.loads(r.stdout.strip())


class TestAiAskEnterWiring(unittest.TestCase):
    """The listener must sit on the ask textarea and route to aiAsk()."""

    def setUp(self):
        self.src = template_source()

    def test_keydown_listener_attached_to_ask_textarea(self):
        self.assertIn('$("ai-ask").addEventListener("keydown", aiAskKeydown);', self.src)

    def test_handler_is_defined_and_targets_aiask_not_run(self):
        fn = extract_function(self.src, "aiAskKeydown")
        self.assertIn("aiAsk()", fn)
        self.assertNotIn("run(", fn)  # a suggestion is never executed from here

    def test_ask_button_still_wired(self):
        # the button path is unchanged; Enter simply shares it
        self.assertIn('$("ai-go").onclick = aiAsk;', self.src)

    def test_ask_textarea_is_still_the_dialog_input(self):
        self.assertIn('<textarea id="ai-ask"', self.src)


class TestAiAskKeydownBehaviour(unittest.TestCase):
    """aiAskKeydown is extracted from the template and executed under node."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("node") is None:
            raise unittest.SkipTest("node not available")
        cls.fn_src = extract_function(template_source(), "aiAskKeydown")

    def _drive(self, cases):
        cases_js = json.dumps(cases)
        harness = (
            "let calls = {prevent: 0, ask: 0};\n"
            "function aiAsk(){ calls.ask++; }\n"
            + self.fn_src
            + "\nfunction ev(o){ return {preventDefault: function(){ calls.prevent++; },"
            " key: o.key, shiftKey: o.shift, isComposing: o.comp}; }\n"
            "var out = [];\n"
            "var cases = " + cases_js + ";\n"
            "cases.forEach(function(o){\n"
            "  calls = {prevent: 0, ask: 0};\n"
            "  aiAskKeydown(ev(o));\n"
            "  out.push({prevent: calls.prevent, ask: calls.ask});\n"
            "});\n"
            "console.log(JSON.stringify(out));"
        )
        return run_node_js(harness)

    def test_enter_submits_via_aiask_and_prevents_newline(self):
        r = self._drive([{"key": "Enter"}])[0]
        self.assertEqual(r, {"prevent": 1, "ask": 1})

    def test_shift_enter_does_not_submit(self):
        r = self._drive([{"key": "Enter", "shift": True}])[0]
        self.assertEqual(r, {"prevent": 0, "ask": 0})

    def test_ime_composition_enter_does_not_submit(self):
        r = self._drive([{"key": "Enter", "comp": True}])[0]
        self.assertEqual(r, {"prevent": 0, "ask": 0})

    def test_other_keys_are_ignored(self):
        r = self._drive([{"key": "a"}, {"key": "Escape"}, {"key": "Tab"}])
        self.assertEqual(r, [{"prevent": 0, "ask": 0}] * 3)

    def test_enter_with_explicit_false_modifiers_submits(self):
        r = self._drive([{"key": "Enter", "shift": False, "comp": False}])[0]
        self.assertEqual(r, {"prevent": 1, "ask": 1})

    def test_only_enter_rows_submit_in_a_mixed_batch(self):
        r = self._drive(
            [
                {"key": "Enter"},
                {"key": "Enter", "shift": True},
                {"key": "x"},
                {"key": "Enter", "comp": True},
                {"key": "Enter"},
            ]
        )
        self.assertEqual([x["ask"] for x in r], [1, 0, 0, 0, 1])


if __name__ == "__main__":
    unittest.main()
