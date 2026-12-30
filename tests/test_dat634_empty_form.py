"""DAT-634: the connect form starts empty.

- no value= defaults on any connect or login input (placeholders stay)
- no personal values anywhere in the repo (shipped code AND tests, except the
  audit needles defined in this file itself)
- saved servers restore ONLY on an explicit click of a sidebar entry: page
  load renders an empty form and never fills it or connects from the vault
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TPL = ROOT / "index.template.html"
BUILT = ROOT / "index.html"
LOGIN = ROOT / "login.html"

# Personal values that must never ship (DAT-634 audit). Case-insensitive for
# names/hosts, exact for the raw IPs. The only file allowed to contain them is
# this audit itself.
PERSONAL_NEEDLES = [
    "ibrahim",
    "topal",
    "100.81.59.124",
    "72.61.231.80",
    "mystocks",
    "hermes_memory",
]
AUDIT_EXCLUDED = {Path(__file__).resolve()}  # the needles live here by design
# DAT-745 follow-up: .env.local is the gitignored local deployment env on
# Ibrahim's box (his host/user paths live there by design; never committed).
# Without this exclusion the privacy audit fails on every local test run.
AUDIT_EXCLUDED.add(ROOT / ".env.local")
SCAN_SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"}


def js_function(source, name):
    """Extract a top-level (in-IIFE) `function name(){...}` body by brace matching."""
    m = re.search(r"function " + re.escape(name) + r"\s*\(", source)
    if m is None:
        raise AssertionError(f"function {name} not found")
    i = source.index("{", m.end() - 1)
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


class TestConnectFormStartsEmpty(unittest.TestCase):
    def setUp(self):
        self.tpl = TPL.read_text()

    def test_no_value_defaults_on_connect_inputs(self):
        for doc, name in ((self.tpl, "index.template.html"), (BUILT.read_text(), "index.html")):
            for tag in re.findall(r"<input\b[^>]*>", doc):
                self.assertNotIn(
                    "value=", tag, f"{name}: input tag carries a value= default: {tag}"
                )

    def test_connect_inputs_keep_placeholders(self):
        self.assertIn('id="c-host" placeholder="server address"', self.tpl)
        self.assertIn('id="c-port" placeholder="5432"', self.tpl)
        self.assertIn('id="c-db" placeholder="database name"', self.tpl)
        self.assertIn('id="c-user" placeholder="user name"', self.tpl)
        self.assertIn('id="c-pw" type="password" placeholder="secret"', self.tpl)

    def test_login_page_starts_empty(self):
        doc = LOGIN.read_text()
        for tag in re.findall(r"<input\b[^>]*>", doc):
            self.assertNotIn("value=", tag, f"login.html: input carries a value= default: {tag}")

    def test_built_index_in_sync_with_template(self):
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        self.assertEqual(BUILT.read_text(), self.tpl.replace("__VIS__", vendor))


class TestNoPersonalValues(unittest.TestCase):
    def _iter_repo_files(self):
        for p in ROOT.rglob("*"):
            if not p.is_file():
                continue
            if any(part in SCAN_SKIP_DIRS for part in p.parts):
                continue
            if p.resolve() in AUDIT_EXCLUDED:
                continue
            yield p

    def test_repo_is_free_of_personal_values(self):
        bad = []
        for p in self._iter_repo_files():
            try:
                text = p.read_bytes().decode("utf-8", "replace")
            except OSError:
                continue
            lowered = text.lower()
            for needle in PERSONAL_NEEDLES:
                if needle.lower() in lowered:
                    bad.append(f"{p.relative_to(ROOT)} contains {needle!r}")
        self.assertEqual(bad, [], "personal values found in the repo:\n" + "\n".join(bad))


class TestSavedServersRestoreOnlyOnClick(unittest.TestCase):
    def setUp(self):
        self.js = TPL.read_text().split("<script>")[2]

    def test_load_connections_only_renders_the_list(self):
        body = js_function(self.js, "loadConnections")
        self.assertNotIn("fillConnInputs", body)
        self.assertNotIn("connect(", body)
        self.assertNotIn(".value", body)  # no form field is touched on load
        self.assertIn("renderSaved", body)  # it renders the sidebar, nothing else

    def _enclosing_function(self, pos):
        """Name of the function definition most recently declared before pos."""
        decls = re.finditer(r"function ([A-Za-z_$][\w$]*)\s*\(", self.js[:pos])
        last = None
        for m in decls:
            last = m.group(1)
        return last

    def test_fill_inputs_only_reachable_from_click_paths(self):
        # every call site of fillConnInputs must sit inside one of the two
        # click-only paths (sidebar entry click / right-click or button edit),
        # never in the page-load bootstrap
        callers = set()
        for m in re.finditer(r"(?<!function )fillConnInputs\(", self.js):
            caller = self._enclosing_function(m.start())
            if caller == "fillConnInputs":
                continue  # its own definition
            callers.add(caller)
        self.assertEqual(
            callers,
            {"oneClickConnect", "openConnDialog"},
            "fillConnInputs reachable from a non-click path",
        )

    def test_one_click_connect_wired_to_sidebar_click_only(self):
        self.assertIn("main.onclick = function(){ oneClickConnect(s.name); };", self.js)
        # its only caller is the sidebar entry click handler in renderSaved
        for m in re.finditer(r"(?<!function )oneClickConnect\(", self.js):
            self.assertEqual(self._enclosing_function(m.start()), "renderSaved")
        # no load-time bootstrap call
        boot = self.js[self.js.index('tab("graph");') :]
        self.assertNotIn("oneClickConnect", boot)
        self.assertNotIn("fillConnInputs", boot)

    def test_open_conn_dialog_is_click_only(self):
        for m in re.finditer(r"(?<!function )openConnDialog\(", self.js):
            start = self.js.rfind("\n", 0, m.start()) + 1
            line = self.js[start : self.js.index("\n", m.end())]
            ok = self._enclosing_function(m.start()) == "renderSaved" or (
                ".onclick" in line or ".oncontextmenu" in line
            )
            self.assertTrue(ok, "openConnDialog reachable from a non-click path: " + line)

    def test_vault_data_never_touches_localstorage_connect_fields(self):
        # the only localStorage use is per-label colours, not connection fields
        for m in re.finditer(r'localStorage\.(get|set)Item\("([^"]+)', self.js):
            self.assertTrue(m.group(2).startswith("ageviz:colours:"), m.group(2))


if __name__ == "__main__":
    unittest.main()
