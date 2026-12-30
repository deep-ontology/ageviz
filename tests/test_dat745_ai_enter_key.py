"""Ticket DAT-745: the AI panel's Enter key must execute the AI call.

Reported 2026-12-29: typing in the "Ask the AI" textarea and pressing
Enter did nothing (only the Ask button submitted) — the textarea had no
keydown handler, so Enter just inserted a newline. The fix binds
Enter -> aiAsk() on #ai-ask (Shift+Enter keeps the newline), matching
standard chat UX; the Cypher editor's Ctrl+Enter binding is untouched.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TPL = (ROOT / "index.template.html").read_text()
BUILT = (ROOT / "index.html").read_text()


def _handler(src: str, name: str) -> str:
    m = re.search(
        r'\$\("ai-ask"\)\.addEventListener\("keydown",\s*'
        r"function\(e\)\{.*?\}\);",
        src,
        re.S,
    )
    assert m, f"ai-ask Enter handler missing in {name}"
    return m.group(0)


def test_enter_submits_ai_ask():
    for src, name in ((TPL, "index.template.html"), (BUILT, "index.html")):
        h = _handler(src, name)
        assert "aiAsk()" in h, name
        assert "!e.shiftKey" in h, name  # Shift+Enter stays a newline
        assert "preventDefault" in h, name


def test_ai_ask_still_wired_to_button_and_dialog():
    for src, name in ((TPL, "index.template.html"), (BUILT, "index.html")):
        assert '$("ai-go").onclick = aiAsk;' in src, name
        assert "function aiAsk()" in src, name


def test_cypher_editor_ctrl_enter_binding_unchanged():
    # the main query editor keeps its own Ctrl/Cmd+Enter binding
    m = re.search(r'\$\("query"\)\.addEventListener\("keydown".*?\};', TPL, re.S)
    assert m, "query editor keydown missing"
    assert '(e.ctrlKey||e.metaKey) && e.key==="Enter"' in m.group(0)
