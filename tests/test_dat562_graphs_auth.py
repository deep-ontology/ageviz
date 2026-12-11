"""DAT-562 regression: /api/graphs with no (or stale) session must 401, not 500.

The bug (measured on the deployed 0.1.1 pod): Handler._graphs() called
_session(create=True), which mints a fresh session whose .conn is None, then
passed it to _fetch_all -> NoneType.cursor AttributeError -> {"error": "'NoneType'
object has no attribute 'cursor'"} with HTTP 400 from the generic handler.
_query() already guarded the same shape; _graphs() must too.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402


class _NoCookieHeaders:
    def get(self, name, default=None):
        return None


class _StaleCookieHeaders:
    def get(self, name, default=None):
        if name == "Cookie":
            return "agev_sid=deadbeef-not-a-session"
        return None


def _bare_handler(headers):
    """Handler instance without running BaseHTTPRequestHandler.__init__."""
    h = object.__new__(app.Handler)
    h.headers = headers
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    return h


class TestGraphsNoSession(unittest.TestCase):
    def setUp(self):
        app.SESSIONS.clear()

    def tearDown(self):
        app.SESSIONS.clear()

    def test_no_cookie_returns_401_not_connected(self):
        h = _bare_handler(_NoCookieHeaders())
        h._graphs()
        self.assertEqual(h.sent, [(401, {"error": "not connected"})])

    def test_stale_cookie_returns_401_not_connected(self):
        h = _bare_handler(_StaleCookieHeaders())
        h._graphs()
        self.assertEqual(h.sent, [(401, {"error": "not connected"})])

    def test_no_cookie_does_not_mint_a_session(self):
        h = _bare_handler(_NoCookieHeaders())
        h._graphs()
        self.assertEqual(len(app.SESSIONS), 0)

    def test_query_guard_still_401s(self):
        h = _bare_handler(_NoCookieHeaders())
        h._query({})
        self.assertEqual(h.sent, [(401, {"error": "not connected"})])


if __name__ == "__main__":
    unittest.main()
