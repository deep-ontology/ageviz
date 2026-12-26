"""DAT-625: server-enforced result caps on EVERY query path.

caps.py is the single source of truth (DEFAULT_ROW_LIMIT 200, MAX_ROW_LIMIT
1000, graph node/edge caps 500); app.py must route every query path through
it and clamp with a truncated notice — never an error.  /api/meta surfaces
the caps so clients can render honest "showing N of M" banners.
"""

import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402
import caps  # noqa: E402

V_QUERY_CYPHER = ("POST /api/query mode=cypher", lambda h, q: h._query(dict(q, mode="cypher")))
V_QUERY_SQL = ("POST /api/query mode=sql", lambda h, q: h._query(dict(q, mode="sql")))
V_GRAPHS = ("POST /api/graphs", lambda h, q: h._graphs())
ALL_QUERY_ENDPOINTS = [V_QUERY_CYPHER, V_QUERY_SQL, V_GRAPHS]


# ---------- harness ----------


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows
        self.executed = None
        self.description = [("col0",)] if rows else None

    def execute(self, sql, params=None):
        self.executed = sql

    def fetchall(self):
        return self._rows


class _FakeConn:
    def __init__(self, rows):
        self._cursor = _FakeCursor(rows)
        self.closed = 0

    def cursor(self):
        return self._cursor


class _FakeSession:
    def __init__(self, rows):
        self.conn = _FakeConn(rows)
        self.cfg = {"graph": "g", "host": "h", "user": "u"}
        self.lock = threading.Lock()

    def ensure_conn(self):
        return self.conn


class _CookieHeaders:
    def __init__(self, sid):
        self._sid = sid

    def get(self, name, default=None):
        if name == "Cookie":
            return f"agev_sid={self._sid}"
        return None


class _AuthCookieHeaders:
    """Headers carrying the DAT-622 login cookie (agev_auth)."""

    def __init__(self, sid):
        self._sid = sid

    def get(self, name, default=None):
        if name == "Cookie":
            return f"agev_auth={self._sid}"
        return None


def _handler_with_session(sid="sidsid", rows=()):
    app.SESSIONS[sid] = _FakeSession(list(rows))
    h = object.__new__(app.Handler)
    h.headers = _CookieHeaders(sid)
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    return h


def _vertex_rows(n):
    return [(f'{{"id": {i}, "label": "V", "properties": {{}}}}::vertex',) for i in range(n)]


class TestCapsModule(unittest.TestCase):
    def test_clamp_row_limit(self):
        self.assertEqual(caps.clamp_row_limit(None), 200)
        self.assertEqual(caps.clamp_row_limit("bogus"), 200)
        self.assertEqual(caps.clamp_row_limit(-5), 200)
        self.assertEqual(caps.clamp_row_limit(0), 0)
        self.assertEqual(caps.clamp_row_limit(50), 50)
        self.assertEqual(caps.clamp_row_limit(10_000), 1000)

    def test_clamp_cypher_tail_adds_default(self):
        tail, n = caps.clamp_cypher_limit_tail(["ORDER BY", " x"])
        self.assertEqual((tail, n), (["ORDER BY", " x", " LIMIT", " 200"], 200))

    def test_assemble_appends_default_limit_with_leading_space(self):
        # DAT-525 r2 (note E): the appended LIMIT keyword needs its own
        # leading space — direct segment concatenation otherwise produces
        # `RETURN nLIMIT 200`, a syntax error (the old DML write-probe
        # regressions were vacuous because of exactly this).
        names, alias_map, tail, stripped = app.parse_return("MATCH (n) RETURN n")
        head = app._split_head(stripped, tail)
        tail, n = caps.clamp_cypher_limit_tail(tail)
        text = app._assemble(head, tail, alias_map)
        self.assertTrue(text.endswith("RETURN n LIMIT 200"))
        self.assertNotIn("nLIMIT", text)
        self.assertEqual(n, 200)

    def test_clamp_cypher_tail_clamps_over_limit(self):
        tail, n = caps.clamp_cypher_limit_tail(["LIMIT", " 5000"])
        self.assertEqual(n, 1000)
        self.assertIn("1000", tail[1])
        self.assertNotIn("5000", tail[1])

    def test_clamp_cypher_tail_keeps_user_limit(self):
        tail, n = caps.clamp_cypher_limit_tail(["SKIP", " 5", "LIMIT", " 42"])
        self.assertEqual((n, tail[3]), (42, " 42"))

    def test_truncate_rows(self):
        kept, total, truncated = caps.truncate_rows(list(range(1201)))
        self.assertEqual((len(kept), total, truncated), (1000, 1201, True))

    def test_sql_top_level_limit_detection(self):
        self.assertFalse(caps.has_top_level_limit("SELECT * FROM t"))
        self.assertTrue(caps.has_top_level_limit("SELECT * FROM t LIMIT 10"))
        self.assertFalse(caps.has_top_level_limit("SELECT * FROM t WHERE s = 'LIMIT 1'"))
        self.assertFalse(caps.has_top_level_limit("-- LIMIT 9\nSELECT * FROM t"))
        self.assertFalse(caps.has_top_level_limit("SELECT * FROM (SELECT * FROM t LIMIT 5) x"))
        self.assertEqual(caps.sql_row_cap("SELECT * FROM t"), 200)
        self.assertEqual(caps.sql_row_cap("SELECT * FROM t LIMIT 999999"), 1000)

    def test_caps_are_the_single_source_of_truth(self):
        self.assertEqual(caps.DEFAULT_ROW_LIMIT, 200)
        self.assertEqual(caps.MAX_ROW_LIMIT, 1000)
        self.assertEqual(caps.GRAPH_NODE_CAP, 500)
        self.assertEqual(caps.GRAPH_EDGE_CAP, 500)


class TestCappedCypher(unittest.TestCase):
    def test_missing_limit_gets_default(self):
        _, text, n = app.capped_cypher("MATCH (n) RETURN n")
        self.assertTrue(text.endswith("LIMIT 200"))
        self.assertEqual(n, 200)

    def test_existing_limit_is_kept(self):
        _, text, n = app.capped_cypher("MATCH (n) RETURN n LIMIT 50")
        self.assertTrue(text.endswith("LIMIT 50"))
        self.assertEqual(n, 50)

    def test_over_limit_is_clamped(self):
        _, text, n = app.capped_cypher("MATCH (n) RETURN n LIMIT 99999")
        self.assertTrue(text.endswith("LIMIT 1000"))
        self.assertEqual(n, 1000)

    def test_order_by_aliases_still_rewrite(self):
        _, text, n = app.capped_cypher("MATCH (n) RETURN n.name AS name ORDER BY name LIMIT 99999")
        self.assertIn("ORDER BY n.name", text)
        self.assertNotIn("OORDER", text)
        self.assertTrue(text.startswith("MATCH (n)"))
        self.assertTrue(text.endswith("LIMIT 1000"))
        self.assertEqual(n, 1000)


class TestQueryPathsParametrised(unittest.TestCase):
    """One cap enforcement test per query path — every endpoint must clamp."""

    def setUp(self):
        app.SESSIONS.clear()

    def tearDown(self):
        app.SESSIONS.clear()

    def test_every_endpoint_clamps_with_truncated_notice(self):
        for name, call in ALL_QUERY_ENDPOINTS:
            with self.subTest(endpoint=name):
                h = _handler_with_session(rows=_vertex_rows(1500))
                # mode=sql needs a read-shaped statement (DAT-525 r2 allowlist)
                q = "SELECT v FROM t" if "mode=sql" in name else "MATCH (n) RETURN n"
                call(h, {"query": q, "graphs": None})
                self.assertEqual(len(h.sent), 1, f"{name}: no response")
                code, body = h.sent[0]
                self.assertEqual(code, 200)
                # query paths default to 200 when the query sets no limit;
                # the graph listing has no per-query limit so the hard max applies
                expected_cap = body.get("rowLimit", caps.MAX_ROW_LIMIT)
                self.assertLessEqual(body["rowCount"], caps.MAX_ROW_LIMIT)
                self.assertEqual(body["rowCount"], expected_cap)
                self.assertTrue(body["truncated"])
                self.assertEqual(body["totalRows"], 1500)
                self.assertIn(f"showing {expected_cap} of 1500", body["notice"])
                self.assertFalse(body.get("error"))

    def test_query_path_cypher_rewrites_limit_clause(self):
        h = _handler_with_session(rows=_vertex_rows(1500))
        h._query({"query": "MATCH (n) RETURN n LIMIT 99999", "mode": "cypher"})
        sql = h.sent[0][1]["sql"]
        self.assertIn("LIMIT 1000", sql)
        self.assertNotIn("99999", sql)

    def test_query_path_sql_without_limit_defaults(self):
        h = _handler_with_session(rows=_vertex_rows(300))
        h._query({"query": "SELECT * FROM some_table", "mode": "sql"})
        code, body = h.sent[0]
        self.assertEqual((code, body["rowCount"], body["truncated"]), (200, 200, True))
        self.assertEqual(body["rowLimit"], caps.DEFAULT_ROW_LIMIT)

    def test_query_path_sql_explicit_limit_respected(self):
        h = _handler_with_session(rows=_vertex_rows(500))
        h._query({"query": "SELECT * FROM some_table LIMIT 500", "mode": "sql"})
        self.assertEqual(h.sent[0][1]["rowCount"], 500)

    def test_small_results_are_not_flagged(self):
        h = _handler_with_session(rows=_vertex_rows(5))
        h._query({"query": "MATCH (n) RETURN n LIMIT 5", "mode": "cypher"})
        body = h.sent[0][1]
        self.assertFalse(body.get("truncated"))
        self.assertNotIn("notice", body)

    def test_meta_surfaces_caps(self):
        h = object.__new__(app.Handler)
        h.path = "/api/meta"
        h.headers = _AuthCookieHeaders("authsid")
        app.AUTH_SESSIONS["authsid"] = {
            "user": "tester",
            "expires": time.time() + 999,
        }
        try:
            h.sent = []
            h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
            h.do_GET()
        finally:
            app.AUTH_SESSIONS.pop("authsid", None)
        code, body = h.sent[0]
        self.assertEqual(code, 200)
        self.assertEqual(
            body["caps"],
            {
                "row_limit_default": 200,
                "row_limit_max": 1000,
                "graph_node_cap": 500,
                "graph_edge_cap": 500,
            },
        )


class TestFrontendCaps(unittest.TestCase):
    """The template must honour the caps served by /api/meta."""

    def setUp(self):
        self.tpl = (ROOT / "index.template.html").read_text()

    def test_meta_caps_feed_the_graph_builder(self):
        self.assertIn("/api/meta", self.tpl)
        self.assertIn("graph_node_cap", self.tpl)
        self.assertIn("graph_edge_cap", self.tpl)
        self.assertIn("build(rows, state.caps)", self.tpl)

    def test_showing_n_of_m_banner_exists(self):
        self.assertIn('id="graph-banner"', self.tpl)
        self.assertIn('"showing "+g.nodes.length+" of "+g.totalNodes+" nodes"', self.tpl)
        self.assertIn('"showing "+g.edges.length+" of "+g.totalEdges+" edges"', self.tpl)

    def test_truncated_row_notice_is_shown(self):
        self.assertIn("j.truncated", self.tpl)
        self.assertIn("j.totalRows", self.tpl)

    def test_built_index_html_is_in_sync(self):
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        built = (ROOT / "index.html").read_text()
        self.assertEqual(
            built,
            (ROOT / "index.template.html").read_text().replace("__VIS__", vendor),
            "index.html is stale — run `make build` after editing index.template.html",
        )


if __name__ == "__main__":
    unittest.main()
