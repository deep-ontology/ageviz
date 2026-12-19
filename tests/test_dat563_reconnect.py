"""DAT-563 regression: a dead remote-DB connection must not kill the viewer.

The remote DB is reached through an SSH port-forward that restarts independently
of this app.  Before the fix, a dropped tunnel left Session.conn permanently
broken: every later /api/query and /api/graphs failed until the browser session
was manually re-created.  Now ensure_conn() reconnects from the stored config
and _retry_operational() retries once when the socket dies mid-flight.

These tests fake the tunnel drop with a scripted FakeConn: the first execute
raises psycopg2.OperationalError ("tunnel went away"), and app.connect_db is
patched to hand out a fresh FakeConn as the re-established tunnel.
"""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psycopg2  # noqa: E402
import app  # noqa: E402

CFG = {"host": "bastion-forwarded", "port": 5432, "database": "demo",
       "user": "viewer", "password": "pw", "graph": "g"}
QUERY = {"query": "MATCH (n) RETURN n", "graph": "g"}


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = None

    def execute(self, sql, params=None):
        self.conn.executed.append(sql)
        if self.conn.err is not None:
            raise self.conn.err
        if self.conn.fail_next:
            self.conn.fail_next = False
            raise psycopg2.OperationalError("SSL SYSCALL error: EOF detected")
        self.description = [("name",)]

    def fetchall(self):
        return [("g1",), ("g2",)]


class FakeConn:
    def __init__(self, fail_next=False, err=None):
        self.closed = 0
        self.fail_next = fail_next
        self.err = err
        self.executed = []
        self.close_calls = 0

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        self.close_calls += 1
        self.closed = 1


class _CookieHeaders:
    def __init__(self, sid):
        self.sid = sid

    def get(self, name, default=None):
        if name == "Cookie":
            return f"agev_sid={self.sid}"
        return None


def _bare_handler(sid):
    h = object.__new__(app.Handler)
    h.headers = _CookieHeaders(sid)
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    return h


def _make_session(conn):
    sid = "sess-" + str(id(conn))
    sess = app.Session()
    sess.conn = conn
    sess.cfg = dict(CFG)
    app.SESSIONS[sid] = sess
    return sid, sess


class TestDurableConnection(unittest.TestCase):
    def setUp(self):
        app.SESSIONS.clear()

    def tearDown(self):
        app.SESSIONS.clear()

    def _patch_connect(self, conns):
        """Patch app.connect_db to hand out the given FakeConns in order."""
        record = []
        def fake_connect(cfg):
            record.append(dict(cfg))
            return conns.pop(0)
        return mock.patch.object(app, "connect_db", side_effect=fake_connect), record

    def test_query_survives_tunnel_drop_midflight(self):
        dead = FakeConn(fail_next=True)   # healthy socket, dies on execute
        fresh = FakeConn()
        sid, sess = _make_session(dead)
        p, record = self._patch_connect([fresh])
        with p:
            h = _bare_handler(sid)
            h._query(QUERY)
        self.assertEqual(len(h.sent), 1)
        code, body = h.sent[0]
        self.assertEqual(code, 200)
        self.assertEqual(body["rowCount"], 2)
        self.assertIs(sess.conn, fresh)
        self.assertEqual(dead.close_calls, 1)
        self.assertEqual(record, [CFG])
        self.assertTrue(any("cypher('g'" in s for s in fresh.executed))

    def test_query_reconnects_when_conn_already_dead(self):
        dead = FakeConn()
        dead.closed = 1                 # tunnel died between requests
        fresh = FakeConn()
        sid, _ = _make_session(dead)
        p, record = self._patch_connect([fresh])
        with p:
            h = _bare_handler(sid)
            h._query(QUERY)
        self.assertEqual(h.sent[0][0], 200)
        self.assertEqual(record, [CFG])
        self.assertEqual(h.sent[0][1]["rows"], [{"name": "g1"}, {"name": "g2"}])

    def test_graphs_reconnects_after_tunnel_drop(self):
        dead = FakeConn(fail_next=True)
        fresh = FakeConn()
        sid, sess = _make_session(dead)
        p, record = self._patch_connect([fresh])
        with p:
            h = _bare_handler(sid)
            h._graphs()
        self.assertEqual(h.sent, [(200, {"graphs": ["g1", "g2"], "graph": "g",
                                         "rowCount": 2})])
        self.assertIs(sess.conn, fresh)
        self.assertEqual(record, [CFG])

    def test_reconnect_failure_propagates_and_leaves_conn_none(self):
        dead = FakeConn(fail_next=True)
        sid, sess = _make_session(dead)
        record = []
        def failing_connect(cfg):
            record.append(dict(cfg))
            raise psycopg2.OperationalError("could not connect to server")
        with mock.patch.object(app, "connect_db", side_effect=failing_connect):
            h = _bare_handler(sid)
            with self.assertRaises(psycopg2.OperationalError):
                h._query(QUERY)
        self.assertEqual(len(record), 1)   # only the reconnect attempt: the
        # first execute reused the cached (then-healthy-looking) connection
        self.assertIsNone(sess.conn)

    def test_session_without_config_still_401s(self):
        sid = "sess-cfgless"
        sess = app.Session()
        app.SESSIONS[sid] = sess
        with mock.patch.object(app, "connect_db") as m:
            h = _bare_handler(sid)
            h._query({})
            h._graphs()
            m.assert_not_called()
        self.assertEqual(h.sent[0], (401, {"error": "not connected"}))

    def test_non_connection_errors_are_not_swallowed(self):
        conn = FakeConn(err=psycopg2.ProgrammingError("syntax error at or near \"X\""))
        sid, _ = _make_session(conn)
        def fake_connect(cfg):
            raise AssertionError("must not reconnect for a non-connection error")
        with mock.patch.object(app, "connect_db", side_effect=fake_connect):
            h = _bare_handler(sid)
            with self.assertRaises(psycopg2.ProgrammingError):
                h._query(QUERY)
        self.assertIs(sess_conn_of(sid), conn)
        self.assertEqual(conn.close_calls, 0)


def sess_conn_of(sid):
    return app.SESSIONS[sid].conn


if __name__ == "__main__":
    unittest.main()
