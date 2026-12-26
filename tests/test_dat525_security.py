"""DAT-525: security & session hardening.

Covers the request-hardening layer added on top of the DAT-622 auth gate:

  - CSRF double-submit token must be present and match the agev_csrf cookie
    on every state-changing request (POST/DELETE); GET routes exempt;
    /api/login exempt per SECURITY.md A2b (documented residual risk).
  - Per-IP fixed-window rate limiter on POST/DELETE: trips at RATE_LIMIT,
    answers 429 + Retry-After, resets after RATE_WINDOW, isolated per IP,
    and wired on DELETE too.
  - Request body cap (MAX_BODY) enforced in _body() before the socket is
    read; do_POST answers 413 and never reads the socket.
  - Secure flag on cookies over TLS (X-Forwarded-Proto: https or an
    SSLSocket peer); HttpOnly/SameSite=Lax preserved; the CSRF cookie is
    issued on the entry GETs and stays JS-readable (no HttpOnly).
  - Credential-leak audit: connect responses carry no password anywhere;
    request logging is suppressed entirely (Handler.log_message).
  - Read-only query mode: _query_guard runs on the FINAL SQL (after the
    cypher $$ wrapper is applied) with a PostgreSQL-faithful lexer
    (_scan_sql): one statement per request (a `;` outside literals/comments
    would run a second statement under psycopg2's simple protocol; a
    trailing separator followed only by whitespace/comments is fine),
    transaction-control and side-effect words rejected wherever PostgreSQL
    would treat them as code (E'...' backslash escapes, nested
    /* */ comments, $ inside identifiers all lexed like PostgreSQL;
    U& literals, non-ASCII outside literals and odd-backslash-before-quote
    strings fail closed in r3),
    "quoted" function-call bypasses ("set_config"(...)) rejected, and
    leading keywords allowlisted (SELECT/WITH/VALUES/TABLE/SHOW; EXPLAIN
    [ANALYZE] over an allowlisted statement); the cypher body is wrapped in
    a random dollar tag (_dollar_tag) a user-supplied $$ cannot close;
    run_readonly_query wraps the single statement in BEGIN READ ONLY ...
    ROLLBACK (so a submitted query cannot end the transaction and write);
    the AGEV_QUERY_ALLOWLIST hook rejects non-matching queries before any
    DB access.
  - Lazy session reaper: an expired login session prunes its linked DB
    session (explicit disconnect), idle DB sessions close past SESSION_TTL,
    untracked placeholders are left alone, and close() runs outside LOCK.
  - Request framing (DAT-525 r2): an unconsumed request body, a negative or
    unparseable Content-Length, or a Transfer-Encoding request closes the
    connection with the response (no request smuggling); verified over real
    sockets against a real ThreadingHTTPServer.
  - Rate buckets are hard-capped (map cannot grow without bound).

Drives the real Handler via the bare-handler convention (object.__new__,
stubbed headers/_send/_body) from test_dat622/test_dat623; stubs sit at
the I/O edges (cursor/fetchall) so the real guard/wrapper/handler code
runs.  Framing tests bind a real server on an ephemeral port.
"""

import contextlib
import io
import json
import re
import socket
import ssl
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402

TOKEN = "tok-good-1"


class _Clock:
    """Fake clock: app._now is swapped for the instance; advance() moves it."""

    def __init__(self, t=1_000_000.0):
        self.t = float(t)

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class _Headers:
    """Request headers with independently controllable parts.

    cookie / csrf token / forwarded proto / content length can be set per
    test, so mismatch and absence cases are easy to construct.
    """

    def __init__(self, cookie=None, token=None, proto=None, length=None):
        self.cookie = cookie
        self.token = token
        self.proto = proto
        self.length = length

    def get(self, name, default=None):
        if name == "Cookie":
            return self.cookie if self.cookie else default
        if name == "X-CSRF-Token":
            return self.token if self.token else default
        if name == "X-Forwarded-Proto":
            return self.proto if self.proto else default
        if name == "Content-Length":
            return str(self.length) if self.length is not None else default
        return default


class _GuardEnv(unittest.TestCase):
    """Isolates the process-global state the hardening layer touches."""

    def setUp(self):
        self._clean()
        self.clock = _Clock()
        for p in (
            mock.patch.object(app, "_now", self.clock),
            mock.patch.object(app, "AUTH_ENABLED", True),
        ):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._clean()

    @staticmethod
    def _clean():
        app.AUTH_SESSIONS.clear()
        app.SESSIONS.clear()
        app.RATE_BUCKETS.clear()

    def _seed_auth(self, sid="authsid", ttl=1000):
        app.AUTH_SESSIONS[sid] = {"user": "u", "expires": self.clock.t + ttl}
        return f"agev_auth={sid}; agev_csrf={TOKEN}"

    def _seed_db_session(self, dbsid="dbsid", auth_sid="authsid", cfg=None):
        sess = app.Session()
        sess.auth_sid = auth_sid
        sess.last_used = self.clock.t
        sess.cfg = cfg
        sess.conn = _FakeConn()
        app.SESSIONS[dbsid] = sess
        return sess


def _handler(
    path,
    cookie=None,
    token=TOKEN,
    proto=None,
    body=None,
    ip="10.9.9.9",
    command="POST",
):
    """Bare Handler, stubbed _send recording code/body/extra; stubbed _body
    when body is given (otherwise the real _body runs against h.rfile)."""
    h = object.__new__(app.Handler)
    h.path = path
    h.command = command
    h.headers = _Headers(cookie=cookie, token=token, proto=proto)
    h.client_address = (ip, 0)
    h.sent = []

    def _send(code, obj, *a, **kw):
        h.sent.append({"code": code, "body": obj, "extra": kw.get("extra")})

    h._send = _send
    if body is not None:
        h._body = lambda: body
    return h


def _wire_handler(path="/", cookie=None, proto=None, ip="10.9.9.9"):
    """Bare handler with the REAL _send; the wire methods are stubbed to
    record (header, value) pairs so the Set-Cookie logic in _send runs."""
    h = object.__new__(app.Handler)
    h.path = path
    h.command = "GET"
    h.headers = _Headers(cookie=cookie, proto=proto)
    h.client_address = (ip, 0)
    h.wfile = io.BytesIO()
    h.wire = []
    h.codes = []

    def _resp(code):
        h.codes.append(code)

    def _hdr(k, v):
        h.wire.append((k, v))

    h.send_response = _resp
    h.send_header = _hdr
    h.end_headers = lambda: None
    return h


def _csrf_cookies(h):
    """Set-Cookie values from the real _send that set the agev_csrf cookie."""
    return [v for (k, v) in h.wire if k == "Set-Cookie" and v.startswith("agev_csrf=")]


class _FakeConn:
    """DB connection stand-in: records executed SQL, satisfies ensure_conn
    (closed == False) and Session.close() (close() observable)."""

    def __init__(self, fail_on=None):
        self.executed = []
        self.closed = False
        self.close_calls = 0
        self._fail = fail_on

    def cursor(self):
        return _FakeCursor(self)

    def close(self):
        self.closed = True
        self.close_calls += 1

    def fail_on(self, marker):
        """Make execute() raise when the statement contains marker."""
        self._fail = marker
        return self


class _FakeCursor:
    def __init__(self, conn):
        self._conn = conn
        self.description = None
        self._rows = []

    def execute(self, sql, *a):
        self._conn.executed.append(sql)
        if self._conn._fail and self._conn._fail in sql:
            raise RuntimeError("injected db failure")
        s = str(sql)
        if "ag_graph" in s:
            self.description = [("name",)]
            self._rows = [("g1",)]
        elif s.lstrip().upper().startswith("SELECT 1"):
            self.description = [("n",)]
            self._rows = [(1,)]

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return None


class TestCsrf(_GuardEnv):
    """CSRF double-submit token on state-changing requests."""

    def test_missing_token_rejected(self):
        cookie = self._seed_auth()
        h = _handler("/api/disconnect", cookie=cookie, token=None)
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 403)
        self.assertEqual(h.sent[0]["body"]["error"], "missing or bad CSRF token")
        self.assertIn("authsid", app.AUTH_SESSIONS)  # route never ran

    def test_wrong_token_rejected(self):
        cookie = self._seed_auth()
        h = _handler("/api/disconnect", cookie=cookie, token="WRONG")
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 403)
        self.assertIn("authsid", app.AUTH_SESSIONS)

    def test_valid_pair_runs_the_route(self):
        self._seed_db_session(cfg={"graph": "g"})
        cookie = self._seed_auth() + "; agev_sid=dbsid"
        h = _handler("/api/disconnect", cookie=cookie)
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertNotIn("dbsid", app.SESSIONS)

    def test_get_routes_exempt(self):
        cookie = self._seed_auth()
        h = _handler("/api/config", cookie=cookie, token=None, command="GET")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)

    def test_open_mode_still_gated(self):
        p = mock.patch.object(app, "AUTH_ENABLED", False)
        p.start()
        self.addCleanup(p.stop)
        h = _handler("/api/disconnect", cookie="agev_sid=dbsid", token=None)
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 403)

    def test_login_exempt_per_threat_model(self):
        p = mock.patch.object(app, "AUTH_ENABLED", False)
        p.start()
        self.addCleanup(p.stop)
        h = _handler("/api/login", cookie=None, token=None, body={})
        h.do_POST()
        # reached the login branch (400 open-mode) without any CSRF token —
        # the documented A2b exemption, not an accidental hole
        self.assertEqual(h.sent[0]["code"], 400)
        self.assertEqual(h.sent[0]["body"]["error"], "authentication disabled (open mode)")


class TestCsrfIssuance(_GuardEnv):
    """The real _send mints the agev_csrf cookie on the entry GETs."""

    def test_entry_get_issues_readable_cookie(self):
        self._seed_auth()
        h = _wire_handler("/", cookie="agev_auth=authsid")
        h.do_GET()
        cookies = _csrf_cookies(h)
        self.assertEqual(len(cookies), 1)
        self.assertIn("Path=/", cookies[0])
        self.assertIn("SameSite=Lax", cookies[0])
        self.assertNotIn("HttpOnly", cookies[0])  # frontend must read it

    def test_no_reissue_when_cookie_already_present(self):
        cookie = self._seed_auth() + f"; agev_csrf={TOKEN}"
        h = _wire_handler("/", cookie=cookie)
        h.do_GET()
        self.assertEqual(_csrf_cookies(h), [])

    def test_login_page_issues_too(self):
        h = _wire_handler("/login")
        h.do_GET()
        self.assertEqual(len(_csrf_cookies(h)), 1)

    def test_api_gets_never_issue(self):
        cookie = self._seed_auth()
        h = _wire_handler("/api/config", cookie=cookie)
        h.do_GET()
        self.assertEqual(_csrf_cookies(h), [])


class TestSecureCookieFlag(_GuardEnv):
    """Secure under TLS (X-Forwarded-Proto or SSLSocket); Lax/HttpOnly kept."""

    def test_attrs_off_tls(self):
        h = _wire_handler()
        self.assertEqual(h._cookie_attrs(), "Path=/; HttpOnly; SameSite=Lax")
        self.assertEqual(h._cookie_attrs(httponly=False), "Path=/; SameSite=Lax")

    def test_attrs_tls_via_forwarded_header(self):
        h = _wire_handler(proto="https")
        self.assertEqual(h._cookie_attrs(), "Path=/; HttpOnly; SameSite=Lax; Secure")
        self.assertEqual(h._cookie_attrs(httponly=False), "Path=/; SameSite=Lax; Secure")

    def test_tls_via_ssl_socket(self):
        class _FakeSSLSocket:
            pass

        h = _wire_handler()
        self.assertFalse(h._is_tls())
        with mock.patch.object(ssl, "SSLSocket", _FakeSSLSocket):
            h.connection = _FakeSSLSocket()
            self.assertTrue(h._is_tls())

    def test_entry_get_marks_csrf_cookie_secure_under_tls(self):
        self._seed_auth()
        h = _wire_handler("/", cookie="agev_auth=authsid", proto="https")
        h.do_GET()
        cookies = _csrf_cookies(h)
        self.assertEqual(len(cookies), 1)
        self.assertIn("Secure", cookies[0])
        self.assertNotIn("HttpOnly", cookies[0])

    def test_logout_expires_cookies_secure_under_tls(self):
        sess = self._seed_db_session()
        conn = sess.conn
        cookie = self._seed_auth() + "; agev_sid=dbsid"
        h = _handler("/api/logout", cookie=cookie, proto="https")
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 200)
        extras = [v for (k, v) in (h.sent[0]["extra"] or []) if k == "Set-Cookie"]
        self.assertEqual(len(extras), 2)  # auth + db session cookies
        for c in extras:
            for attr in ("Secure", "HttpOnly", "SameSite=Lax", "Max-Age=0"):
                self.assertIn(attr, c)
        self.assertNotIn("dbsid", app.SESSIONS)
        self.assertEqual(conn.close_calls, 1)


class TestRateLimit(_GuardEnv):
    """Per-IP fixed-window limiter on POST and DELETE."""

    def _post(self, ip, cookie):
        h = _handler("/api/disconnect", cookie=cookie, token=TOKEN, ip=ip)
        h.do_POST()
        return h.sent[-1]["code"], h.sent[-1]

    def test_trips_and_resets_after_window(self):
        p = mock.patch.object(app, "RATE_LIMIT", 3)
        p.start()
        self.addCleanup(p.stop)
        cookie = self._seed_auth()
        for _ in range(3):
            code, _ = self._post("203.0.113.7", cookie)
            self.assertEqual(code, 200)
        code, sent = self._post("203.0.113.7", cookie)
        self.assertEqual(code, 429)
        self.assertEqual(sent["body"]["error"], "rate limit exceeded")
        self.assertIn("Retry-After", sent["extra"])
        self.clock.advance(app.RATE_WINDOW)
        code, _ = self._post("203.0.113.7", cookie)
        self.assertEqual(code, 200)

    def test_per_ip_isolation(self):
        p = mock.patch.object(app, "RATE_LIMIT", 1)
        p.start()
        self.addCleanup(p.stop)
        cookie = self._seed_auth()
        code, _ = self._post("203.0.113.7", cookie)
        self.assertEqual(code, 200)
        code, _ = self._post("198.51.100.9", cookie)
        self.assertEqual(code, 200)  # other IP unaffected
        code, _ = self._post("203.0.113.7", cookie)
        self.assertEqual(code, 429)

    def test_delete_is_limited_too(self):
        p = mock.patch.object(app, "RATE_LIMIT", 1)
        p.start()
        self.addCleanup(p.stop)
        cookie = self._seed_auth()
        h = _handler("/api/whatever", cookie=cookie, command="DELETE")
        h.do_DELETE()
        self.assertEqual(h.sent[0]["code"], 404)
        h2 = _handler("/api/whatever", cookie=cookie, command="DELETE")
        h2.do_DELETE()
        self.assertEqual(h2.sent[0]["code"], 429)


class TestBodyCap(_GuardEnv):
    """MAX_BODY enforced in _body() before the socket is read."""

    def test_over_cap_answered_413_without_reading_socket(self):
        p = mock.patch.object(app, "MAX_BODY", 10)
        p.start()
        self.addCleanup(p.stop)
        cookie = self._seed_auth()
        h = _handler("/api/query", cookie=cookie)  # real _body, stubbed headers
        h.headers.length = 11
        h.rfile = io.BytesIO(b"NEVER-READ")
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 413)
        self.assertIn("exceeds", h.sent[0]["body"]["error"])
        self.assertEqual(h.rfile.tell(), 0)  # body never read from the socket

    def test_at_cap_passes_the_cap_check(self):
        p = mock.patch.object(app, "MAX_BODY", 10)
        p.start()
        self.addCleanup(p.stop)
        cookie = self._seed_auth()
        h = _handler("/api/query", cookie=cookie)
        h.headers.length = 2
        h.rfile = io.BytesIO(b"{}")
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 401)  # past the cap check, not connected
        self.assertEqual(h.sent[0]["body"]["error"], "not connected")

    def test_body_unit_edges(self):
        h = _handler("/api/query")
        h.headers.length = 0
        self.assertEqual(h._body(), {})
        h.headers.length = 7
        h.rfile = io.BytesIO(b'{"a":1}')
        self.assertEqual(h._body(), {"a": 1})
        p = mock.patch.object(app, "MAX_BODY", 10)
        p.start()
        self.addCleanup(p.stop)
        h.headers.length = 11
        with self.assertRaises(app._BodyTooLarge):
            h._body()


class TestQueryGuard(unittest.TestCase):
    """_query_guard runs on the FINAL SQL; one statement; word/quoted-call
    checks; read-shaped leading-keyword allowlist."""

    # the reviewer's confirmed B1 sql-mode payloads (guard must reject)
    B1_ESTRING = (
        "SELECT E'\\''; COMMIT; BEGIN READ WRITE; CREATE TABLE public.pwn (x int);"
        " COMMIT; SELECT 1 --'"
    )
    B1_DOLLAR_IDENT = (
        "SELECT 1 AS a$$; COMMIT; BEGIN READ WRITE; CREATE TABLE public.pwn (x int);"
        " COMMIT; SELECT 1 --$$"
    )
    B1_NESTED_COMMENT = (
        "/* /* */ ' */; COMMIT; BEGIN READ WRITE; CREATE TABLE public.pwn (x int);"
        " COMMIT; SELECT 1 --'"
    )

    REJECTED = [
        # transaction control / side effects, plain and hidden
        "COMMIT",
        "commit",
        "  commit ;",
        "ROLLBACK",
        "ABORT",
        "END",
        "END; SELECT 1",
        "SELECT 1; COMMIT",
        "SELECT 1;\nROLLBACK",
        "SET default_transaction_read_only = off",
        "SELECT set_config('search_path', 'x', false)",
        "COPY g TO PROGRAM 'sh -c x'",
        "COPY g TO '/tmp/out.csv'",
        "SELECT lo_import('/etc/passwd')",
        "SELECT lo_export(0, '/tmp/x')",
        "SELECT 1;\n-- comment\nCOMMIT",
        # B1 reviewer payloads: the lexer must agree with PostgreSQL
        B1_ESTRING,
        B1_DOLLAR_IDENT,
        B1_NESTED_COMMENT,
        # one statement per request (simple protocol)
        "SELECT 1; SELECT 2",
        "SELECT 1; 2",
        "SELECT 1;;",
        "SELECT 1; /* c */ SELECT 2",
        # quoted function-call bypasses
        "SELECT \"set_config\"('default_transaction_read_only', 'off', false)",
        "SELECT \"lo_export\"(0, '/tmp/x')",
        "SELECT pg_catalog.\"lo_import\"('/etc/passwd')",
        # DAT-525 r3: U& literals fail closed (UESCAPE can set any escape
        # char; the lexer cannot be faithful to every form).  Moved here
        # from ALLOWED — see the comment there.
        "SELECT U&'d\\0064ta'",
        "SELECT U&\"\006co_export\"(1,'/tmp/x')",
        # leading-keyword allowlist: DO/DML/DDL never parse
        "DO $$ BEGIN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''id'''; END $$",
        "DO $$ BEGIN EXECUTE 'COPY (SELECT 1) TO PROGRAM ''id'''; END $$; SELECT 1",
        "INSERT INTO t VALUES (1)",
        "CREATE TABLE t (x int)",
        "DROP TABLE t",
        "EXPLAIN DELETE FROM t",
        "EXPLAIN",
    ]

    ALLOWED = [
        "SELECT 1",
        "SELECT 'please commit later'",
        "SELECT 'it''s commit time'",
        "SELECT E'it''s fine'",
        "SELECT E'\\''",
        # DAT-525 r3: U&'d\0064ta' was ALLOWED in r2, but UESCAPE can set any
        # escape character, so the lexer cannot be faithful to every U& form.
        # r3 fail-closes ALL U& literals (moved to REJECTED below); benign
        # Unicode-escape strings are the accepted usability trade-off.
        "-- commit\nSELECT 1",
        "/* commit */ SELECT 1",
        "/* /* x */ */ SELECT 1",
        "SELECT $tag$ COMMIT inside $tag$",
        "SELECT $$ COMMIT $$",
        "SELECT CASE WHEN true THEN 1 END",
        "SELECT * FROM end(v)",
        "SELECT COMMITTEE",
        "SELECT 1 AS a$$",
        'SELECT 1 AS "copy"',
        'SELECT 1 AS "Program"',
        "SELECT 1;",
        "SELECT 1; ",
        "SELECT 1; -- done",
        "EXPLAIN SELECT 1",
        "EXPLAIN ANALYZE SELECT 1",
        "TABLE t",
        "SHOW all",
        "VALUES (1)",
        "WITH t AS (SELECT 1) SELECT * FROM t",
    ]

    def test_rejected_words(self):
        for q in self.REJECTED:
            with self.subTest(query=q):
                with self.assertRaises(ValueError):
                    app._query_guard(q)

    def test_allowed_words(self):
        for q in self.ALLOWED:
            with self.subTest(query=q):
                self.assertIsNone(app._query_guard(q))


class TestReadonlyWrapper(unittest.TestCase):
    """run_readonly_query: BEGIN READ ONLY ... ROLLBACK around user SQL."""

    def test_wraps_sql_in_begin_readonly_rollback(self):
        conn = _FakeConn()
        desc, rows = app.run_readonly_query(conn, "SELECT 1")
        self.assertEqual(desc, ["n"])
        self.assertEqual(rows, [(1,)])
        self.assertEqual(conn.executed, ["BEGIN READ ONLY", "SELECT 1", "ROLLBACK"])

    def test_rollback_runs_when_query_fails(self):
        conn = _FakeConn(fail_on="SELECT bad")
        with self.assertRaises(RuntimeError):
            app.run_readonly_query(conn, "SELECT bad")
        self.assertEqual(conn.executed, ["BEGIN READ ONLY", "SELECT bad", "ROLLBACK"])


class TestReadonlyEndToEnd(_GuardEnv):
    """The real _query path: guard + allowlist run before any DB access."""

    def _drive(self, query, allowlist=None):
        sess = self._seed_db_session(cfg={"graph": "g"})
        cookie = self._seed_auth() + "; agev_sid=dbsid"
        patches = []
        if allowlist is not None:
            patches.append(mock.patch.object(app, "QUERY_ALLOWLIST_RE", re.compile(allowlist)))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        h = _handler(
            "/api/query",
            cookie=cookie,
            body={"query": query, "mode": "sql"},
        )
        h.do_POST()
        return h.sent[0], sess

    def test_guard_rejects_commit_before_any_db_access(self):
        sent, sess = self._drive("SELECT 1; COMMIT")
        self.assertEqual(sent["code"], 400)
        self.assertIn("read-only mode", sent["body"]["error"])
        self.assertEqual(sess.conn.executed, [])  # never reached the database

    def test_allowlist_mismatch_rejected_before_db(self):
        sent, sess = self._drive("SELECT 1", allowlist=r"^MATCH\b")
        self.assertEqual(sent["code"], 400)
        self.assertIn("allowlist", sent["body"]["error"])
        self.assertEqual(sess.conn.executed, [])

    def test_matching_query_runs_inside_readonly_wrapper(self):
        sent, sess = self._drive("SELECT 1", allowlist=r"^SELECT\b")
        self.assertEqual(sent["code"], 200)
        self.assertEqual(sent["body"]["columns"], ["n"])
        self.assertEqual(sent["body"]["rows"], [{"n": 1}])
        self.assertEqual(
            sess.conn.executed,
            ["BEGIN READ ONLY", "SELECT 1", "ROLLBACK"],
        )


class TestReap(_GuardEnv):
    """_reap runs from _authed(): prunes expired logins, closes their DB
    sessions, and idles out stale DB sessions past SESSION_TTL."""

    def _drive(self, cookie=None):
        h = _handler("/api/config", cookie=cookie, token=None, command="GET")
        h.do_GET()
        return h.sent[0]["code"]

    def test_expired_login_prunes_linked_db_session(self):
        self._seed_auth()
        sess = self._seed_db_session()
        conn = sess.conn  # Session.close() nulls sess.conn; observe the fake itself
        self.clock.advance(1001)  # past the login session expiry (+1000)
        code = self._drive("agev_auth=authsid")
        self.assertEqual(code, 401)
        self.assertEqual(app.AUTH_SESSIONS, {})
        self.assertEqual(app.SESSIONS, {})
        self.assertTrue(conn.closed)

    def test_idle_db_session_reaped(self):
        self._seed_auth(ttl=app.SESSION_TTL * 2)
        sess = self._seed_db_session()
        conn = sess.conn
        self.clock.advance(app.SESSION_TTL + 1)
        code = self._drive("agev_auth=authsid")
        self.assertEqual(code, 200)
        self.assertIn("authsid", app.AUTH_SESSIONS)  # login session still live
        self.assertEqual(app.SESSIONS, {})
        self.assertTrue(conn.closed)

    def test_live_sessions_survive(self):
        self._seed_auth()
        sess = self._seed_db_session()
        code = self._drive("agev_auth=authsid")
        self.assertEqual(code, 200)
        self.assertIn("dbsid", app.SESSIONS)
        self.assertIn("authsid", app.AUTH_SESSIONS)
        self.assertFalse(sess.conn.closed)

    def test_untracked_placeholder_left_alone(self):
        app.SESSIONS["x"] = object()  # no auth_sid/last_used: not reaped
        self._seed_auth()
        code = self._drive("agev_auth=authsid")
        self.assertEqual(code, 200)
        self.assertIn("x", app.SESSIONS)


class TestCredentialAudit(_GuardEnv):
    """No credential ever comes back in a response or a log."""

    def test_connect_response_never_carries_password(self):
        cookie = self._seed_auth()
        conn = _FakeConn()
        p = mock.patch.object(app, "connect_db", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        h = _handler(
            "/api/connect",
            cookie=cookie,
            body={
                "host": "h1",
                "port": 5432,
                "database": "db",
                "user": "ru",
                "password": "sekret-pass-1",
                "graph": "",
            },
        )
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 200)
        body = h.sent[0]["body"]
        self.assertNotIn("password", body)
        self.assertNotIn("sekret-pass-1", json.dumps(body))
        self.assertEqual(
            (body["host"], body["port"], body["database"], body["user"]),
            ("h1", 5432, "db", "ru"),
        )
        self.assertEqual(body["graphs"], ["g1"])

    def test_query_error_does_not_echo_the_password_field(self):
        sess = self._seed_db_session(cfg={"graph": "g"})
        sess.conn.fail_on("SELECT bad")
        cookie = self._seed_auth() + "; agev_sid=dbsid"
        h = _handler(
            "/api/query",
            cookie=cookie,
            body={"query": "SELECT bad", "mode": "sql"},
        )
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 400)
        self.assertNotIn("password", json.dumps(h.sent[0]["body"]))

    def test_request_logging_is_suppressed(self):
        h = _handler("/api/query")
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            h.log_message("GET /q password=sekret-pass-1")
        self.assertEqual(buf.getvalue(), "")


class TestDollarTag(unittest.TestCase):
    """_dollar_tag mints a wrapper tag a user-supplied $$ cannot close (B1a)."""

    def test_tag_absent_from_text(self):
        for text in (
            "MATCH (n) RETURN n",
            "RETURN 1 $$) AS (a agtype); COMMIT; BEGIN READ WRITE; CREATE TABLE pwn(x int)",
            "$$ $$ $tag$ $_x$",
        ):
            tag = app._dollar_tag(text)
            self.assertNotIn(tag, text)
            self.assertTrue(tag.startswith("$_"))
            self.assertTrue(tag.endswith("$"))
            self.assertGreater(len(tag), 4)

    def test_fail_closed_after_repeated_collision(self):
        def always(text_or_nbytes=8):
            return "deadbeef"

        with mock.patch.object(app.secrets, "token_hex", always):
            with self.assertRaises(ValueError):
                app._dollar_tag("x $_deadbeef$ y")


class TestCypherModeEndToEnd(_GuardEnv):
    """Cypher mode through the real _query: random tag + final-SQL guard."""

    def _drive(self, query, mode=None):
        sess = self._seed_db_session(cfg={"graph": "g"})
        cookie = self._seed_auth() + "; agev_sid=dbsid"
        body = {"query": query}
        if mode:
            body["mode"] = mode
        h = _handler("/api/query", cookie=cookie, body=body)
        h.do_POST()
        return h.sent[0], sess

    def test_b1a_smuggling_payload_cannot_escape(self):
        # the reviewer's cypher-mode payload: raw-text scanning let $$ close
        # the wrapper; with the random tag the payload is inert, inside ONE
        # dollar-quoted single statement
        sent, sess = self._drive(
            "RETURN 1 $$) AS (a agtype); COMMIT; BEGIN READ WRITE;"
            " CREATE TABLE public.pwn (x int); COMMIT;"
            " SELECT * FROM cypher('g', $$ RETURN 1 LIMIT 1"
        )
        self.assertEqual(sent["code"], 200)  # guard passed it (inert), FakeConn ran it
        executed = sess.conn.executed
        self.assertEqual(executed[0], "BEGIN READ ONLY")
        self.assertEqual(executed[-1], "ROLLBACK")
        sql = executed[1]
        words, seps, quoted_calls, tail_dirty, _dollar_bodies, _quote_bodies = app._scan_sql(sql)
        self.assertEqual(seps, [])  # single statement
        self.assertFalse(tail_dirty)
        self.assertIn("$_", sql)  # random tag present
        # PostgreSQL-equivalent scanning hides the payload inside the quote:
        # no forbidden word is visible outside the dollar-quoted body
        visible = " ".join(w for w, _ in words)
        for bad_word in ("COMMIT", "BEGIN", "CREATE", "TABLE"):
            self.assertNotIn(bad_word, visible)

    def test_note_f_property_access_not_blocked(self):
        # reviewer note F: `n.copy` / `:Program` false positives — cypher text
        # is inside the dollar quote now, invisible to the SQL word scan
        sent, sess = self._drive("MATCH (n) RETURN n.copy")
        self.assertEqual(sent["code"], 200)
        sent, sess = self._drive("MATCH (n:Program) RETURN n")
        self.assertEqual(sent["code"], 200)

    def test_sql_mode_match_rejected_by_allowlist(self):
        sent, sess = self._drive("MATCH (n) RETURN n", mode="sql")
        self.assertEqual(sent["code"], 400)
        self.assertIn("read-only mode", sent["body"]["error"])
        self.assertEqual(sess.conn.executed, [])  # never reached the DB


class TestRateBucketCap(_GuardEnv):
    """Reviewer note B: the bucket map is hard-capped."""

    def test_map_never_exceeds_hard_cap(self):
        for target, value in (("RATE_BUCKET_CAP", 4), ("RATE_LIMIT", 10**6)):
            p = mock.patch.object(app, target, value)
            p.start()
            self.addCleanup(p.stop)
        for i in range(10):
            h = _handler("/api/disconnect", cookie=self._seed_auth(), ip=f"10.8.{i}.1")
            h.do_POST()
            self.assertEqual(h.sent[0]["code"], 200)
        self.assertLessEqual(len(app.RATE_BUCKETS), 4)
        # the newest IP survived eviction
        self.assertIn("10.8.9.1", app.RATE_BUCKETS)

    def test_same_ip_still_trips_the_limit_under_cap(self):
        for target, value in (("RATE_BUCKET_CAP", 2), ("RATE_LIMIT", 2)):
            p = mock.patch.object(app, target, value)
            p.start()
            self.addCleanup(p.stop)
        cookie = self._seed_auth()
        codes = []
        for _ in range(4):
            h = _handler("/api/disconnect", cookie=cookie, ip="10.8.9.9")
            h.do_POST()
            codes.append(h.sent[0]["code"])
        self.assertEqual(codes, [200, 200, 429, 429])
        self.assertLessEqual(len(app.RATE_BUCKETS), 2)


class TestRequestFraming(unittest.TestCase):
    """DAT-525 r2 (B3/B4) over REAL sockets: an unconsumed request body, a
    negative/unparseable Content-Length, or Transfer-Encoding must close the
    connection with the response — leftover bytes would otherwise be parsed
    as the next request (request smuggling).  The bare-handler tests cannot
    see any of this."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.clock = _Clock()
        cls._patches = [
            mock.patch.object(app, "AUTH_ENABLED", False),
            mock.patch.object(app, "MAX_BODY", 64),
            mock.patch.object(app, "_now", cls.clock),
        ]
        for p in cls._patches:
            p.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        app.AUTH_SESSIONS.clear()
        app.SESSIONS.clear()
        app.RATE_BUCKETS.clear()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        for p in reversed(cls._patches):
            p.stop()
        super().tearDownClass()

    def _exchange(self, blob, wait=0.8):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(blob)
        s.settimeout(wait)
        chunks = []
        closed = False
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                closed = False
                break
            except ConnectionResetError:
                closed = True
                break
            if not d:
                closed = True
                break
            chunks.append(d)
        s.close()
        return b"".join(chunks), closed

    @staticmethod
    def _headers(tok, extra=b""):
        return f"Cookie: agev_csrf={tok}\r\n".encode() + f"X-CSRF-Token: {tok}\r\n".encode() + extra

    def test_smuggled_inner_request_is_never_processed(self):
        # outer request (no CSRF pair) whose body is a COMPLETE inner request
        # with a matching pair — the reviewer's B3 attack.  Pre-fix the
        # leftover body was parsed as the next request (two responses on one
        # connection); post-fix the connection dies with the 403.
        tok = "smug-tok-1"
        inner = (
            b"POST /api/graphs HTTP/1.1\r\nHost: h\r\n"
            + self._headers(tok)
            + b"Content-Length: 0\r\n\r\n"
        )
        outer = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n"
            + b"Content-Length: "
            + str(len(inner)).encode()
            + b"\r\n\r\n"
            + inner
        )
        data, closed = self._exchange(outer)
        self.assertEqual(data.count(b"HTTP/1.1 "), 1, repr(data))
        self.assertIn(b"403 Forbidden", data)
        self.assertTrue(closed)

    def test_route_that_never_reads_the_body_closes(self):
        tok = "smug-tok-2"
        req = (
            b"POST /api/logout HTTP/1.1\r\nHost: h\r\n"
            + self._headers(tok)
            + b"Content-Type: application/json\r\nContent-Length: 5\r\n\r\n"
            + b"x" * 5
        )
        data, closed = self._exchange(req)
        self.assertIn(b"200 OK", data)
        self.assertIn(b"Connection: close", data)
        self.assertTrue(closed)

    def test_get_with_declared_body_closes(self):
        req = b"GET /api/config HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
        data, closed = self._exchange(req)
        self.assertIn(b"200 OK", data)
        self.assertIn(b"Connection: close", data)
        self.assertTrue(closed)

    def test_transfer_encoding_rejected(self):
        req = b"POST /api/query HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        data, closed = self._exchange(req)
        self.assertIn(b"400 Bad Request", data)
        self.assertIn(b"not supported", data)
        self.assertTrue(closed)

    def test_negative_content_length_rejected(self):
        tok = "smug-tok-3"
        req = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\n"
            b"Content-Type: application/json\r\n"
            + self._headers(tok)
            + b"Content-Length: -1\r\n\r\n"
            + b"{}"
        )
        data, closed = self._exchange(req)
        self.assertIn(b"400 Bad Request", data)
        self.assertIn(b"bad Content-Length", data)
        self.assertTrue(closed)

    def test_unparseable_content_length_rejected(self):
        tok = "smug-tok-4"
        req = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\n"
            b"Content-Type: application/json\r\n"
            + self._headers(tok)
            + b"Content-Length: 12x\r\n\r\n"
            + b"{}"
        )
        data, closed = self._exchange(req)
        self.assertIn(b"400 Bad Request", data)
        self.assertIn(b"bad Content-Length", data)
        self.assertTrue(closed)
        self.assertNotIn(b"Traceback", data)

    def test_oversize_body_answered_413_and_closed(self):
        tok = "smug-tok-5"
        req = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\n"
            b"Content-Type: application/json\r\n"
            + self._headers(tok)
            + b"Content-Length: 100\r\n\r\n"
            + b"x" * 100
        )
        data, closed = self._exchange(req)
        self.assertIn(b"413 ", data)
        self.assertTrue(closed)

    def test_drained_request_keeps_alive(self):
        # control: a normal request whose body IS consumed must keep the
        # connection usable (the fix must not break HTTP keep-alive)
        tok = "alive-tok"
        r1 = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\n"
            b"Content-Type: application/json\r\n"
            + self._headers(tok)
            + b"Content-Length: 2\r\n\r\n{}"
        )
        r2 = b"GET /healthz HTTP/1.1\r\nHost: h\r\n\r\n"
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(r1 + r2)
        s.settimeout(2.0)
        chunks = []
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            if not d:
                break
            chunks.append(d)
        s.close()
        data = b"".join(chunks)
        self.assertEqual(data.count(b"HTTP/1.1 "), 2, repr(data))
        head1 = data.split(b"\r\n\r\n")[0]
        self.assertNotIn(b"Connection: close", head1)
        self.assertIn(b"200 OK", data)


class TestCsrfNonAscii(_GuardEnv):
    """Reviewer note D: compare_digest must not traceback on non-ASCII tokens
    (DELETE had no try/except — the connection dropped with a traceback)."""

    def test_delete_with_non_ascii_token_answers_403(self):
        cookie = self._seed_auth()
        tok = "tok-no-ascii-ø"
        h = _handler("/api/disconnect", cookie=cookie, token=tok)
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 403)
        h2 = _handler("/api/disconnect", cookie=cookie, token=tok, command="DELETE")
        h2.do_DELETE()
        self.assertEqual(h2.sent[0]["code"], 403)


class TestReapClosesOutsideLock(_GuardEnv):
    """Reviewer note G: sessions close after LOCK is released."""

    def test_close_runs_outside_the_global_lock(self):
        self._seed_auth(ttl=app.SESSION_TTL * 2)
        sess = self._seed_db_session()
        held = []
        with mock.patch.object(sess, "close", lambda: held.append(app.LOCK.locked())):
            self.clock.advance(app.SESSION_TTL + 1)
            h = _handler("/api/config", cookie="agev_auth=authsid", token=None, command="GET")
            h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertEqual(held, [False])


class TestBodyCapUnit(_GuardEnv):
    """Reviewer B4 at unit level: _BadLength on negative/garbage lengths."""

    def test_negative_length_raises_bad_length(self):
        h = _handler("/api/query")
        h.headers.length = -1
        with self.assertRaises(app._BadLength):
            h._body()

    def test_garbage_length_raises_bad_length(self):
        h = _handler("/api/query")
        h.headers.length = "12x"
        with self.assertRaises(app._BadLength):
            h._body()

    def test_zero_and_normal_lengths_still_parse(self):
        h = _handler("/api/query")
        h.headers.length = 0
        self.assertEqual(h._body(), {})
        h.rfile = io.BytesIO(b"{}")
        h.headers.length = 2
        self.assertEqual(h._body(), {})


class TestReadOnlySideEffects(unittest.TestCase):
    """DAT-525 r2 panel S2/S3/S5: non-transactional side effects, data-modifying
    CTEs, and the EXPLAIN option-list regression. Unit-level pins on _query_guard;
    the live red-team re-run pins the same shapes end-to-end against real AGE."""

    def _rejects(self, sql):
        with self.assertRaises(ValueError):
            app._query_guard(sql)

    # S2 — side effects a read-only txn permits and ROLLBACK does not undo
    def test_sequence_side_effects_rejected(self):
        self._rejects("SELECT nextval('s')")
        self._rejects("SELECT setval('s', 1)")

    def test_backend_kill_rejected(self):
        self._rejects("SELECT pg_terminate_backend(pg_backend_pid())")
        self._rejects("SELECT pg_cancel_backend(pg_backend_pid())")

    def test_dblink_rejected(self):
        self._rejects("SELECT * FROM dblink('host=x', 'SELECT 1') AS t(a int)")
        self._rejects("SELECT dblink_exec('host=x', 'CREATE TABLE z(i int)')")

    def test_server_side_effects_rejected(self):
        for sql in (
            "SELECT pg_reload_conf()",
            "SELECT pg_rotate_logfile()",
            "SELECT pg_sleep(10)",
            "SELECT lo_create(1)",
            "SELECT lo_unlink(1)",
            "NOTIFY chan, 'payload'",
            "LISTEN chan",
        ):
            self._rejects(sql)

    def test_advisory_lock_family_rejected(self):
        for fn in (
            "pg_advisory_lock",
            "pg_advisory_lock_shared",
            "pg_advisory_unlock",
            "pg_advisory_unlock_all",
            "pg_advisory_xact_lock",
        ):
            self._rejects(f"SELECT {fn}(1)")

    def test_quoted_call_bypass_rejected(self):
        self._rejects("SELECT \"nextval\"('s')")
        self._rejects('SELECT "pg_terminate_backend"(1)')

    # S3 — data-modifying CTEs must not slip past the WITH allowlist
    def test_data_modifying_ctes_rejected(self):
        self._rejects("WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d")
        self._rejects("WITH u AS (UPDATE t SET x=1 RETURNING *) SELECT * FROM u")
        self._rejects("WITH i AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM i")

    def test_benign_with_cte_still_allowed(self):
        app._query_guard("WITH x AS (SELECT 1 AS a) SELECT * FROM x")
        app._query_guard("WITH a AS (SELECT 1 AS n), b AS (SELECT n+1 AS m FROM a) SELECT * FROM b")

    # S5 — EXPLAIN option list must not fail-close a benign read
    def test_explain_option_forms_allowed(self):
        app._query_guard("EXPLAIN SELECT 1")
        app._query_guard("EXPLAIN ANALYZE SELECT 1")
        app._query_guard("EXPLAIN (ANALYZE, VERBOSE) SELECT 1")
        app._query_guard("EXPLAIN (VERBOSE) SELECT 1")
        app._query_guard("EXPLAIN (FORMAT JSON) SELECT 1")
        app._query_guard(
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT) WITH x AS (SELECT 1) SELECT * FROM x"
        )

    def test_explain_over_non_read_rejected(self):
        self._rejects("EXPLAIN DELETE FROM t")
        self._rejects("EXPLAIN (ANALYZE) DELETE FROM t")
        self._rejects("EXPLAIN (ANALYZE, VERBOSE) INSERT INTO t VALUES (1)")

    def test_benign_reads_unaffected(self):
        app._query_guard("SELECT 1")
        app._query_guard("SELECT 'DELETE' AS word")  # literal, not code
        app._query_guard('SELECT x AS "update" FROM t')  # quoted identifier


class TestR3LexerBypasses(unittest.TestCase):
    """DAT-525 r3 (cursor r2 blockers, LIVE-confirmed on real AGE 1.6.0):
    five lexer mismatches that let `; COMMIT; BEGIN READ WRITE; CREATE …`
    run as code, two quoted-call bypasses, denylist gaps and the EXPLAIN
    comment trick.  Each payload below created public.pwn on the live
    container before the fix (see scratch/dat525_r2_live_falsify.log)."""

    T = "; COMMIT; BEGIN READ WRITE; CREATE TABLE public.pwn(x int); COMMIT; SELECT 1 --"

    def _rejects(self, sql):
        with self.assertRaises(ValueError, msg=repr(sql[:80])):
            app._query_guard(sql)

    def test_b1a_cr_ends_line_comment(self):
        # PostgreSQL ends -- comments at \r OR \n; the scanner looked only
        # for \n, swallowing the tail whole.
        self._rejects("SELECT 1 --\r" + self.T)

    def test_b1b_uescape_plain_backslash(self):
        # U&'...' with UESCAPE '!': backslash is NOT an escape there.
        self._rejects("SELECT U&'\\' UESCAPE '!'" + self.T)

    def test_b1b_u_escape_string_rejected(self):
        self._rejects("SELECT U&'\\0061'")

    def test_b1c_nonascii_identifier(self):
        # é$$ is ONE identifier in PostgreSQL; the ASCII-only word regex
        # let the scanner open a dollar quote on the $$.
        self._rejects("SELECT 1 AS \u00e9$$" + self.T)

    def test_b1d_nonascii_dollar_tag(self):
        self._rejects("SELECT $\u00e9$ ' $\u00e9$" + self.T)

    def test_b1e_e_string_concat_across_newline(self):
        # Adjacent string constants separated by a newline concatenate, and
        # E'' escape mode propagates: PG reads E'a'<LF>'\' || ' as ONE
        # escape string, the scanner read three plain segments.
        self._rejects("SELECT E'a'\n'\\' || '" + self.T)

    def test_b1e_odd_backslash_plain_string_rejected(self):
        self._rejects("SELECT '\\' || 'x'")

    def test_b2a_comment_before_call_paren(self):
        self._rejects("SELECT \"lo_export\"/**/(1,'/tmp/x')")

    def test_b2b_unicode_escaped_quoted_call(self):
        self._rejects("SELECT U&\"\\006co_export\"(1,'/tmp/x')")

    def test_denylist_gaps_closed(self):
        for sql in (
            "SELECT pg_try_advisory_lock(1)",
            "SELECT pg_try_advisory_lock_shared(1)",
            "SELECT pg_try_advisory_xact_lock(1)",
            "SELECT pg_try_advisory_xact_lock_shared(1)",
            "SELECT pg_sleep_for('1s')",
            "SELECT pg_sleep_until('2026-01-01 00:00:00')",
            "SELECT pg_notify('chan', 'x')",
            "SELECT dblink_connect('host=x')",
            "SELECT dblink_send_query('c', 'SELECT 1')",
            "SELECT query_to_xml('SELECT 1', true, true, '')",
            "SELECT query_to_xmlschema('SELECT 1', true, true, '')",
            "SELECT table_to_xml('t', true, true, '')",
            "SELECT database_to_xml(true, true, '')",
            "SELECT cursor_to_xml('c', 1, true, true, '')",
            "SELECT schema_to_xml('s', true, true, '')",
        ):
            self._rejects(sql)

    def test_explain_option_comment_trick(self):
        # the comment hid the option list's closing paren, leaving a
        # read-shaped first inner word in front of CREATE TABLE AS.
        self._rejects("EXPLAIN (ANALYZE /*) SELECT */) CREATE TABLE x AS SELECT 1")

    def test_benign_controls_still_pass(self):
        app._query_guard("SELECT 1")
        app._query_guard("SELECT 'caf\u00e9' AS label")  # non-ASCII INSIDE literal
        app._query_guard("SELECT 'a\\\\' AS s")  # even backslash run: unambiguous
        app._query_guard("SELECT E'a\\nb'")  # explicit E'' still fine
        app._query_guard("SELECT 1 -- comment\r\n")  # CRLF comment, nothing after
        app._query_guard("SELECT upper('x')")
        app._query_guard('SELECT "upper"/**/(x)')  # benign quoted call + comment
        app._query_guard("EXPLAIN (ANALYZE, VERBOSE) SELECT 1")


class TestCypherFuncGuard(unittest.TestCase):
    """DAT-525 r3 note 2 (LIVE-confirmed): a cypher RETURN can call
    side-effect SQL functions (pg_catalog.pg_reload_conf() executed on the
    real container).  The cypher body sits inside the dollar-quote literal
    where the SQL word scan cannot see it, so it gets its own function
    denylist scan.  Cypher DML (CREATE/SET/DELETE) stays the documented
    rollback-contained residual and must NOT be blocked here."""

    def test_side_effect_functions_rejected(self):
        for text in (
            "RETURN pg_catalog.pg_reload_conf()",
            "RETURN pg_reload_conf()",
            "RETURN pg_sleep(10)",
            "RETURN pg_try_advisory_lock(1)",
            "RETURN set_config('search_path', 'x', false)",
            "RETURN lo_export(1, '/tmp/x')",
            "RETURN nextval('s')",
            "RETURN dblink_connect('host=x')",
            "RETURN pg_notify('c', 'x')",
            "RETURN query_to_xml('SELECT 1', true, true, '')",
        ):
            with self.assertRaises(ValueError, msg=text):
                app._cypher_func_guard(text)

    def test_benign_cypher_unaffected(self):
        app._cypher_func_guard("MATCH (n) RETURN count(n)")
        app._cypher_func_guard("MATCH (n) RETURN n.name, pg_typeof(n.x)")
        app._cypher_func_guard("CREATE (n:Probe {x: 1}) RETURN n")  # residual, rollback-contained
        app._cypher_func_guard("MATCH (n) SET n.x = 1 RETURN n")
        app._cypher_func_guard("MATCH (n) DELETE n")


class TestR3FramingReusedConn(unittest.TestCase):
    """DAT-525 r3 (cursor r2 blocker 2, LIVE-confirmed: 3 responses on one
    socket): _body_consumed persisted across requests on a keep-alive
    connection, so after ONE consumed body every later unread body passed
    _framing_ok() and smuggling returned.  The flag must reset per request.
    Also: duplicate Content-Length headers and lenient int() forms (+5,
    1_0) must be rejected."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.clock = _Clock()
        cls._patches = [
            mock.patch.object(app, "AUTH_ENABLED", False),
            mock.patch.object(app, "MAX_BODY", 4096),
            mock.patch.object(app, "_now", cls.clock),
        ]
        for p in cls._patches:
            p.start()
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.httpd.daemon_threads = True
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        app.AUTH_SESSIONS.clear()
        app.SESSIONS.clear()
        app.RATE_BUCKETS.clear()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        for p in reversed(cls._patches):
            p.stop()
        super().tearDownClass()

    def _send_recv(self, blobs, wait=1.0):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        for b in blobs:
            s.sendall(b)
            time.sleep(0.15)
        s.settimeout(wait)
        chunks = []
        closed = False
        while True:
            try:
                d = s.recv(65536)
            except socket.timeout:
                break
            except ConnectionResetError:
                closed = True
                break
            if not d:
                closed = True
                break
            chunks.append(d)
        s.close()
        return b"".join(chunks), closed

    def test_consumed_then_unread_body_closes(self):
        tok = "r3-tok"
        hdr = (f"Cookie: agev_csrf={tok}\r\nX-CSRF-Token: {tok}\r\n").encode()
        # request 1: body IS consumed (query route reads it before the
        # session check) -> 401 not connected, keep-alive legitimately kept.
        r1 = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
            + hdr
            + b"Content-Length: 2\r\n\r\n{}"
        )
        # request 2: logout NEVER reads its body; the body is a complete
        # inner request.  Pre-fix the stale flag kept the connection open
        # and the inner request was processed (3 responses).
        inner = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
            + hdr
            + b"Content-Length: 2\r\n\r\n{}"
        )
        r2 = (
            b"POST /api/logout HTTP/1.1\r\nHost: h\r\n"
            + hdr
            + b"Content-Length: "
            + str(len(inner)).encode()
            + b"\r\n\r\n"
            + inner
        )
        data, closed = self._send_recv([r1, r2])
        self.assertEqual(data.count(b"HTTP/1.1 "), 2, repr(data[:400]))
        self.assertIn(b"Connection: close", data)
        self.assertTrue(closed)

    def test_consumed_then_benign_keepalive_still_works(self):
        tok = "r3-tok2"
        hdr = (f"Cookie: agev_csrf={tok}\r\nX-CSRF-Token: {tok}\r\n").encode()
        r1 = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
            + hdr
            + b"Content-Length: 2\r\n\r\n{}"
        )
        r2 = b"GET /healthz HTTP/1.1\r\nHost: h\r\n\r\n"
        data, closed = self._send_recv([r1, r2])
        self.assertEqual(data.count(b"HTTP/1.1 "), 2, repr(data[:400]))
        self.assertIn(b"200 OK", data)
        self.assertNotIn(b"Connection: close", data)

    def test_duplicate_content_length_rejected(self):
        tok = "r3-tok3"
        req = (
            b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
            + f"Cookie: agev_csrf={tok}\r\nX-CSRF-Token: {tok}\r\n".encode()
            + b"Content-Length: 2\r\nContent-Length: 5\r\n\r\n{}xxx"
        )
        data, closed = self._send_recv([req])
        self.assertIn(b"400 Bad Request", data)
        self.assertIn(b"bad Content-Length", data)
        self.assertTrue(closed)

    def test_lenient_int_content_length_rejected(self):
        tok = "r3-tok4"
        for cl in (b"+2", b"1_0", b"0x2"):
            req = (
                b"POST /api/query HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
                + f"Cookie: agev_csrf={tok}\r\nX-CSRF-Token: {tok}\r\n".encode()
                + b"Content-Length: "
                + cl
                + b"\r\n\r\n{}"
            )
            data, closed = self._send_recv([req])
            self.assertIn(b"400 Bad Request", data, repr(cl))
            self.assertIn(b"bad Content-Length", data, repr(cl))
            self.assertTrue(closed, repr(cl))


class TestR4Bypasses(unittest.TestCase):
    """DAT-525 r4 (cursor r3 blockers, LIVE-confirmed on real AGE 1.6.0):
    doubled-quote parity skip, non-ASCII 'whitespace' (NBSP/em-space) ident
    and dollar-tag bypasses, SQL-mode cypher() side-effect body, and
    ts_stat/tablefunc SQL-in-literal execution.  Before the fix the three
    write payloads CREATED public.pwn and ts_stat ran pg_reload_conf()
    (scratch/dat525_r3_live_falsify.log)."""

    T = "; COMMIT; BEGIN READ WRITE; CREATE TABLE public.pwn(x int); COMMIT; SELECT 1 --"

    def _rejects(self, sql):
        with self.assertRaises(ValueError, msg=repr(sql[:80])):
            app._query_guard(sql)

    def test_r4b1_doubled_quote_parity(self):
        # r3 checked parity only on the closing quote; the '' doubling
        # branch ran first, so '\'' slipped through.
        self._rejects("SELECT E'a'\n'\\''" + self.T + "'")

    def test_r4b2_nbsp_identifier(self):
        self._rejects("SELECT 1 AS \u00a0$$" + self.T)

    def test_r4b2_nbsp_dollar_tag(self):
        self._rejects("SELECT $\u00a0$ ' $\u00a0$" + self.T)

    def test_r4b2_emspace_identifier(self):
        self._rejects("SELECT 1 AS \u2003$$" + self.T)

    def test_r4b2_ideographic_space_identifier(self):
        self._rejects("SELECT 1 AS \u3000$$" + self.T)

    def test_r4b3_sqlmode_cypher_side_effect(self):
        self._rejects(
            "SELECT * FROM cypher('demo', $$ RETURN pg_catalog.pg_reload_conf() $$) AS (a agtype)"
        )

    def test_r4b3_sqlmode_cypher_lo_export(self):
        self._rejects(
            "SELECT * FROM cypher('demo', $$ RETURN lo_export(1, '/tmp/x') $$) AS (a agtype)"
        )

    def test_r4b3_quoted_cypher_call(self):
        self._rejects("SELECT * FROM \"cypher\"('demo', $$ RETURN pg_sleep(10) $$) AS (a agtype)")

    def test_r4b4_ts_stat(self):
        self._rejects("SELECT * FROM ts_stat($$SELECT to_tsvector(pg_reload_conf()::text)$$)")

    def test_r4b4_ts_rewrite_and_tablefunc(self):
        self._rejects("SELECT ts_rewrite('a'::tsquery, 'SELECT 1')")
        self._rejects("SELECT * FROM crosstab('SELECT 1') AS ct(a int)")
        self._rejects("SELECT * FROM connectby('SELECT 1') AS cb(a int)")

    def test_r4_note2_more_side_effects(self):
        for sql in (
            "SELECT pg_switch_wal()",
            "SELECT pg_create_restore_point('x')",
            "SELECT pg_promote()",
            "SELECT pg_stat_reset()",
            "SELECT pg_logical_emit_message(true, 'p', 'm')",
            "SELECT dblink_connect_u('host=x')",
            "SELECT dblink_open('c', 'SELECT 1')",
            "SELECT lo_from_bytea(0, 'x')",
            "SELECT lo_put(1, 0, 'x')",
        ):
            self._rejects(sql)

    def test_r4_benign_controls_still_pass(self):
        app._query_guard("SELECT 1")
        app._query_guard("SELECT $$hello world$$")  # dollar DATA, no cypher call
        app._query_guard(
            "SELECT * FROM cypher('demo', $$ MATCH (n) RETURN count(n) $$) AS (a agtype)"
        )  # benign cypher body in SQL mode
        app._query_guard("SELECT 'caf\u00e9' AS label")  # non-ASCII inside literal
        app._query_guard("SELECT 'a\\\\' AS s")  # even backslash run
        app._query_guard("SELECT 1 -- comment\r\n")


class TestR4StrictCl(unittest.TestCase):
    """DAT-525 r4 (cursor r3 note 1): a huge Content-Length must be rejected
    cleanly (None), not crash int() with the integer-digit-limit ValueError."""

    def test_huge_cl_returns_none_not_crash(self):
        class H:
            def get_all(self, name):
                return ["9" * 5000] if name == "Content-Length" else None

            def get(self, name, default=None):
                return default

        self.assertIsNone(app._strict_cl(H()))

    def test_19_digit_cl_accepted(self):
        class H:
            def get_all(self, name):
                return ["9" * 19] if name == "Content-Length" else None

            def get(self, name, default=None):
                return default

        self.assertEqual(app._strict_cl(H()), int("9" * 19))

    def test_20_digit_cl_rejected(self):
        class H:
            def get_all(self, name):
                return ["9" * 20] if name == "Content-Length" else None

            def get(self, name, default=None):
                return default

        self.assertIsNone(app._strict_cl(H()))


class TestR5QuoteBodies(unittest.TestCase):
    """DAT-525 r5 (panel r4 S1/S2/S4): single-quoted / E'' cypher bodies.

    Panel r4 claimed a LIVE bypass via cypher('g','RETURN lo_export(1)').
    Adjudicated on real AGE 1.6.0 (scratch/dat525_r5_before.log @3300eb7):
    the guard did pass these payloads (latent gap — _scan_sql captured only
    dollar bodies), but AGE itself rejects ANY non-dollar-quoted cypher body
    with "a dollar-quoted string constant is expected", even a benign one,
    so nothing executed.  The fix closes the latent gap (defense in depth).
    The panel's dollar-body ts_stat/crosstab claim was refuted outright:
    the r4 guard already rejects them (FORBIDDEN_CYPHER_FUNCS derives from
    FORBIDDEN_QWORDS, which gained TS_STAT/CROSSTAB in r4).
    """

    def _rejects(self, sql, word):
        with self.assertRaises(ValueError, msg=repr(sql[:90])) as ctx:
            app._query_guard(sql)
        self.assertIn(word, str(ctx.exception))

    def test_r5_sq_lo_export(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN lo_export(1, ''/tmp/x'')') AS (a agtype)",
            "lo_export",
        )

    def test_r5_sq_lo_import(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN lo_import(''/etc/passwd'')') AS (a agtype)",
            "lo_import",
        )

    def test_r5_sq_pg_read_file(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN pg_read_file(''/etc/hostname'')') AS (a agtype)",
            "pg_read_file",
        )

    def test_r5_sq_pg_reload_conf(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN pg_catalog.pg_reload_conf()') AS (a agtype)",
            "pg_reload_conf",
        )

    def test_r5_sq_ts_stat(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN ts_stat(''SELECT 1'')') AS (a agtype)",
            "ts_stat",
        )

    def test_r5_sq_crosstab(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN crosstab(''SELECT 1'')') AS (a agtype)",
            "crosstab",
        )

    def test_r5_explain_sq_lo_export(self):
        # outer scan sees the full SQL incl. EXPLAIN prefix -> body scanned
        self._rejects(
            "EXPLAIN SELECT * FROM cypher('demo', 'RETURN lo_export(1, ''/tmp/x'')') AS (a agtype)",
            "lo_export",
        )

    def test_r5_e_string_body(self):
        self._rejects(
            "SELECT * FROM cypher('demo', E'RETURN pg_reload_conf()') AS (a agtype)",
            "pg_reload_conf",
        )

    def test_r5_doubled_quote_body(self):
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN lo_export(1) ''') AS (a agtype)",
            "lo_export",
        )

    def test_r5_quoted_cypher_call_sq_body(self):
        self._rejects(
            "SELECT * FROM \"cypher\"('demo', 'RETURN pg_sleep(10)') AS (a agtype)",
            "pg_sleep",
        )

    def test_r5_benign_sq_body_passes_guard(self):
        # AGE rejects it engine-side, but the GUARD must not false-positive
        app._query_guard("SELECT * FROM cypher('demo', 'MATCH (n) RETURN count(n)') AS (a agtype)")

    def test_r5_non_cypher_literal_not_scanned(self):
        # quote bodies are only scanned when cypher() is called; a plain
        # string literal naming a forbidden word is data, not code.
        app._query_guard("SELECT 'lo_export' AS label")
        app._query_guard("SELECT 'pg_reload_conf' AS label")

    def test_r5_scan_sql_captures_quote_bodies(self):
        words, seps, quoted_calls, tail_dirty, dollar_bodies, quote_bodies = app._scan_sql(
            "SELECT * FROM cypher('demo', 'RETURN 1') AS (a agtype)"
        )
        self.assertIn("demo", quote_bodies)
        self.assertIn("RETURN 1", quote_bodies)
        self.assertEqual(seps, [])
        self.assertFalse(tail_dirty)

    def test_r5_unterminated_quote_not_captured(self):
        # an unterminated literal captures no body (j == n); the malformed
        # SQL is the engine's problem, parity with pre-r5 behaviour.
        _w, _s, _q, _tail, _d, quote_bodies = app._scan_sql(
            "SELECT * FROM cypher('demo', 'RETURN 1)"
        )
        self.assertIn("demo", quote_bodies)
        self.assertNotIn("RETURN 1", quote_bodies)

    def test_r5_file_read_family_denied_plain_sql(self):
        # live @3300eb7: pg_read_file returned /etc/hostname (200) and
        # pg_ls_dir listed PGDATA (200) — confidentiality, not writes.
        for fn in (
            "pg_read_file('/etc/hostname')",
            "pg_read_binary_file('/etc/hostname')",
            "pg_ls_dir('.')",
            "pg_stat_file('postgresql.conf')",
            "pg_ls_logdir()",
            "pg_ls_waldir()",
            "pg_ls_tmpdir()",
            "pg_ls_archive_statusdir()",
            "pg_ls_replslotdir()",
            "pg_ls_logicalsnapdir()",
            "pg_ls_logicalmapdir()",
            "crosstab2('SELECT 1')",
            "crosstab3('SELECT 1')",
            "crosstab4('SELECT 1')",
        ):
            with self.assertRaises(ValueError, msg=fn):
                app._query_guard("SELECT " + fn)

    def test_r5_file_read_family_denied_in_cypher_bodies(self):
        self._rejects(
            "SELECT * FROM cypher('demo', $$ RETURN pg_read_file('/etc/hostname') $$) AS (a agtype)",
            "pg_read_file",
        )
        self._rejects(
            "SELECT * FROM cypher('demo', 'RETURN pg_ls_dir(''.'')') AS (a agtype)",
            "pg_ls_dir",
        )


if __name__ == "__main__":
    unittest.main()
