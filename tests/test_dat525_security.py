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
  - Read-only query mode: _query_guard rejects transaction-control and
    server-side-effect words (COMMIT/ROLLBACK/ABORT/END/SET_CONFIG/
    DEFAULT_TRANSACTION_READ_ONLY/COPY/PROGRAM/LO_IMPORT/LO_EXPORT) while
    allowing the words hidden in strings/comments/dollar-quotes and the
    legitimate end() / CASE...END uses; run_readonly_query wraps every
    submitted query in BEGIN READ ONLY ... ROLLBACK (so a submitted query
    cannot end the transaction and write); the AGEV_QUERY_ALLOWLIST hook
    rejects non-matching queries before any DB access.
  - Lazy session reaper: an expired login session prunes its linked DB
    session (explicit disconnect), idle DB sessions close past SESSION_TTL,
    and untracked placeholders are left alone.

Drives the real Handler via the bare-handler convention (object.__new__,
stubbed headers/_send/_body) from test_dat622/test_dat623; stubs sit at
the I/O edges (cursor/fetchall) so the real guard/wrapper/handler code
runs.
"""

import contextlib
import io
import json
import re
import ssl
import sys
import unittest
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
    """_query_guard: transaction-control / side-effect words are rejected."""

    REJECTED = [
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
    ]

    ALLOWED = [
        "SELECT 'please commit later'",
        "SELECT 'it''s commit time'",
        "-- commit\nSELECT 1",
        "/* commit */ SELECT 1",
        "SELECT $tag$ COMMIT inside $tag$",
        "SELECT $$ COMMIT $$",
        "SELECT CASE WHEN true THEN 1 END",
        "SELECT * FROM end(v)",
        "SELECT COMMITTEE",
        "MATCH (n) RETURN n",
        "SELECT 1",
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


if __name__ == "__main__":
    unittest.main()
