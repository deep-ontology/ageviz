"""DAT-622: login page + server-side session auth gate every route.

Before DAT-622 the viewer was wide open: anyone who could reach the port
could drive the DB connection.  Now:

  - GET / serves a login page until a login session exists, then the graph
    viewer; /healthz stays open for the Docker HEALTHCHECK.
  - POST /api/login verifies username/password against argon2/bcrypt hashes
    from AGEV_USERS_FILE (a secret path; plaintext hashes are rejected at
    load) and mints an HttpOnly session cookie backed by AUTH_SESSIONS with
    a server-side expiry.
  - Every other route (UI + /api/*) 401s without a live session.
  - POST /api/logout invalidates the session server-side.
  - Failed logins rate-limit per username with exponential backoff (429).

These tests drive the real Handler via the bare-handler convention from
test_dat562/test_dat563: object.__new__(app.Handler), stubbed headers and
_send.  Time never waits: the expiry and backoff tests patch app._now with
a fake clock.
"""

import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bcrypt  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

import app  # noqa: E402

# low-cost hashes keep the suite fast; verification reads the params from
# the hash itself, so these are realistic argon2id/bcrypt hashes regardless
HASH_ARGS = dict(time_cost=1, memory_cost=8 * 1024, parallelism=1)
ARGON2_HASH = PasswordHasher(**HASH_ARGS).hash("s3cret-password")
BCRYPT_HASH = bcrypt.hashpw(b"hunter2-pass", bcrypt.gensalt(rounds=4)).decode()


class _Headers:
    def __init__(self, cookie=None):
        self.cookie = cookie

    def get(self, name, default=None):
        if name == "Cookie":
            return self.cookie if self.cookie else default
        if name == "X-CSRF-Token":
            # DAT-525: token matching the agev_csrf cookie the helper always sends
            return "tok" if self.cookie and "agev_csrf=tok" in self.cookie else default
        return default


class _Clock:
    """Fake clock: app._now is swapped for the instance; advance() moves it."""

    def __init__(self, t=1_000_000.0):
        self.t = float(t)

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class _FakeDBSession:
    """Stands in for app.Session so logout's DB teardown is observable."""

    def __init__(self):
        self.close_calls = 0

    def close(self):
        self.close_calls += 1


def _handler(path="/", cookie=None, body=None):
    """Bare Handler instance; _send records code/body/extra headers."""
    h = object.__new__(app.Handler)
    h.path = path
    h.headers = _Headers(cookie)
    h.sent = []

    def _send(code, obj, *a, **kw):
        h.sent.append({"code": code, "body": obj, "extra": kw.get("extra")})

    h._send = _send
    if body is not None:
        h._body = lambda: body
    return h


class _AuthEnv(unittest.TestCase):
    """Isolates the process-global auth state each test touches."""

    def setUp(self):
        app.AUTH_SESSIONS.clear()
        app.LOGIN_FAILS.clear()
        app.SESSIONS.clear()
        self.clock = _Clock()
        self._patches = [
            mock.patch.object(app, "_now", self.clock),
            # The gate tests exercise login-gated behaviour: force
            # gate-on. Open mode (AGEV_AUTH_ENABLED=0) is covered
            # by TestOpenMode below.
            mock.patch.object(app, "AUTH_ENABLED", True),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        app.AUTH_SESSIONS.clear()
        app.LOGIN_FAILS.clear()
        app.SESSIONS.clear()

    def _users_file(self, entries):
        path = Path(self.enterContext(_tmpdir())) / "users.json"
        path.write_text(json.dumps({"users": entries}))
        p = mock.patch.object(app, "USERS_FILE", str(path))
        p.start()
        self.addCleanup(p.stop)
        return path


def _tmpdir():
    import tempfile

    return tempfile.TemporaryDirectory()


def login(h, username="alice", password="s3cret-password"):
    return h._login({"username": username, "password": password})


def sent_cookie(h, index=0):
    """Set-Cookie header value of the n-th response, or None."""
    if not h.sent:
        return None
    extra = h.sent[index]["extra"]
    if isinstance(extra, dict):
        return extra.get("Set-Cookie")
    for k, v in extra or []:
        if k == "Set-Cookie":
            return v
    return None


class TestUnauthenticatedGate(_AuthEnv):
    def test_root_renders_login_page_without_a_session(self):
        h = _handler("/")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        body = h.sent[0]["body"].decode()
        self.assertIn("Sign in", body)
        self.assertNotIn("vis-network", body, "login page must not ship the viewer bundle")

    def test_index_html_is_not_served_unauthenticated(self):
        h = _handler("/index.html")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertNotIn(b"vis-network", h.sent[0]["body"])

    def test_login_page_served_at_slash_login(self):
        h = _handler("/login")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertIn(b"Sign in", h.sent[0]["body"])

    def test_healthz_stays_open(self):
        h = _handler("/healthz")
        h.do_GET()
        self.assertEqual(h.sent[0], {"code": 200, "body": {"ok": True}, "extra": None})

    def test_every_api_route_401s_unauthenticated(self):
        for path in ("/api/config", "/api/health", "/version", "/api/unknown"):
            h = _handler(path)
            h.do_GET()
            self.assertEqual(h.sent[0]["code"], 401, path)
        for path in ("/api/query", "/api/connect", "/api/graphs", "/api/disconnect", "/api/logout"):
            h = _handler(path, body={})
            h.do_POST()
            self.assertEqual(h.sent[0]["code"], 401, path)

    def test_query_401_body_names_unauthorized(self):
        h = _handler("/api/query", body={"query": "MATCH (n) RETURN n"})
        h.do_POST()
        self.assertEqual(h.sent[0]["body"], {"error": "unauthorized"})

    def test_gate_does_not_mint_db_sessions(self):
        h = _handler("/api/query", body={})
        h.do_POST()
        self.assertEqual(len(app.SESSIONS), 0)

    def test_malformed_cookie_header_is_just_unauthenticated(self):
        h = _handler("/api/config", cookie=";;;agev_auth=broken[")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 401)


class TestLogin(_AuthEnv):
    def test_argon2_login_sets_httponly_session_cookie(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        h = _handler("/api/login")
        login(h)
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertEqual(h.sent[0]["body"], {"ok": True, "user": "alice"})
        cookie = sent_cookie(h)
        self.assertTrue(cookie.startswith("agev_auth="))
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn(f"Max-Age={app.SESSION_TTL}", cookie)
        sid = cookie.split("=", 1)[1].split(";", 1)[0]
        self.assertIn(sid, app.AUTH_SESSIONS)
        self.assertEqual(app.AUTH_SESSIONS[sid]["user"], "alice")
        self.assertGreater(app.AUTH_SESSIONS[sid]["expires"], self.clock.t)

    def test_bcrypt_hash_also_verifies(self):
        self._users_file([{"username": "bob", "password_hash": BCRYPT_HASH}])
        h = _handler("/api/login")
        login(h, "bob", "hunter2-pass")
        self.assertEqual(h.sent[0]["code"], 200)

    def test_authenticated_root_serves_graph_view(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        login(_handler("/api/login"))
        sid = next(iter(app.AUTH_SESSIONS))
        h = _handler("/", cookie=f"agev_auth={sid}")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        body = h.sent[0]["body"].decode()
        self.assertIn("vis-network", body, "authenticated / must be the viewer, not the login page")
        self.assertNotIn("Sign in", body)

    def test_authenticated_api_routes_open_up(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        login(_handler("/api/login"))
        sid = next(iter(app.AUTH_SESSIONS))
        h = _handler("/api/config", cookie=f"agev_auth={sid}")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertEqual(h.sent[0]["body"]["auto"], app.AUTO_CONNECT)

    def test_wrong_password_401s_with_generic_error(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        h = _handler("/api/login")
        login(h, password="wrong")
        self.assertEqual(h.sent[0]["code"], 401)
        self.assertEqual(h.sent[0]["body"], {"error": "invalid username or password"})
        self.assertIsNone(sent_cookie(h))
        self.assertEqual(len(app.AUTH_SESSIONS), 0)

    def test_unknown_user_is_indistinguishable_from_bad_password(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        h = _handler("/api/login")
        login(h, username="mallory")
        self.assertEqual(h.sent[0]["code"], 401)
        self.assertEqual(h.sent[0]["body"], {"error": "invalid username or password"})

    def test_missing_fields_400(self):
        h = _handler("/api/login")
        h._login({})
        self.assertEqual(h.sent[0]["code"], 400)
        h._login({"username": "alice"})
        self.assertEqual(h.sent[0]["code"], 400)
        h._login({"password": "x"})
        self.assertEqual(h.sent[0]["code"], 400)
        self.assertEqual(len(app.AUTH_SESSIONS), 0)

    def test_no_users_file_fails_closed(self):
        p = mock.patch.object(app, "USERS_FILE", "")
        p.start()
        self.addCleanup(p.stop)
        h = _handler("/api/login")
        login(h)
        self.assertEqual(h.sent[0]["code"], 401)

    def test_missing_users_file_fails_closed(self):
        p = mock.patch.object(app, "USERS_FILE", "/nonexistent/users.json")
        p.start()
        self.addCleanup(p.stop)
        h = _handler("/api/login")
        login(h)
        self.assertEqual(h.sent[0]["code"], 401)


class TestUsersFile(unittest.TestCase):
    def test_loads_dict_and_bare_list_formats(self):
        with _tmpdir() as d:
            for payload in (
                {"users": [{"username": "a", "password_hash": ARGON2_HASH}]},
                [{"username": "a", "password_hash": ARGON2_HASH}],
            ):
                path = Path(d) / "u.json"
                path.write_text(json.dumps(payload))
                users = app.load_users(str(path))
                self.assertEqual(users, {"a": ARGON2_HASH})

    def test_plaintext_password_hash_is_rejected(self):
        with _tmpdir() as d:
            path = Path(d) / "u.json"
            path.write_text(
                json.dumps({"users": [{"username": "a", "password_hash": "s3cret-password"}]})
            )
            with self.assertRaises(ValueError) as cm:
                app.load_users(str(path))
            self.assertIn("never plaintext", str(cm.exception))

    def test_entry_missing_hash_is_rejected(self):
        with _tmpdir() as d:
            path = Path(d) / "u.json"
            path.write_text(json.dumps({"users": [{"username": "a"}]}))
            with self.assertRaises(ValueError):
                app.load_users(str(path))


class TestSessionExpiry(_AuthEnv):
    def test_expired_session_is_pruned_and_401s(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        with mock.patch.object(app, "SESSION_TTL", 60):
            login(_handler("/api/login"))
        sid = next(iter(app.AUTH_SESSIONS))
        self.assertEqual(app.AUTH_SESSIONS[sid]["expires"], self.clock.t + 60)
        h = _handler("/api/config", cookie=f"agev_auth={sid}")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.clock.advance(60)  # exactly at expiry -> gone
        h2 = _handler("/api/config", cookie=f"agev_auth={sid}")
        h2.do_GET()
        self.assertEqual(h2.sent[0]["code"], 401)
        self.assertNotIn(sid, app.AUTH_SESSIONS, "expired session must be pruned server-side")

    def test_expired_session_root_serves_login_again(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        with mock.patch.object(app, "SESSION_TTL", 30):
            login(_handler("/api/login"))
        sid = next(iter(app.AUTH_SESSIONS))
        self.clock.advance(31)
        h = _handler("/", cookie=f"agev_auth={sid}")
        h.do_GET()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertIn(b"Sign in", h.sent[0]["body"])


class TestLogout(_AuthEnv):
    def _login_and_seed_db_session(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        login(_handler("/api/login"))
        auth_sid = next(iter(app.AUTH_SESSIONS))
        db_sid = "db-sid-123"
        db = _FakeDBSession()
        app.SESSIONS[db_sid] = db
        return auth_sid, db_sid, db

    def test_logout_invalidates_session_server_side(self):
        auth_sid, _, _ = self._login_and_seed_db_session()
        cookie = f"agev_auth={auth_sid}; agev_sid=db-sid-123; agev_csrf=tok"
        h = _handler("/api/logout", cookie=cookie, body={})
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertNotIn(
            auth_sid,
            app.AUTH_SESSIONS,
            "logout must remove the session server-side, not just the cookie",
        )
        # the invalidated cookie must no longer open anything
        h2 = _handler("/api/config", cookie=f"agev_auth={auth_sid}")
        h2.do_GET()
        self.assertEqual(h2.sent[0]["code"], 401)

    def test_logout_clears_both_cookies_and_closes_db_session(self):
        auth_sid, _, db = self._login_and_seed_db_session()
        cookie = f"agev_auth={auth_sid}; agev_sid=db-sid-123; agev_csrf=tok"
        h = _handler("/api/logout", cookie=cookie, body={})
        h.do_POST()
        cookies = [v for v in h.sent[0]["extra"] if v[0] == "Set-Cookie"]
        self.assertEqual(len(cookies), 2)
        for _, v in cookies:
            self.assertIn("Max-Age=0", v)
            self.assertIn("HttpOnly", v)
        self.assertEqual(db.close_calls, 1)
        self.assertNotIn("db-sid-123", app.SESSIONS)

    def test_unauthenticated_logout_is_gated_like_every_route(self):
        h = _handler("/api/logout", body={})
        h.do_POST()
        self.assertEqual(h.sent[0]["code"], 401)


class TestLoginRateLimit(_AuthEnv):
    def _fail_n(self, n, username="alice"):
        self._users_file([{"username": username, "password_hash": ARGON2_HASH}])
        codes = []
        for _ in range(n):
            h = _handler("/api/login")
            login(h, username=username, password="wrong")
            codes.append(h.sent[0]["code"])
        return codes

    def test_lockout_kicks_in_after_max_failures_even_for_correct_password(self):
        codes = self._fail_n(app.LOGIN_MAX_FAILS)
        self.assertEqual(codes, [401] * app.LOGIN_MAX_FAILS)
        h = _handler("/api/login")
        login(h)  # correct password — still blocked
        self.assertEqual(h.sent[0]["code"], 429)
        body = h.sent[0]["body"]
        self.assertGreater(body["retry_after"], 0)
        self.assertEqual(h.sent[0]["extra"]["Retry-After"], str(body["retry_after"]))
        self.assertEqual(len(app.AUTH_SESSIONS), 0)

    def test_backoff_doubles_per_extra_failure_and_caps(self):
        self._fail_n(app.LOGIN_MAX_FAILS)
        rec = app.LOGIN_FAILS["alice"]
        self.assertEqual(rec["locked_until"], self.clock.t + app.LOGIN_BACKOFF_BASE)
        self.clock.advance(app.LOGIN_BACKOFF_BASE + 1)
        self._fail_n(1)
        self.assertEqual(
            app.LOGIN_FAILS["alice"]["locked_until"], self.clock.t + app.LOGIN_BACKOFF_BASE * 2
        )
        # sweep failures until the cap holds
        for _ in range(20):
            self.clock.advance(app.LOGIN_BACKOFF_CAP + 1)
            self._fail_n(1)
        rec = app.LOGIN_FAILS["alice"]
        self.assertLessEqual(rec["locked_until"] - self.clock.t, app.LOGIN_BACKOFF_CAP + 1)
        self.assertEqual(rec["locked_until"] - self.clock.t, app.LOGIN_BACKOFF_CAP)

    def test_success_after_backoff_clears_failures(self):
        self._fail_n(app.LOGIN_MAX_FAILS)
        self.clock.advance(app.LOGIN_BACKOFF_BASE + 1)
        h = _handler("/api/login")
        login(h)  # correct password, lockout elapsed
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertNotIn("alice", app.LOGIN_FAILS)
        # and the slate is clean: a couple of failures no longer lock
        self._fail_n(2)
        self.assertEqual(app.LOGIN_FAILS["alice"]["locked_until"], 0)

    def test_lockout_is_per_username(self):
        self._users_file(
            [
                {"username": "alice", "password_hash": ARGON2_HASH},
                {"username": "bob", "password_hash": BCRYPT_HASH},
            ]
        )
        for _ in range(app.LOGIN_MAX_FAILS):
            login(_handler("/api/login"), username="alice", password="wrong")
        h = _handler("/api/login")
        login(h, username="bob", password="hunter2-pass")
        self.assertEqual(h.sent[0]["code"], 200, "bob must not inherit alice's lockout")

    def test_lockout_is_case_insensitive(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        for name in ("alice", "Alice", "ALICE", "alice", "Alice"):
            login(_handler("/api/login"), username=name, password="wrong")
        h = _handler("/api/login")
        login(h, username="aLiCe")
        self.assertEqual(h.sent[0]["code"], 429)

    def test_rate_limit_is_thread_safe(self):
        self._users_file([{"username": "alice", "password_hash": ARGON2_HASH}])
        codes = []
        errors = []

        def hammer():
            try:
                for _ in range(20):
                    h = _handler("/api/login")
                    login(h, password="wrong")
                    codes.append(h.sent[0]["code"])
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=hammer) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(codes), 8 * 20)
        for c in codes:
            self.assertIn(c, (401, 429))
        # the counter stops once the lockout is on (429s are answered by the
        # gate, not by counting), but the lockout did engage
        self.assertGreaterEqual(app.LOGIN_FAILS["alice"]["fails"], app.LOGIN_MAX_FAILS)


class TestOpenMode(unittest.TestCase):
    """AGEV_AUTH_ENABLED=0: no login, no user/pass — every route serves."""

    def setUp(self):
        app.AUTH_SESSIONS.clear()
        self._p = mock.patch.object(app, "AUTH_ENABLED", False)
        self._p.start()
        self.addCleanup(self._p.stop)

    def test_open_mode_auth_flag_in_meta(self):
        h = _handler("/api/meta")
        app.Handler.do_GET(h)
        self.assertEqual(h.sent[0]["code"], 200)
        self.assertIs(h.sent[0]["body"]["auth"], False)

    def test_open_mode_serves_index_without_login(self):
        h = _handler("/")
        app.Handler.do_GET(h)
        self.assertEqual(h.sent[0]["code"], 200)

    def test_open_mode_query_needs_no_session(self):
        h = _handler("/api/query")
        app.Handler.do_GET(h)
        # Gate passes (no 401); the route proceeds to its normal no-session
        # handling rather than being refused as unauthenticated.
        self.assertNotEqual(h.sent[0]["code"], 401)

    def test_open_mode_login_is_disabled(self):
        h = _handler("/api/login")
        h._body = lambda: {"username": "demo-user", "password": "x"}
        app.Handler.do_POST(h)
        self.assertEqual(h.sent[0]["code"], 400)
        self.assertIn("disabled", str(h.sent[0]["body"]))


if __name__ == "__main__":
    unittest.main()
