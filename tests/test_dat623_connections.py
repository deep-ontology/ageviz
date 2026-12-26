"""DAT-623: pgAdmin-style saved connections behind a Fernet-encrypted vault.

app.py must expose, all behind the request gate: GET /api/connections
(list WITHOUT passwords), POST /api/connections (create/update),
POST /api/connections/test and /api/connections/<name>/test (real psycopg2
probe), POST /api/connections/<name>/connect (one-click config hand-off) and
DELETE /api/connections/<name>.  The vault file (AGEV_VAULT_FILE) is encrypted
at rest with AGEV_VAULT_KEY and NO plaintext password is ever written to disk.
AGEViz is open access: the vault is NOT keyed by login user — every profile
lives in one shared namespace under the "default" key, and any session user
(or none, once auth is optional) sees the same server list.  With
AGEV_VAULT_FILE/AGEV_VAULT_KEY unset the feature is disabled (the UI hides
the sidebar).
"""

import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import psycopg2
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402

VAULT_KEY = Fernet.generate_key()
AUTH_SID = "authsid"


# ---------- harness ----------


class _AuthCookieHeaders:
    """Headers carrying the DAT-622 login cookie + DAT-525 CSRF pair."""

    def __init__(self, sid):
        self._sid = sid

    def get(self, name, default=None):
        if name == "Cookie":
            return f"agev_auth={self._sid}; agev_csrf=tok"
        if name == "X-CSRF-Token":
            return "tok"  # DAT-525: must match the agev_csrf cookie above
        return None


def _auth_handler(path="/api/connections", user="alice", body=None):
    h = object.__new__(app.Handler)
    h.path = path
    h.headers = _AuthCookieHeaders(AUTH_SID)
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    if body is not None:
        h._body = lambda: dict(body)
    return h


@contextmanager
def vault_env():
    """Point app's vault globals at a fresh temp file + real Fernet key."""
    with tempfile.TemporaryDirectory() as td:
        vf = os.path.join(td, "connections.json")
        with (
            mock.patch.object(app, "VAULT_FILE", vf),
            mock.patch.object(app, "VAULT_KEY", VAULT_KEY.decode("ascii")),
        ):
            yield vf


class _FakeTestConn:
    """Fake psycopg2 connection for the /test endpoint (AGE probe queries)."""

    closed = 0

    def cursor(self):
        return self

    def execute(self, sql, params=None):
        self._last = sql

    def fetchall(self):
        return [("g1",), ("g2",)]

    def fetchone(self):
        return ("1.6.0",) if "pg_extension" in self._last else ("PostgreSQL 16.1",)

    def close(self):
        pass


def _login_session(user="alice"):
    app.AUTH_SESSIONS[AUTH_SID] = {"user": user, "expires": time.time() + 999}


def _logout_session():
    app.AUTH_SESSIONS.pop(AUTH_SID, None)


PROFILE = {
    "name": "prod-age",
    "host": "10.0.0.7",
    "port": 5433,
    "database": "datasets",
    "graph": "demo",
    "user": "graphro",
    "password": "hunter2",
    "notes": "main cluster",
}


class VaultTestCase(unittest.TestCase):
    def setUp(self):
        _login_session()

    def tearDown(self):
        _logout_session()


class TestVaultStorage(VaultTestCase):
    def test_disabled_without_env(self):
        with (
            mock.patch.object(app, "VAULT_FILE", ""),
            mock.patch.object(app, "VAULT_KEY", VAULT_KEY.decode("ascii")),
        ):
            self.assertFalse(app.vault_available())
        with (
            mock.patch.object(app, "VAULT_FILE", "/tmp/x.json"),
            mock.patch.object(app, "VAULT_KEY", ""),
        ):
            self.assertFalse(app.vault_available())

    def test_disabled_with_bad_key(self):
        with vault_env(), mock.patch.object(app, "VAULT_KEY", "not-a-fernet-key"):
            self.assertFalse(app.vault_available())

    def test_save_and_list_roundtrip_omits_password(self):
        with vault_env():
            h = _auth_handler(body=dict(PROFILE))
            h.do_POST()
            self.assertEqual(h.sent[0][0], 200)
            h2 = _auth_handler()
            h2.do_GET()
            code, body = h2.sent[0]
            self.assertEqual((code, body["available"], len(body["connections"])), (200, True, 1))
            entry = body["connections"][0]
            self.assertNotIn("password", entry)
            self.assertEqual(entry["name"], "prod-age")
            self.assertEqual(entry["port"], 5433)
            self.assertEqual(entry["notes"], "main cluster")

    def test_no_plaintext_on_disk_and_password_double_wrapped(self):
        with vault_env() as vf:
            h = _auth_handler(body=dict(PROFILE))
            h.do_POST()
            with open(vf, "rb") as f:
                raw = f.read()
            self.assertNotIn(b"hunter2", raw)
            self.assertNotIn(b"prod-age", raw)
            self.assertNotIn(b"graphro", raw)
            doc = json.loads(Fernet(VAULT_KEY).decrypt(raw))
            prof = doc[app.VAULT_NAMESPACE]["prod-age"]
            self.assertNotIn("hunter2", json.dumps(prof))  # password is itself a token
            self.assertEqual(app._vault_password(prof), "hunter2")

    def test_wrong_key_fails_closed(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            with mock.patch.object(app, "VAULT_KEY", Fernet.generate_key().decode()):
                h = _auth_handler()
                h.do_GET()
                self.assertFalse(h.sent[0][1]["available"])
                self.assertNotIn("hunter2", json.dumps(h.sent[0][1]))

    def test_atomic_write_leaves_no_tmp(self):
        with vault_env() as vf:
            _auth_handler(body=dict(PROFILE)).do_POST()
            self.assertFalse(os.path.exists(vf + ".tmp"))

    def test_missing_vault_file_is_empty_dict(self):
        with vault_env():
            self.assertEqual(app.vault_read(), {})


class TestProfileValidation(VaultTestCase):
    def test_invalid_names_rejected(self):
        for bad in ["", "a/b", "..", "x" * 65, None]:
            with self.subTest(name=bad):
                with vault_env():
                    h = _auth_handler(body=dict(PROFILE, name=bad))
                    h.do_POST()
                    self.assertEqual(h.sent[0][0], 400)

    def test_name_is_trimmed(self):
        with vault_env():
            h = _auth_handler(body=dict(PROFILE, name=" prod-age "))
            h.do_POST()
            self.assertEqual(h.sent[0][1]["connection"]["name"], "prod-age")

    def test_bad_port_rejected(self):
        with vault_env():
            h = _auth_handler(body=dict(PROFILE, port="nope"))
            h.do_POST()
            self.assertEqual(h.sent[0][0], 400)

    def test_update_keeps_password_when_omitted(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            upd = {k: v for k, v in PROFILE.items() if k != "password"}
            upd["host"] = "10.0.0.8"
            _auth_handler(body=upd).do_POST()
            prof, pw = _auth_handler()._connection_profile("prod-age")
            self.assertEqual(prof["host"], "10.0.0.8")
            self.assertEqual(pw, "hunter2")
            h = _auth_handler()
            h.do_GET()
            self.assertEqual(len(h.sent[0][1]["connections"]), 1)  # updated, not duplicated

    def test_save_password_false_drops_password(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            upd = {k: v for k, v in PROFILE.items() if k != "password"}
            upd["save_password"] = False
            _auth_handler(body=upd).do_POST()
            _, pw = _auth_handler()._connection_profile("prod-age")
            self.assertEqual(pw, "")


class TestConnectionEndpoints(VaultTestCase):
    def test_auth_gate_on_every_endpoint(self):
        # Gate-on mode (AGEV_USERS_FILE configured): every endpoint 401s
        # without a login session. In open mode (#21) the gate passes by
        # design, so pin AUTH_ENABLED explicitly here.
        cases = [
            ("GET /api/connections", "/api/connections", "GET"),
            ("POST /api/connections", "/api/connections", "POST"),
            ("POST /api/connections/test", "/api/connections/test", "POST"),
            ("POST /api/connections/x/connect", "/api/connections/x/connect", "POST"),
            ("DELETE /api/connections/x", "/api/connections/x", "DELETE"),
        ]
        with vault_env():
            for label, path, _method in cases:
                with self.subTest(endpoint=label):
                    app.AUTH_SESSIONS.pop(AUTH_SID, None)  # no login session
                    with mock.patch.object(app, "AUTH_ENABLED", True):
                        h = _auth_handler(path=path, body=dict(PROFILE))
                        getattr(
                            h, {"GET": "do_GET", "POST": "do_POST", "DELETE": "do_DELETE"}[_method]
                        )()
                        self.assertEqual(h.sent[0][0], 401)

    def test_named_test_endpoint_with_fake_db(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            h = _auth_handler(path="/api/connections/prod-age/test")
            with mock.patch.object(app, "connect_db", side_effect=lambda cfg: _FakeTestConn()):
                h.do_POST()
            code, body = h.sent[0]
            self.assertEqual(code, 200)
            self.assertTrue(body["ok"])
            self.assertEqual(body["name"], "prod-age")
            self.assertIsInstance(body["latency_ms"], int)
            self.assertEqual(body["graphs"], ["g1", "g2"])
            self.assertEqual(body["server_version"]["age"], "1.6.0")

    def test_unsaved_fields_test_endpoint(self):
        with vault_env():
            h = _auth_handler(path="/api/connections/test", body=dict(PROFILE))
            with mock.patch.object(app, "connect_db", side_effect=lambda cfg: _FakeTestConn()):
                h.do_POST()
            self.assertTrue(h.sent[0][1]["ok"])

    def test_test_endpoint_reports_failure_without_raising(self):
        with vault_env():
            h = _auth_handler(path="/api/connections/test", body=dict(PROFILE))
            with mock.patch.object(
                app, "connect_db", side_effect=psycopg2.OperationalError("connection refused")
            ):
                h.do_POST()
            code, body = h.sent[0]
            self.assertEqual((code, body["ok"]), (200, False))
            self.assertIn("refused", body["error"])

    def test_test_unknown_name_404(self):
        with vault_env():
            h = _auth_handler(path="/api/connections/nope/test")
            h.do_POST()
            self.assertEqual(h.sent[0][0], 404)

    def test_connect_connects_server_side_without_password_in_response(self):
        """DAT-525 credential audit: one-click connect connects server-side —
        the stored password never appears in the response."""
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            h = _auth_handler(path="/api/connections/prod-age/connect")
            with mock.patch.object(app, "connect_db", side_effect=lambda cfg: _FakeTestConn()):
                h.do_POST()
            code, body = h.sent[0]
            self.assertEqual(code, 200)
            self.assertNotIn("config", body)
            self.assertNotIn("password", body)
            self.assertNotIn(b"hunter2", str(body).encode())
            self.assertEqual(
                (body["host"], body["port"], body["database"], body["user"]),
                ("10.0.0.7", 5433, "datasets", "graphro"),
            )
            self.assertEqual(body["graphs"], ["g1", "g2"])
            # and the list endpoint never hands it out either
            h2 = _auth_handler()
            h2.do_GET()
            self.assertNotIn("password", h2.sent[0][1]["connections"][0])

    def test_delete_removes_profile_then_404(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()
            h = _auth_handler(path="/api/connections/prod-age")
            h.do_DELETE()
            self.assertEqual(h.sent[0], (200, {"ok": True}))
            h2 = _auth_handler(path="/api/connections/prod-age")
            h2.do_DELETE()
            self.assertEqual(h2.sent[0][0], 404)
            h3 = _auth_handler()
            h3.do_GET()
            self.assertEqual(h3.sent[0][1]["connections"], [])

    def test_delete_unknown_404(self):
        with vault_env():
            h = _auth_handler(path="/api/connections/ghost")
            h.do_DELETE()
            self.assertEqual(h.sent[0][0], 404)

    def test_disabled_vault_503_on_save(self):
        with mock.patch.object(app, "VAULT_FILE", ""), mock.patch.object(app, "VAULT_KEY", ""):
            h = _auth_handler(body=dict(PROFILE))
            h.do_POST()
            self.assertEqual(h.sent[0][0], 503)

    def test_disabled_vault_list_says_unavailable(self):
        with mock.patch.object(app, "VAULT_FILE", ""), mock.patch.object(app, "VAULT_KEY", ""):
            h = _auth_handler()
            h.do_GET()
            code, body = h.sent[0]
            self.assertEqual((code, body["available"], body["connections"]), (200, False, []))


class TestSharedNamespace(VaultTestCase):
    """Open access: one shared server list, independent of any session user."""

    def test_vault_document_uses_the_default_namespace(self):
        with vault_env() as vf:
            _auth_handler(body=dict(PROFILE)).do_POST()
            with open(vf, "rb") as f:
                doc = json.loads(Fernet(VAULT_KEY).decrypt(f.read()))
            self.assertEqual(list(doc.keys()), ["default"])
            self.assertEqual(list(doc["default"].keys()), ["prod-age"])

    def test_list_is_identical_whatever_the_session_user(self):
        with vault_env():
            _auth_handler(body=dict(PROFILE)).do_POST()  # saved while "alice"
            for user in ("bob", "mallory"):
                with self.subTest(user=user):
                    _login_session(user)
                    h = _auth_handler(user=user)
                    h.do_GET()
                    conns = h.sent[0][1]["connections"]
                    self.assertEqual(len(conns), 1)
                    self.assertEqual(conns[0]["name"], "prod-age")
                    h2 = _auth_handler(user=user, path="/api/connections/prod-age/connect")
                    with mock.patch.object(
                        app, "connect_db", side_effect=lambda cfg: _FakeTestConn()
                    ):
                        h2.do_POST()
                    self.assertEqual(h2.sent[0][0], 200)
                    self.assertNotIn("hunter2", json.dumps(h2.sent[0][1]))

    def test_saved_profile_is_reachable_regardless_of_user_value(self):
        with vault_env():
            _login_session("whoever")
            _auth_handler(body=dict(PROFILE)).do_POST()
            prof, pw = _auth_handler()._connection_profile("prod-age")
            self.assertEqual(prof["host"], "10.0.0.7")
            self.assertEqual(pw, "hunter2")


class TestFrontendSavedServers(unittest.TestCase):
    """The template must wire the pgAdmin-style sidebar and dialog."""

    def setUp(self):
        self.tpl = (ROOT / "index.template.html").read_text()

    def test_sidebar_section_exists_and_hides_when_unavailable(self):
        self.assertIn('id="saved"', self.tpl)
        self.assertIn("Saved servers", self.tpl)
        self.assertIn('id="saved-list"', self.tpl)
        self.assertIn("!j.available", self.tpl)

    def test_one_click_connect_wiring(self):
        self.assertIn("/connect", self.tpl)
        self.assertIn("oneClickConnect", self.tpl)
        # DAT-525: one-click connects server-side; the shared onConnected
        # handler renders the response (no password in it to fill forms with)
        self.assertIn("onConnected(j", self.tpl)
        self.assertNotIn("j.config", self.tpl)

    def test_save_dialog_with_test_button_and_password_checkbox(self):
        self.assertIn('id="conn-dialog"', self.tpl)
        self.assertIn('id="cd-savepw"', self.tpl)  # save-checkbox
        self.assertIn('id="cd-test"', self.tpl)  # Test button
        self.assertIn('id="cd-delete"', self.tpl)
        self.assertIn("/api/connections/test", self.tpl)  # unsaved-fields probe

    def test_edit_entry_points(self):
        self.assertIn("✎", self.tpl)
        self.assertIn("oncontextmenu", self.tpl)

    def test_password_is_never_persisted_client_side(self):
        # localStorage is only used for the DAT-626 colour palette
        self.assertIn("localStorage.setItem(colStoreKey()", self.tpl)
        self.assertEqual(self.tpl.count("localStorage.setItem"), 1)
        self.assertNotIn("ageviz:password", self.tpl)

    def test_autoload_on_login(self):
        self.assertIn("loadConnections()", self.tpl)

    def test_built_index_html_is_in_sync(self):
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        built = (ROOT / "index.html").read_text()
        self.assertEqual(
            built,
            self.tpl.replace("__VIS__", vendor),
            "index.html is stale — run `make build` after editing index.template.html",
        )


if __name__ == "__main__":
    unittest.main()
