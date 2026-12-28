"""DAT-635: OpenAI-compatible AI query helper.

Enabled iff AGEVIZ_AI_KEY and AGEVIZ_AI_MODEL are set (base URL defaults to
the public OpenAI API).  POST /api/ai/query turns a plain-language ask into a
Cypher (or SQL) suggestion using schema facts only — never row data — and
never executes it.  Upstream failures become a 502 whose message is redacted
of the key / base URL / model, which are never logged or echoed anywhere.
"""

import json
import os
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402

AI_ENV = {
    "AGEVIZ_AI_KEY": "sk-secret-test-key",
    "AGEVIZ_AI_MODEL": "test-model",
    # default base URL applies unless overridden per-test
}


def _bare_handler(sid="authsid"):
    h = object.__new__(app.Handler)
    h.sent = []
    h._send = lambda code, obj, *a, **kw: h.sent.append((code, obj))
    # The DAT-622 login gate runs before routing: carry a live auth session.
    app.AUTH_SESSIONS[sid] = {"user": "tester", "expires": time.time() + 999}

    class _H:
        def get(self, name, default=None):
            if name == "Cookie":
                return f"agev_auth={sid}"
            return None

    h.headers = _H()
    return h


def _upstream_reply(content):
    return {"choices": [{"message": {"content": content}}]}


class TestAiConfigGating(unittest.TestCase):
    def test_unconfigured_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(app.ai_available())
            cfg = app.ai_cfg()
            self.assertEqual(cfg["key"], "")
            self.assertEqual(cfg["model"], "")
            self.assertEqual(cfg["base_url"], "https://api.openai.com/v1")

    def test_enabled_iff_key_and_model(self):
        with mock.patch.dict(
            os.environ, {"AGEVIZ_AI_KEY": "k", "AGEVIZ_AI_MODEL": "m"}, clear=True
        ):
            self.assertTrue(app.ai_available())
        with mock.patch.dict(os.environ, {"AGEVIZ_AI_KEY": "k"}, clear=True):
            self.assertFalse(app.ai_available())
        with mock.patch.dict(os.environ, {"AGEVIZ_AI_MODEL": "m"}, clear=True):
            self.assertFalse(app.ai_available())

    def test_base_url_override_is_stripped(self):
        with mock.patch.dict(
            os.environ, {"AGEVIZ_AI_BASE_URL": "http://llm.local/v1/"}, clear=True
        ):
            self.assertEqual(app.ai_cfg()["base_url"], "http://llm.local/v1")


class TestMetaFlag(unittest.TestCase):
    def test_meta_reports_unavailable(self):
        h = _bare_handler()
        h.path = "/api/meta"
        h.do_GET()
        self.assertEqual(h.sent[0][1]["ai"], {"available": False})

    def test_meta_reports_available_and_never_exposes_model_or_key(self):
        h = _bare_handler()
        h.path = "/api/meta"
        with mock.patch.dict(os.environ, AI_ENV, clear=True):
            h.do_GET()
        ai = h.sent[0][1]["ai"]
        self.assertEqual(ai, {"available": True})
        self.assertNotIn("model", ai)
        self.assertNotIn("sk-secret-test-key", json.dumps(h.sent[0][1]))


class TestAiQueryEndpoint(unittest.TestCase):
    def setUp(self):
        self.h = _bare_handler()
        self.env = mock.patch.dict(os.environ, AI_ENV, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_unconfigured_returns_400(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.h._ai_query({"ask": "show me everything"})
        code, body = self.h.sent[0]
        self.assertEqual(code, 400)
        self.assertFalse(body["available"])
        self.assertIn("AGEVIZ_AI_KEY", body["error"])

    def test_ask_is_required(self):
        with self.assertRaises(ValueError):
            self.h._ai_query({})
        with self.assertRaises(ValueError):
            self.h._ai_query({"ask": "   "})

    def test_ask_is_length_capped(self):
        with self.assertRaises(ValueError):
            self.h._ai_query({"ask": "x" * (app.AI_MAX_ASK + 1)})

    def test_success_returns_suggested_query(self):
        with mock.patch.object(
            app,
            "_ai_chat",
            return_value=_upstream_reply("```cypher\nMATCH (n) RETURN n LIMIT 10\n```"),
        ):
            self.h._ai_query({"ask": "show some nodes"})
        code, body = self.h.sent[0]
        self.assertEqual(code, 200)
        self.assertEqual(body, {"ok": True, "query": "MATCH (n) RETURN n LIMIT 10"})

    def test_prompt_carries_schema_facts_and_only_query_instruction(self):
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            seen["user"] = messages[1]["content"]
            return _upstream_reply("MATCH (n) RETURN n LIMIT 1")

        with mock.patch.object(app.Handler, "_ai_schema", return_value=[]):
            with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
                self.h._ai_query({"ask": "count the nodes", "graph": "demo_graph"})
        sysp = seen["system"]
        self.assertIn("demo_graph", sysp)
        self.assertIn("Cypher", sysp)
        self.assertIn("ONLY the query", sysp)
        self.assertNotIn("SQL", sysp)
        self.assertEqual(seen["user"], "count the nodes")
        self.assertIn("schema unknown", sysp)  # no session, no schema facts

    def test_sql_mode_prompt_switches_language_and_hints_cypher_wrapping(self):
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            return _upstream_reply("SELECT 1")

        with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
            self.h._ai_query({"ask": "counts per label", "graph": "g", "sqlMode": True})
        self.assertIn("SQL", seen["system"])
        self.assertIn("cypher(", seen["system"])

    def test_schema_lines_formatting_and_row_data_never_sent(self):
        schema = [("demo_label_a", "v", 30), ("demo_rel_b", "e", 12)]
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            return _upstream_reply("MATCH (n) RETURN n LIMIT 1")

        with mock.patch.object(app.Handler, "_ai_schema", return_value=schema):
            with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
                self.h._ai_query({"ask": "overview", "graph": "demo_graph"})
        self.assertIn("- demo_label_a: 30 nodes", seen["system"])
        self.assertIn("- demo_rel_b: 12 edges", seen["system"])
        self.assertNotIn("properties", seen["system"])  # schema facts only

    def test_schema_entries_are_capped(self):
        schema = [(f"L{i}", "v", i) for i in range(app.AI_MAX_SCHEMA_ENTRIES + 20)]
        seen = {}

        def fake_chat(messages, timeout=app.AI_TIMEOUT):
            seen["system"] = messages[0]["content"]
            return _upstream_reply("MATCH (n) RETURN n LIMIT 1")

        with mock.patch.object(app.Handler, "_ai_schema", return_value=schema):
            with mock.patch.object(app, "_ai_chat", side_effect=fake_chat):
                self.h._ai_query({"ask": "overview", "graph": "g"})
        self.assertEqual(seen["system"].count("\n- "), app.AI_MAX_SCHEMA_ENTRIES)

    def test_upstream_failure_is_502_and_redacted(self):
        exc = urllib.error.URLError(
            "cannot reach https://llm-secret.local/v1/chat/completions with sk-secret-test-key"
        )
        with mock.patch.dict(
            os.environ,
            dict(AI_ENV, AGEVIZ_AI_BASE_URL="https://llm-secret.local/v1"),
            clear=True,
        ):
            with mock.patch.object(app, "_ai_chat", side_effect=exc):
                self.h._ai_query({"ask": "hi"})
        code, body = self.h.sent[0]
        self.assertEqual(code, 502)
        self.assertNotIn("sk-secret-test-key", body["error"])
        self.assertNotIn("llm-secret.local", body["error"])
        self.assertIn("[redacted]", body["error"])

    def test_empty_reply_is_502(self):
        with mock.patch.object(app, "_ai_chat", return_value=_upstream_reply("   ")):
            self.h._ai_query({"ask": "hi"})
        self.assertEqual(self.h.sent[0][0], 502)

    def test_unusable_reply_structure_is_502(self):
        with mock.patch.object(app, "_ai_chat", return_value={"nope": 1}):
            self.h._ai_query({"ask": "hi"})
        self.assertEqual(self.h.sent[0][0], 502)

    def test_suggestion_is_never_executed_here(self):
        # the endpoint must not touch the DB session query path — no psycopg2
        # cursor is ever created (ai helpers only build a prompt)
        with mock.patch.object(app.Handler, "_ai_schema", return_value=[]):
            with mock.patch.object(
                app, "_ai_chat", return_value=_upstream_reply("MATCH (n) RETURN n LIMIT 1")
            ):
                self.h._ai_query({"ask": "hi", "graph": "g"})
        self.assertEqual(self.h.sent[0][0], 200)


class TestAiChatWireFormat(unittest.TestCase):
    def test_chat_completions_request_shape(self):
        captured = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(_upstream_reply("MATCH (n) RETURN n")).encode()

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["payload"] = json.loads(req.data.decode())
            captured["timeout"] = timeout
            return FakeResp()

        with mock.patch.dict(
            os.environ,
            dict(AI_ENV, AGEVIZ_AI_BASE_URL="http://llm.local/v1"),
            clear=True,
        ):
            with mock.patch.object(app.urllib.request, "urlopen", side_effect=fake_urlopen):
                body = app._ai_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(captured["url"], "http://llm.local/v1/chat/completions")
        self.assertEqual(captured["timeout"], 30)  # DAT-741: headroom for reasoning models
        self.assertEqual(captured["payload"]["model"], "test-model")
        self.assertEqual(captured["headers"]["authorization"], "Bearer sk-secret-test-key")
        self.assertIn("MATCH (n) RETURN n", body["choices"][0]["message"]["content"])


class TestAiSchema(unittest.TestCase):
    def _fake_sess(self, scripted):
        """A session whose conn answers each execute() from a scripted queue."""

        class Cur:
            def execute(self, sql, params=None):
                for needle, rows in scripted:
                    if needle in sql:
                        self.rows = rows
                        return
                self.rows = []

            def fetchall(self):
                return self.rows

        class Conn:
            def cursor(self):
                return Cur()

        sess = SimpleNamespace(conn=Conn(), lock=threading.Lock(), cfg={"graph": "demo_graph"})
        return sess

    def test_schema_labels_and_counts(self):
        h = _bare_handler()
        sess = self._fake_sess(
            [
                ("ag_label", [("demo_label_a", "v"), ("demo_rel_b", "e")]),
                ("count(*)", [(30,)]),
            ]
        )
        with mock.patch.object(app.Handler, "_session", return_value=("sid", sess, False)):
            with mock.patch.object(app, "_retry_operational", lambda s, fn: fn(s.conn)):
                schema = h._ai_schema("demo_graph")
        self.assertEqual(schema, [("demo_label_a", "v", 30), ("demo_rel_b", "e", 30)])

    def test_no_session_means_no_schema(self):
        h = _bare_handler()
        with mock.patch.object(app.Handler, "_session", return_value=("sid", None, False)):
            self.assertEqual(h._ai_schema("demo_graph"), [])

    def test_bad_graph_name_means_no_schema(self):
        h = _bare_handler()
        self.assertEqual(h._ai_schema("bad; drop table"), [])

    def test_count_failure_degrades_to_unknown_count(self):
        h = _bare_handler()
        sess = self._fake_sess([("ag_label", [("demo_label_a", "v")])])
        # count(*) has no scripted row -> fetchall returns [] -> IndexError path
        with mock.patch.object(app.Handler, "_session", return_value=("sid", sess, False)):
            with mock.patch.object(app, "_retry_operational", lambda s, fn: fn(s.conn)):
                schema = h._ai_schema("demo_graph")
        self.assertEqual(schema, [("demo_label_a", "v", None)])


class TestFrontendAiHelper(unittest.TestCase):
    def setUp(self):
        self.tpl = (ROOT / "index.template.html").read_text()
        self.js = self.tpl.split("<script>")[2]

    def test_button_hidden_by_default_and_gated_on_meta(self):
        self.assertIn('id="btn-ai" class="muted" style="display:none"', self.tpl)
        self.assertIn("m.ai.available", self.tpl)

    def test_dialog_elements(self):
        for el in ("ai-dialog", "ai-ask", "ai-go", "ai-insert", "ai-suggestion", "ai-close"):
            self.assertIn(f'id="{el}"', self.tpl)

    def test_ask_posts_schema_context_payload(self):
        self.assertIn(
            'post("/api/ai/query", {ask: ask, graph: state.graph, sqlMode: state.sqlMode})', self.js
        )

    def test_insert_never_auto_runs(self):
        fn = self.js[self.js.index('$("ai-insert").onclick = function(){') :]
        fn = fn[: fn.index("};")]
        self.assertIn('$("query").value = ai.last', fn)
        self.assertNotIn("run(", fn)

    def test_suggestion_shown_before_insert(self):
        self.assertIn('$("ai-suggestion").textContent = ai.last;', self.js)

    def test_escape_closes_dialog(self):
        self.assertIn(
            'if($("ai-dialog").style.display === "flex"){ closeAiDialog(); return; }', self.js
        )

    def test_no_secrets_or_env_names_in_frontend(self):
        self.assertNotIn("AGEVIZ_AI", self.tpl)
        self.assertNotIn("sk-", self.tpl)


if __name__ == "__main__":
    unittest.main()
