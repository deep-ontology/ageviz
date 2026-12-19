"""DAT-626 part 2: vision-model colour advisor.

The advisor uses a server-configured OpenAI-compatible endpoint
(AGEVIZ_VISION_URL / AGEVIZ_VISION_KEY / AGEVIZ_VISION_MODEL).  Without the
env config the feature must 503 on the API and be hidden in the UI — the
luminance-based default label colouring is independent of it.  Chosen
colours persist per connected user in localStorage with a before/after
comparison in the UI.
"""
import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402

VISION_ENV = {
    "AGEVIZ_VISION_URL": "http://vision.local/v1",
    "AGEVIZ_VISION_KEY": "sk-test",
    "AGEVIZ_VISION_MODEL": "gpt-4o-mini",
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


def _upstream_reply(colors):
    content = "Here you go:\n```json\n" + json.dumps({"colors": colors}) + "\n```"
    return {"choices": [{"message": {"content": content}}]}


LABELS = [{"label": "PROBLEM", "count": 30, "current": "#4a90d9"},
          {"label": "HYPOTHESIS", "count": 12, "current": "#e8a13a"}]


class TestVisionConfigGating(unittest.TestCase):
    def test_unconfigured_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(app.vision_available())
            self.assertEqual(app.vision_cfg(), {"url": "", "key": "", "model": ""})

    def test_url_and_model_required_key_optional(self):
        with mock.patch.dict(os.environ, {"AGEVIZ_VISION_URL": "http://x",
                                          "AGEVIZ_VISION_MODEL": "m"}, clear=True):
            self.assertTrue(app.vision_available())

    def test_url_without_model_is_not_available(self):
        with mock.patch.dict(os.environ, {"AGEVIZ_VISION_URL": "http://x"}, clear=True):
            self.assertFalse(app.vision_available())

    def test_meta_reports_unavailable_and_hides_model(self):
        h = _bare_handler()
        h.path = "/api/meta"
        h.do_GET()
        code, body = h.sent[0]
        self.assertEqual(code, 200)
        self.assertEqual(body["vision"], {"available": False, "model": None})

    def test_meta_reports_available_with_model(self):
        h = _bare_handler()
        h.path = "/api/meta"
        with mock.patch.dict(os.environ, VISION_ENV, clear=True):
            h.do_GET()
        self.assertEqual(h.sent[0][1]["vision"],
                         {"available": True, "model": "gpt-4o-mini"})


class TestColourAdviceEndpoint(unittest.TestCase):
    def setUp(self):
        self.h = _bare_handler()
        self.env = mock.patch.dict(os.environ, VISION_ENV, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_unconfigured_returns_503_not_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.h._colour_advice({"labels": LABELS})
        code, body = self.h.sent[0]
        self.assertEqual(code, 503)
        self.assertFalse(body["available"])
        self.assertIn("AGEVIZ_VISION_URL", body["error"])

    def test_labels_required(self):
        with self.assertRaises(ValueError):
            self.h._colour_advice({})
        with self.assertRaises(ValueError):
            self.h._colour_advice({"labels": []})
        with self.assertRaises(ValueError):
            self.h._colour_advice({"labels": ["PROBLEM"]})

    def test_success_returns_suggested_colours(self):
        with mock.patch.object(app, "_vision_chat",
                               return_value=_upstream_reply(
                                   {"PROBLEM": "#FF6B4A", "HYPOTHESIS": "#3ad09e"})):
            self.h._colour_advice({"labels": LABELS})
        code, body = self.h.sent[0]
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["colors"], {"PROBLEM": "#ff6b4a", "HYPOTHESIS": "#3ad09e"})
        self.assertEqual(body["model"], "gpt-4o-mini")

    def test_unknown_labels_and_invalid_colours_filtered(self):
        reply = _upstream_reply({"PROBLEM": "#ff6b4a", "GHOST": "#123456",
                                 "HYPOTHESIS": "red", "BAD": "#000000"})
        with mock.patch.object(app, "_vision_chat", return_value=reply):
            self.h._colour_advice({"labels": LABELS})
        self.assertEqual(self.h.sent[0][1]["colors"], {"PROBLEM": "#ff6b4a"})

    def test_upstream_failure_is_502(self):
        with mock.patch.object(app, "_vision_chat", side_effect=OSError("boom")):
            self.h._colour_advice({"labels": LABELS})
        self.assertEqual(self.h.sent[0][0], 502)
        self.assertTrue(self.h.sent[0][1]["error"].startswith("vision endpoint failed:"))

    def test_unusable_reply_is_502(self):
        with mock.patch.object(app, "_vision_chat",
                               return_value={"choices": [{"message": {"content": "sorry, no json"}}]}):
            self.h._colour_advice({"labels": LABELS})
        self.assertEqual(self.h.sent[0][0], 502)

    def test_all_invalid_colours_is_502(self):
        with mock.patch.object(app, "_vision_chat",
                               return_value=_upstream_reply({"PROBLEM": "#000000"})):
            self.h._colour_advice({"labels": LABELS})
        self.assertEqual(self.h.sent[0][0], 502)

    def test_labels_capped_at_64(self):
        seen = {}

        def fake_chat(messages, timeout=30):
            seen["prompt"] = messages[0]["content"]
            return _upstream_reply({"L0": "#123456"})

        labels = [{"label": f"L{i}", "count": 1, "current": None} for i in range(100)]
        with mock.patch.object(app, "_vision_chat", side_effect=fake_chat):
            self.h._colour_advice({"labels": labels})
        self.assertEqual(seen["prompt"].count("\n- "), 64)

    def test_vision_chat_sends_openai_compatible_payload(self):
        captured = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(_upstream_reply({"PROBLEM": "#123456"})).encode()

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["headers"] = dict(req.header_items())
            captured["payload"] = json.loads(req.data.decode())
            return FakeResp()

        with mock.patch.object(app.urllib.request, "urlopen", side_effect=fake_urlopen):
            body = app._vision_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(captured["url"], "http://vision.local/v1/chat/completions")
        self.assertEqual(captured["payload"]["model"], "gpt-4o-mini")
        self.assertIn("authorization", {k.lower() for k in captured["headers"]})
        self.assertIn('"colors"', body["choices"][0]["message"]["content"])


class TestColourValidation(unittest.TestCase):
    def test_normalise_hex(self):
        self.assertEqual(app.normalise_hex("#FF6B4A"), "#ff6b4a")
        self.assertEqual(app.normalise_hex(" #ff6b4a "), "#ff6b4a")
        self.assertIsNone(app.normalise_hex("red"))
        self.assertIsNone(app.normalise_hex("#fff"))
        self.assertIsNone(app.normalise_hex("#ff6b4"))
        self.assertIsNone(app.normalise_hex("#000000"))
        self.assertIsNone(app.normalise_hex("#ffffff"))
        self.assertIsNone(app.normalise_hex(None))

    def test_parse_vision_json_handles_fences_and_prose(self):
        self.assertEqual(app._parse_vision_json('```json\n{"colors": {"a": "#112233"}}\n```'),
                         {"colors": {"a": "#112233"}})
        self.assertEqual(app._parse_vision_json('prose {"colors":{}} trailing'),
                         {"colors": {}})
        with self.assertRaises(ValueError):
            app._parse_vision_json("no json here")


class TestFrontendAdvisor(unittest.TestCase):
    def setUp(self):
        self.tpl = (ROOT / "index.template.html").read_text()

    def test_button_hidden_by_default_and_gated_on_meta(self):
        self.assertIn('id="btn-colours" style="display:none"', self.tpl)
        self.assertIn("m.vision.available", self.tpl)
        self.assertIn('"/api/meta"', self.tpl)

    def test_before_after_panel_with_apply(self):
        self.assertIn('id="palette-panel"', self.tpl)
        self.assertIn("showPaletteAdvice", self.tpl)
        self.assertIn('id="pp-apply"', self.tpl)
        self.assertIn('id="pp-cancel"', self.tpl)
        self.assertIn("pendingColours", self.tpl)

    def test_colours_persist_per_user_in_localstorage(self):
        self.assertIn("function colStoreKey()", self.tpl)
        self.assertIn('"ageviz:colours:"', self.tpl)
        self.assertIn("function saveColours()", self.tpl)
        self.assertIn("function loadSavedColours()", self.tpl)
        self.assertIn("localStorage.setItem", self.tpl)
        self.assertIn("localStorage.getItem", self.tpl)

    def test_luminance_default_does_not_depend_on_vision(self):
        # The merged luminance-based default must stay self-contained.
        self.assertIn("function relLum(", self.tpl)
        self.assertIn("function textColorFor(", self.tpl)
        fn = self.tpl[self.tpl.index("function textColorFor("):]
        fn = fn[:fn.index("}")]
        self.assertNotIn("vision", fn.lower())
        self.assertNotIn("AGEVIZ_VISION", self.tpl.split("<script>")[1])

    def test_built_index_html_is_in_sync(self):
        vendor = (ROOT / "vendor" / "vis-network.min.js").read_text()
        built = (ROOT / "index.html").read_text()
        self.assertEqual(built, (ROOT / "index.template.html").read_text().replace("__VIS__", vendor),
                         "index.html is stale — run `make build` after editing index.template.html")


if __name__ == "__main__":
    unittest.main()
