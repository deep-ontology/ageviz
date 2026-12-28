"""DAT-741: the AI query helper must not stall on a reasoning model.

glm-5.3-flash spends 10-15s+ thinking before a query reply, blowing the old
15s timeout. _ai_chat asks for non-thinking mode by default and falls back to
a plain request if a model rejects the field. These tests drive the REAL
_ai_chat with urlopen stubbed at the I/O edge (no source-text wiring asserts).

Lane-A review hardening: every test pins app.AI_THINKING explicitly so the
suite is independent of the ambient AGEVIZ_AI_THINKING env (import-time
binding), and the opt-out test covers ALL documented aliases, not just "on".
"""

import json
import os
import pathlib
import subprocess
import sys
import unittest
import urllib.error
from unittest import mock

import app


class _FakeResp:
    def __init__(self, payload):
        self._data = json.dumps(payload).encode()

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_REPLY = {"choices": [{"message": {"content": "MATCH (n) RETURN n"}}]}


def _capture():
    """Return (calls_list, fake_urlopen) recording each request body + timeout."""
    calls = []

    def fake(req, timeout=None):
        calls.append({"body": json.loads(req.data.decode()), "timeout": timeout})
        return _FakeResp(_REPLY)

    return calls, fake


class AiThinkingEnv(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(
            os.environ,
            {
                "AGEVIZ_AI_KEY": "test-key",
                "AGEVIZ_AI_MODEL": "test-model",
                "AGEVIZ_AI_BASE_URL": "http://localhost:9/v1",
            },
        )
        env.start()
        self.addCleanup(env.stop)

    def test_default_sends_thinking_disabled(self):
        calls, fake = _capture()
        with (
            mock.patch.object(app, "AI_THINKING", "disabled"),
            mock.patch("urllib.request.urlopen", side_effect=fake),
        ):
            out = app._ai_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(out, _REPLY)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["body"].get("thinking"), {"type": "disabled"})

    def test_default_timeout_has_headroom(self):
        self.assertEqual(app.AI_TIMEOUT, 30.0)
        calls, fake = _capture()
        with (
            mock.patch.object(app, "AI_THINKING", "disabled"),
            mock.patch("urllib.request.urlopen", side_effect=fake),
        ):
            app._ai_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(calls[0]["timeout"], 30.0)

    def test_opt_out_omits_thinking(self):
        # Every documented opt-out alias must omit the field. Pinning all four
        # catches a regression that drops "enabled"/"default"/"" from the tuple.
        for alias in ("on", "enabled", "default", ""):
            calls, fake = _capture()
            with (
                mock.patch.object(app, "AI_THINKING", alias),
                mock.patch("urllib.request.urlopen", side_effect=fake),
            ):
                app._ai_chat([{"role": "user", "content": "hi"}])
            self.assertNotIn("thinking", calls[0]["body"], f"alias={alias!r}")

    def test_custom_thinking_value_passthrough(self):
        calls, fake = _capture()
        with (
            mock.patch.object(app, "AI_THINKING", "low"),
            mock.patch("urllib.request.urlopen", side_effect=fake),
        ):
            app._ai_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(calls[0]["body"].get("thinking"), {"type": "low"})

    def test_400_fallback_retries_without_thinking(self):
        calls = []

        def fake(req, timeout=None):
            body = json.loads(req.data.decode())
            calls.append(body)
            if "thinking" in body:
                raise urllib.error.HTTPError(req.full_url, 400, "unsupported thinking", None, None)
            return _FakeResp(_REPLY)

        with (
            mock.patch.object(app, "AI_THINKING", "disabled"),
            mock.patch("urllib.request.urlopen", side_effect=fake),
        ):
            out = app._ai_chat([{"role": "user", "content": "hi"}])
        self.assertEqual(out, _REPLY)
        self.assertEqual(len(calls), 2)
        self.assertIn("thinking", calls[0])
        self.assertNotIn("thinking", calls[1])

    def test_400_without_thinking_propagates(self):
        def fake(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 400, "bad request", None, None)

        with (
            mock.patch.object(app, "AI_THINKING", "on"),
            mock.patch("urllib.request.urlopen", side_effect=fake),
        ):
            with self.assertRaises(urllib.error.HTTPError):
                app._ai_chat([{"role": "user", "content": "hi"}])


class AiThinkingImportDefault(unittest.TestCase):
    def test_import_default_is_disabled_without_env(self):
        """Import-time default must be 'disabled' when AGEVIZ_AI_THINKING is unset.

        Every other test in this module pins app.AI_THINKING with mock.patch.object,
        so flipping the module-level default ("disabled" -> "on") would leave them all
        green and silently restore the 15s hang for deployments that never set the
        knob. Drive a fresh interpreter with the env var removed to pin the default.
        """
        repo = pathlib.Path(__file__).resolve().parents[1]
        env = {k: v for k, v in os.environ.items() if k != "AGEVIZ_AI_THINKING"}
        code = (
            "import json, app; "
            "print(json.dumps({'thinking': app.AI_THINKING, 'timeout': app.AI_TIMEOUT}))"
        )
        p = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        vals = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertEqual(vals["thinking"], "disabled")
        self.assertEqual(vals["timeout"], 30.0)


if __name__ == "__main__":
    unittest.main()
