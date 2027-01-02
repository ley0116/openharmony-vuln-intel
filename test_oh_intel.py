"""Cross-platform contract tests for the unified oh_intel CLI entry point."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import oh_intel
import scheduler


class CrossPlatformCLI(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "路径 空格"
        self.root.mkdir(parents=True)
        self.enterContext(patch.object(scheduler, "CACHE", self.root / "cache"))
        stub = (
            "import json,os,sys\n"
            "print(json.dumps([sys.argv,os.getenv('TZ'),os.getenv('PYTHONUTF8'),__debug__]))\n"
        )
        for name in (
            "monitor",
            "dashboard",
            "operations",
            "health",
            "verify",
            "replay",
            "demo",
            "cvelist",
            "local_inventory",
            "advisory_feeds",
        ):
            (self.root / f"{name}.py").write_text(stub, encoding="utf-8")

    def invoke(self, *args, environ=None):
        env = {"PATH": "", "OH_INTERVAL": "25", "OH_SEND_ARGS": "--send feishu", "PYTHONOPTIMIZE": "1"}
        if environ:
            env.update(environ)
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = oh_intel.run(args, base=self.root, environ=env)
        return rc, out.getvalue(), err.getvalue()

    def test_help_and_unknown_command(self):
        rc, out, _ = self.invoke("help")
        self.assertEqual(rc, 0)
        self.assertIn("oh-intel check-dashboard", out)
        self.assertIn("oh-intel replay", out)
        rc, _, err = self.invoke("unknown-cmd")
        self.assertEqual(rc, 2)
        self.assertIn("未知操作", err)
        rc, _, err = self.invoke("init", "--extra")
        self.assertEqual(rc, 2)

    def test_dispatch_and_no_implicit_send_args(self):
        cases = {
            ("update",): ["monitor.py"],
            ("offline",): ["monitor.py", "--offline"],
            ("fast",): ["monitor.py", "--fast"],
            ("watch",): ["monitor.py", "--watch", "25"],
            ("serve", "--port", "8766"): ["monitor.py", "--serve", "--port", "8766"],
            ("check-dashboard", "--consistent"): ["dashboard.py", "--check", "--consistent"],
            ("verify",): ["verify.py"],
            ("replay", "--json"): ["replay.py", "--json"],
            ("demo",): ["demo.py"],
            ("health",): ["health.py", "--interval", "25"],
            ("bridge",): ["advisory_feeds.py"],
            ("status",): ["operations.py", "status"],
            ("queue", "--at", "7"): ["operations.py", "queue", "--at", "7"],
            ("sources", "--key", "notices"): ["operations.py", "sources", "--key", "notices"],
            ("history", "CVE-2026-0001"): ["operations.py", "history", "CVE-2026-0001"],
            ("reviews", "--stale-only"): ["operations.py", "reviews", "--stale-only"],
        }
        calls = []

        def fake_call(cmd, cwd, env):
            calls.append((cmd, cwd, env))
            return 0

        with patch.object(oh_intel.subprocess, "call", side_effect=fake_call):
            for args, expected in cases.items():
                calls.clear()
                rc, _, err = self.invoke(*args)
                self.assertEqual(rc, 0, err)
                cmd, cwd, env = calls[0]
                self.assertEqual(cwd, self.root)
                self.assertEqual(cmd[1:4], ["-B", "-X", "utf8"])
                self.assertEqual(cmd[5:], expected)
                self.assertEqual(env["TZ"], "Asia/Shanghai")
                self.assertEqual(env["PYTHONUTF8"], "1")
                self.assertNotIn("PYTHONOPTIMIZE", env)
                self.assertNotIn("--send", cmd)

    def test_writer_lock_returns_75_while_readers_remain_available(self):
        with (
            scheduler.single_writer(),
            patch.object(oh_intel.subprocess, "call", return_value=0) as sub,
        ):
            for writer in (
                "init",
                "initialize",
                "offline",
                "update",
                "fast",
                "watch",
                "bootstrap",
                "inventory",
                "review",
                "demo",
            ):
                rc, _, err = self.invoke(writer)
                self.assertEqual(rc, 75, writer)
                self.assertIn("采集目录正在使用", err)
            sub.assert_not_called()
            readers = ("status", "sources", "queue", "verify", "replay", "serve", "check-dashboard")
            for reader in readers:
                rc, _, err = self.invoke(reader)
                self.assertEqual(rc, 0, err)
            self.assertEqual(sub.call_count, len(readers))
