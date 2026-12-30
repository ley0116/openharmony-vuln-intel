"""Exercise the Linux launcher with a throwaway application and no external I/O."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAUNCHER = Path(__file__).with_name("oh-intel")


@unittest.skipUnless(
    sys.platform == "linux" and LAUNCHER.is_file(), "Linux distribution only"
)
class LinuxLauncher(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "测试 空格"
        (self.root / ".venv/bin").mkdir(parents=True)
        (self.root / ".venv/bin/python").symlink_to(sys.executable)
        (self.root / "cache").mkdir()
        self.launcher = self.root / "oh-intel"
        shutil.copyfile(LAUNCHER, self.launcher)
        self.env = {
            "PATH": os.environ["PATH"],
            "OH_INTERVAL": "30",
            "OH_SEND_ARGS": "--send qq",
            "PYTHONOPTIMIZE": "1",
        }
        stub = (
            "import json,os,sys\n"
            "print(json.dumps([sys.argv,os.getenv('TZ'),os.umask(0),__debug__]),flush=True)\n"
            "if '--watch' in sys.argv: sys.stdin.read()\n"
        )
        for script in (
            "monitor",
            "health",
            "verify",
            "cvelist",
            "local_inventory",
            "advisory_feeds",
        ):
            (self.root / f"{script}.py").write_text(stub, encoding="utf-8")

    def launch(self, *args, expected=0):
        result = subprocess.run(
            ["bash", self.launcher, *args],
            check=False,
            env=self.env,
            cwd=self.root.parent,
            timeout=15,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout

    def test_commands_in_named_directory_and_no_implicit_sending(self):
        for cmd, args in {
            "update": ["monitor.py"],
            "offline": ["monitor.py", "--offline"],
            "fast": ["monitor.py", "--fast"],
            "watch": ["monitor.py", "--watch", "30"],
            "bootstrap": ["cvelist.py", "--bootstrap"],
            "health": ["health.py", "--interval", "30"],
            "serve": ["monitor.py", "--serve"],
            "bridge": ["advisory_feeds.py"],
            "verify": ["verify.py"],
        }.items():
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    json.loads(self.launch(cmd)), [args, "Asia/Shanghai", 0o077, True]
                )
        self.launch("typo", expected=2)

    def test_explicit_options_and_timezone(self):
        self.env["TZ"] = "UTC"
        argv, tz, *_ = json.loads(self.launch("watch", "--send", "feishu", "qq"))
        self.assertEqual(
            argv, ["monitor.py", "--watch", "30", "--send", "feishu", "qq"]
        )
        self.assertEqual(tz, "UTC")
        path = "/tmp/公开 源码"
        self.assertEqual(
            json.loads(self.launch("inventory", "branch", path))[0][-1], path
        )

    def test_watch_excludes_all_writers_but_not_dashboard(self):
        with subprocess.Popen(
            ["bash", self.launcher, "watch"],
            env=self.env,
            cwd=self.root.parent,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            encoding="utf-8",
        ) as watcher:
            try:
                self.assertIn("--watch", watcher.stdout.readline())
                for action in (
                    "watch",
                    "update",
                    "offline",
                    "fast",
                    "bootstrap",
                    "inventory",
                ):
                    self.launch(action, expected=75)
                self.assertIn("--serve", self.launch("serve"))
            finally:
                watcher.communicate(timeout=10)
        self.assertEqual(watcher.returncode, 0)
        self.launch("update")

    def test_uninitialized_and_corrupt_bootstrap_are_rejected(self):
        (self.root / ".venv/bin/python").unlink()
        self.launch("update", expected=2)
        wheels = self.root / "deploy/wheelhouse"
        wheels.mkdir(parents=True)
        (wheels / "pip-1-py3-none-any.whl").write_bytes(b"incomplete")
        (self.root / "deploy/linux.lock").write_text(
            "pip==1 --hash=sha256:" + "0" * 64 + "\n"
        )
        self.env["OH_PYTHON"] = sys.executable
        self.launch("init", expected=2)
        self.assertFalse((self.root / "output").exists())
