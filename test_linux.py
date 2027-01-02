"""Exercise the Linux launcher with a throwaway application and no external I/O."""

import hashlib
from contextlib import closing
from urllib.request import ProxyHandler, build_opener
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

LAUNCHER = Path(__file__).with_name("oh-intel")


class DashboardReadiness(unittest.TestCase):
    def test_requires_dashboard_and_imported_database(self):
        import threading
        from functools import partial
        from unittest.mock import patch

        import collect
        import dashboard
        import ledger
        import storage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            handler = partial(dashboard.Reader, directory=tmp)
            with (
                patch.object(storage, "DB", root / "monitor.sqlite3"),
                dashboard.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server,
            ):
                thread = threading.Thread(target=server.serve_forever, args=(0.02,))
                thread.start()
                port = server.server_port
                try:
                    index = root / "index.html"
                    index.write_text("not a dashboard")
                    self.assertFalse(dashboard.ready(port))
                    index.write_bytes(Path(dashboard.__file__).with_name("dashboard.html").read_bytes())
                    self.assertFalse(dashboard.ready(port))
                    self.assertFalse(storage.DB.exists())
                    with closing(storage.connect(storage.DB)) as db:
                        self.assertFalse(dashboard.ready(port))
                        stats = dict(mode="seed", history={}, sources={}, warnings=[], references={}, lifecycle=[])
                        stats.update(records=1, offline=True, seeded=True)
                        rows = [dict(id="DEMO", group="上游初筛", kind="测试")]
                        stats["delta"] = ledger.archive(db, rows, stats)
                        self.assertTrue(dashboard.ready(port))
                        self.assertFalse(dashboard.ready(port, consistent=True))
                        with patch.object(dashboard, "OUT", root):
                            dashboard.export(stats, rows, [])
                        collect.dump(root / "summary.json", stats)
                        dashboard.finish(root, stats)
                        self.assertTrue(dashboard.ready(port, consistent=True))
                        storage.log_run(db, 1, 2, "fast", {
                            "notices": {"success": 1, "errors": ["private-error"]},
                            "private-source": {"failed": 1}}, ["private-warning"])
                        opener = build_opener(ProxyHandler({}))
                        with opener.open(f"http://127.0.0.1:{port}/api/sources", timeout=4) as res:
                            history = json.load(res)
                        self.assertNotIn("private-", str(history))
                        self.assertEqual(history["runs"][0]["sources"]["notices"]["success"], 1)
                        ledger.archive(db, rows, stats)
                        self.assertTrue(dashboard.ready(port))
                        self.assertFalse(dashboard.ready(port, consistent=True))
                        index.unlink()
                        self.assertFalse(dashboard.ready(port))
                finally:
                    server.shutdown()
                    thread.join(timeout=5)
            self.assertFalse(dashboard.ready(port))


@unittest.skipUnless(sys.platform == "linux" and LAUNCHER.is_file(), "Linux distribution only")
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
            "check-dashboard": ["dashboard.py", "--check"],
            "bridge": ["advisory_feeds.py"],
            "verify": ["verify.py"],
            "replay": ["replay.py"],
            "demo": ["demo.py"],
        }.items():
            with self.subTest(cmd=cmd):
                self.assertEqual(json.loads(self.launch(cmd)), [args, "Asia/Shanghai", 0o077, True])
        self.launch("typo", expected=2)

    def test_explicit_options_and_timezone(self):
        self.env["TZ"] = "UTC"
        argv, tz, *_ = json.loads(self.launch("watch", "--send", "feishu", "qq"))
        self.assertEqual(argv, ["monitor.py", "--watch", "30", "--send", "feishu", "qq"])
        self.assertEqual(tz, "UTC")
        path = "/tmp/公开 源码"
        self.assertEqual(json.loads(self.launch("inventory", "branch", path))[0][-1], path)

    def test_watch_excludes_all_writers_but_not_dashboard(self):
        self.env["OH_PYTHON"] = shutil.which("false")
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
                    "init",
                    "watch",
                    "update",
                    "offline",
                    "fast",
                    "bootstrap",
                    "inventory",
                    "review",
                    "demo",
                ):
                    self.launch(action, expected=75)
                self.assertIn("--serve", self.launch("serve"))
                self.assertEqual(
                    json.loads(self.launch("replay", "--json"))[0], ["replay.py", "--json"]
                )
                for args in (
                    ["status"],
                    ["sources", "--key", "notices", "--limit", "2"],
                    ["queue", "--compare", "9", "--pending-only"],
                    ["history", "DEMO"],
                    ["reviews", "--stale-only"],
                    ["template", "DEMO", "--repo", "sample", "-o", "/tmp/a b"],
                    ["backup", "/tmp/新 备份"],
                ):
                    self.assertEqual(json.loads(self.launch(*args))[0], ["operations.py", *args])
            finally:
                watcher.communicate(timeout=10)
        self.assertEqual(watcher.returncode, 0)
        self.launch("update")
        self.assertEqual(
            json.loads(self.launch("review", "a b.json"))[0], ["operations.py", "review", "a b.json"]
        )

    def test_dashboard_wal_live_and_after_shutdown(self):
        import ledger
        import storage

        directory = self.root / "state"
        path = directory / "monitor.sqlite3"
        directory.mkdir()
        opener = build_opener(ProxyHandler({}))
        stats = dict(mode="full", history={}, sources={}, warnings=[], references={}, lifecycle=[])

        def archive(db, score):
            ledger.archive(db, [dict(id="DEMO", group="上游初筛", score=score)], stats)

        def verify(expected):
            for child in directory.iterdir():
                child.chmod(0o444)
            directory.chmod(0o555)
            try:

                def fetch(api):
                    with opener.open(base + api, timeout=8) as res:
                        body = json.load(res)
                    self.assertTrue(body["available"], api)
                    return body

                self.assertEqual(fetch("status")["counts"]["builds"], expected)
                self.assertEqual(fetch("sources")["runs"], [])
                latest = fetch("history?id=DEMO")["changes"][0]
                self.assertEqual((latest["build"], latest["score"]), (expected, 7.9))
            finally:
                directory.chmod(0o700)
                for child in directory.iterdir():
                    child.chmod(0o600)

        # A separate process cannot reuse the writer's writable shared memory.
        code = (
            "from pathlib import Path\n"
            "import dashboard, storage, sys\n"
            "storage.DB = Path(sys.argv[1])\n"
            "dashboard.OUT = Path(sys.argv[2])\n"
            "dashboard.serve(0)\n"
        )
        with subprocess.Popen(
            [sys.executable, "-B", "-X", "utf8", "-c", code, str(path), str(self.root / "output")],
            cwd=LAUNCHER.parent,
            stdout=subprocess.PIPE,
            text=True,
        ) as server:
            try:
                base = server.stdout.readline().strip()
                self.assertRegex(base, r"^http://127\.0\.0\.1:\d+/$")
                base += "api/"
                with closing(storage.connect(path)) as db:
                    archive(db, 6.5)
                    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    archive(db, 7.9)
                    self.assertGreater(Path(str(path) + "-wal").stat().st_size, 0)
                    verify(2)
                self.assertFalse(Path(str(path) + "-wal").exists())
                self.assertFalse(Path(str(path) + "-shm").exists())
                verify(2)
            finally:
                server.terminate()
                server.wait(timeout=10)

    def test_interrupted_seed_can_be_retried_without_replacing_local_data(self):
        # Stub only Python installation. Use the real launcher, tar and file locks.
        (self.root / "cache").rmdir()
        python = self.root / ".venv/bin/python"
        python.unlink()
        python.symlink_to(shutil.which("true"))
        self.env["OH_PYTHON"] = str(python)
        deploy = self.root / "deploy"
        wheels = deploy / "wheelhouse"
        wheels.mkdir(parents=True)
        (wheels / "pip-1-py3-none-any.whl").write_bytes(b"stub")
        digest = hashlib.sha256(b"stub").hexdigest()
        (deploy / "linux.lock").write_text(f"pip==1 --hash=sha256:{digest}\n")
        archive = deploy / "snapshot.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name in ("cache/nvd/release.json", "output/summary.json"):
                info = tarfile.TarInfo(name)
                info.size = 2
                tar.addfile(info, io.BytesIO(b"{}"))
        good = archive.read_bytes()
        archive.write_bytes(good[:-8])
        self.launch("init", expected=2)
        for name in ("cache", "output", "state"):
            self.assertFalse((self.root / name).exists())
        self.assertFalse(list(self.root.glob(".oh-seed-*")))

        archive.write_bytes(good)
        self.launch("init")
        summary = self.root / "output/summary.json"
        self.assertTrue((self.root / "state/inbox").is_dir())
        self.assertEqual(summary.read_bytes(), b"{}")
        self.assertTrue((self.root / "cache/nvd/release.json").is_file())
        summary.write_bytes(b"local")
        self.launch("init")
        self.assertEqual(summary.read_bytes(), b"local")

    def test_uninitialized_and_corrupt_bootstrap_are_rejected(self):
        (self.root / ".venv/bin/python").unlink()
        self.launch("update", expected=2)
        wheels = self.root / "deploy/wheelhouse"
        wheels.mkdir(parents=True)
        (wheels / "pip-1-py3-none-any.whl").write_bytes(b"incomplete")
        (self.root / "deploy/linux.lock").write_text("pip==1 --hash=sha256:" + "0" * 64 + "\n")
        self.env["OH_PYTHON"] = sys.executable
        self.launch("init", expected=2)
        self.assertFalse((self.root / "output").exists())
