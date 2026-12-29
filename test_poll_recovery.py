import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import collect
import scheduler
import storage


class PollRecovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / "output"
        self.db = self.root / "state.sqlite3"
        connect = storage.connect
        with closing(connect(self.db)):
            pass
        self.enterContext(patch.object(storage, "DB", self.db))
        self.enterContext(patch.object(storage, "connect", lambda: connect(self.db)))
        self.enterContext(patch.object(scheduler, "OUT", self.out))
        self.enterContext(patch.object(scheduler, "CACHE", self.root))
        self.enterContext(patch.object(scheduler, "CHECK", self.root / "poll.json"))
        self.enterContext(patch.object(scheduler.sources, "stats", {}))
        self.enterContext(
            patch.object(scheduler, "ThreadPoolExecutor", side_effect=AssertionError("unexpected poll"))
        )
        self.enterContext(patch.object(scheduler, "issues", []))
        self.enterContext(patch("builtins.print"))
        self.args = SimpleNamespace(fast=False, watch=None, offline=False, send=[])
        self.last = self.out / "last_poll.json"
        collect.dump(scheduler.CHECK, {"signature": "signature", "branches": []})
        collect.dump(self.last, {"mode": "full", "recomputed": True})
        collect.dump(
            self.out / "summary.json",
            {"shards": {"维护分支公告": ["data/official-0"]}, "offline": False},
        )
        collect.dump(self.out / "records.json", [])
        for f in ("index.html", "data/official-0.json", "data/official-0.js"):
            collect.save(self.out / f, b"test")
        self.report = Mock(return_value={"mode": "full", "warnings": []})

    def rebuild(self):
        self.report.reset_mock()
        self.assertEqual(scheduler.fast([], self.report)["mode"], "full")
        self.report.assert_called_once_with(False, [])

    def test_missing_http_or_local_files_trigger_full_refresh(self):
        for name in ("summary.json", "index.html", "data/official-0.json", "data/official-0.js"):
            with self.subTest(name=name):
                path = self.out / name
                data = path.read_bytes()
                path.unlink()
                self.rebuild()
                path.write_bytes(data)

    def test_bad_poll_json_does_not_break_every_future_fast_pass(self):
        scheduler.CHECK.write_text("{")
        self.rebuild()
        collect.dump(scheduler.CHECK, {"signature": "old"})
        self.rebuild()

    def test_failed_poll_is_visible_and_recovers_without_losing_checkpoint(self):
        old = scheduler.CHECK.read_bytes()
        failed = Mock(side_effect=RuntimeError("private message"))
        with self.assertRaises(RuntimeError):
            scheduler.loop(self.args, failed)
        self.assertEqual(scheduler.CHECK.read_bytes(), old)
        info = collect.load(self.last)
        self.assertTrue(info["failed"])
        self.assertNotIn("private message", str(info))
        self.assertIn("失败", (self.out / "changes.txt").read_text(encoding="utf-8-sig"))
        with closing(storage.connect()) as db:
            row = db.execute("SELECT status,details FROM source_runs WHERE source='overall'").fetchone()
            self.assertEqual(row["status"], "degraded")
            self.assertNotIn("private message", row["details"])
        self.rebuild()

    def test_failure_before_lock_or_during_offline_replay_does_not_rewrite_online_state(self):
        old = self.last.read_bytes()
        self.args.offline = True
        with self.assertRaises(RuntimeError):
            scheduler.loop(self.args, Mock(side_effect=RuntimeError()))
        self.args.offline = False
        with (
            patch.object(scheduler, "single_writer", side_effect=OSError()),
            self.assertRaises(OSError),
        ):
            scheduler.loop(self.args, self.report)
        self.assertEqual(self.last.read_bytes(), old)
        self.report.assert_not_called()

    def test_watch_retries_full_pass_after_a_fast_exception(self):
        self.args.watch = 15
        with (
            patch.object(scheduler, "fast", side_effect=ValueError()) as fast,
            patch.object(scheduler.time, "sleep", side_effect=[None, None, KeyboardInterrupt()]),
            self.assertRaises(KeyboardInterrupt),
        ):
            scheduler.loop(self.args, self.report)
        self.assertEqual(fast.call_count, 1)
        self.assertEqual(self.report.call_count, 2)

    def test_title_or_month_correction_changes_mail_signature(self):
        mail = {"link": "https://example.org/1", "date": "2026-12", "title": "A", "ids": []}

        def key(**changes):
            return scheduler.signature({}, [], [dict(mail, **changes)], [], [], "tag")

        self.assertNotEqual(key(), key(title="B"))
        self.assertNotEqual(key(), key(date="2026-11"))

    def test_logging_error_does_not_hide_original_failure(self):
        with (
            patch.object(scheduler, "dump", side_effect=PermissionError()),
            self.assertRaisesRegex(RuntimeError, "collector failed"),
        ):
            scheduler.loop(self.args, Mock(side_effect=RuntimeError("collector failed")))
        with closing(storage.connect()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM source_runs").fetchone()[0], 1)
        with (
            patch.object(storage, "connect", side_effect=OSError()),
            self.assertRaisesRegex(RuntimeError, "collector failed"),
        ):
            scheduler.loop(self.args, Mock(side_effect=RuntimeError("collector failed")))
        self.assertTrue(collect.load(self.last)["failed"])

    def test_complete_snapshot_is_reusable(self):
        self.assertEqual(scheduler.previous_poll()["signature"], "signature")
