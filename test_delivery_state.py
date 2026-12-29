"""Real temporary SQLite state and simulated transports, no outbound messages."""

import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch

import collect
import notify
import routing
import scheduler
import storage
from test_evolution import sample


class DeliveryState(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "state.sqlite3"
        self.db = storage.connect(self.path)
        self.addCleanup(self.db.close)
        self.sender = Mock()
        self.addCleanup(collect.issues.clear)
        self.item = sample()
        self.reject = dict(sample(priority="P3"), status="REJECTED")
        self.send([])
        self.send([self.item])
        self.sender.reset_mock()

    def send(self, rows, channel="feishu", hour=10):
        storage.observe(self.db, rows, [], 1, 2)
        return routing.deliver(
            self.db, rows, channel, now=datetime(2026, 12, 22, hour), transport=self.sender
        )["records"]

    def test_archive_is_not_rejection(self):
        archived = dict(self.item, priority="P3", group="历史公告", possible=[])
        self.assertEqual(self.send([archived]), 0)
        self.assertEqual(self.send([self.reject]), 1)
        self.assertEqual(self.send([self.reject]), 0)

    def test_pending_digest_does_not_silence_retraction(self):
        self.send([sample(priority="P2")])
        self.assertEqual(self.send([self.reject]), 1)
        self.assertEqual(self.send([self.reject], hour=19), 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM digest_queue").fetchone()[0], 0)

    def test_digest_sent_and_channel_isolation(self):
        pending = sample(priority="P2")
        self.send([], "qq")
        self.assertEqual(self.send([pending], "qq", 18), 1)
        self.assertEqual(self.send([pending], hour=18), 1)
        self.assertEqual(self.send([self.reject], "qq"), 0)
        self.assertEqual(self.send([self.reject]), 1)
        self.assertEqual(self.send([self.item]), 1)
        self.assertEqual(self.send([self.reject]), 1)

    def test_migration_and_retry_after_restart(self):
        with self.db:
            self.db.execute("DROP TABLE open_alerts")
        self.db.close()
        self.db = storage.connect(self.path)
        self.addCleanup(self.db.close)
        self.send([sample(priority="P2")])
        corrections = routing.corrections(
            self.db, {}, [], {self.item["id"]: {"state": "REJECTED"}}, {}
        )
        self.assertEqual(len(corrections), 1)
        self.sender.side_effect = TimeoutError()
        self.assertEqual(self.send(corrections), 0)
        self.sender.side_effect = None
        self.assertEqual(self.send(corrections), 1)
        self.assertEqual(self.send(corrections), 0)

    def fast(self, rows, tag="tag", index=True, report=None, **state):
        signature = scheduler.signature({}, [], [], [], [], tag)
        check = self.root / "poll.json"
        collect.dump(check, {"signature": signature, "branches": [], **state})
        collect.dump(self.root / "records.json", rows)
        collect.dump(self.root / "summary.json", {"offline": False})
        connect = storage.connect
        with (
            patch.object(storage, "DB", self.path),
            patch.object(storage, "connect", lambda: connect(self.path)),
            patch.object(scheduler, "OUT", self.root),
            patch.object(scheduler, "CHECK", check),
            patch.object(collect, "notices", return_value={}),
            patch.object(scheduler.bulletins, "archive", return_value=([], [])),
            patch.object(scheduler.bulletins, "bilingual", return_value=[]),
            patch.object(scheduler.gitcode_watch, "collect", return_value=[]),
            patch.object(scheduler.advisory_feeds, "gather", return_value=[]),
            patch.object(scheduler.cvelist, "INDEX", self.path if index else self.root / "missing"),
            patch.object(scheduler.cvelist, "metadata", return_value={"tag_name": "tag"}),
            patch.object(notify, "send", self.sender),
            patch("dashboard.render"),
            patch("reporting.export_delivery"),
            patch("builtins.print"),
        ):
            return scheduler.fast(["feishu"], report)

    def test_fast_poll_retries_an_absent_rejection_once(self):
        self.sender.side_effect = TimeoutError()
        self.fast([], corrections=[self.reject])
        self.sender.side_effect = None
        self.fast([], corrections=[self.reject])
        self.fast([], corrections=[self.reject])
        self.assertEqual(self.sender.call_count, 2)
        log = self.db.execute(
            "SELECT outcome FROM delivery_logs WHERE kind='状态撤销' ORDER BY seq"
        )
        self.assertEqual([r[0] for r in log], ["error", "ack"])

    def test_no_change_fast_poll_honours_previous_degradation(self):
        item = dict(self.item, desc="更新内容")
        self.fast([item], degraded=True)
        self.sender.assert_not_called()
        self.assertEqual(self.send([item]), 1)
        self.assertEqual(self.send([item]), 0)

    def test_missing_cve_baseline_does_not_force_repeated_full_work(self):
        report = Mock()
        for _ in range(2):
            info = self.fast([self.item], tag="", index=False, report=report)
            self.assertFalse(info["changed"])
            self.assertTrue(any("--bootstrap" in msg for msg in info["warnings"]))
        report.assert_not_called()
        self.fast([self.item], tag="", index=True, report=report)
        report.assert_called_once()
        self.sender.assert_not_called()
