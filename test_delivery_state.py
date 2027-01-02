"""Real temporary SQLite state and simulated transports, no outbound messages."""

import os
import tempfile
import unittest
from collections import Counter
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import collect
import dashboard
import ledger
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
            self.db,
            rows,
            channel,
            now=datetime(2026, 12, 22, hour),
            transport=self.sender,
        )["records"]

    def test_archive_is_not_rejection(self):
        archived = dict(self.item, priority="P3", group="历史公告", possible=[])
        self.assertEqual(self.send([archived]), 0)
        self.assertEqual(self.send([self.reject]), 1)
        self.assertEqual(self.send([self.reject]), 0)

    def test_failed_qq_withdrawal_cannot_block_monthly_or_independent_alerts(self):
        self.send([], "qq")
        self.send([self.item], "qq")
        monthly = [sample(f"notice-{i}", "P0") for i in range(6)]
        rows = [self.reject, *monthly, sample("new-P1")]

        def refuse_one(channel, payload):
            if "状态撤销" in payload:
                response = requests.Response()
                response.status_code = 413
                response.raise_for_status()

        self.sender.side_effect = refuse_one
        self.assertEqual(self.send(rows, "qq"), 7)
        self.assertEqual(self.send(rows, "qq"), 0)
        self.assertTrue(
            self.db.execute(
                "SELECT 1 FROM open_alerts WHERE channel='qq' AND id=?",
                (self.item["id"],),
            ).fetchone()
        )
        self.sender.side_effect = None
        self.assertEqual(self.send(rows, "qq"), 1)
        self.assertEqual(self.send(rows, "qq"), 0)
        logs = self.db.execute(
            "SELECT kind, outcome FROM delivery_logs WHERE channel='qq' ORDER BY seq"
        ).fetchall()
        self.assertEqual([r[1] for r in logs if r[0] == "月报"], ["ack"] * 6)
        self.assertEqual(
            [r[1] for r in logs if r[0] == "状态撤销"], ["error", "error", "ack"]
        )

    def test_full_withdrawal_queue_reserves_a_slot_for_p0(self):
        self.send([], "qq")
        self.send([sample(str(i)) for i in range(30)], "qq")
        rows = [dict(self.reject, id=str(i)) for i in range(30)] + [sample("new", "P0")]
        self.sender.reset_mock()
        self.assertEqual(self.send(rows, "qq"), 30)
        self.assertEqual(self.sender.call_count, 30)
        self.assertIn("new", self.sender.call_args_list[0].args[1])
        self.assertEqual(self.send(rows, "qq"), 1)
        self.assertEqual(self.send(rows, "qq"), 0)

    def test_busy_p0_queue_reserves_a_slot_for_withdrawal(self):
        rows = [sample(str(i), "P0") for i in range(4)] + [self.reject]
        info = routing.deliver(self.db, rows, "feishu", limit=2, transport=self.sender)
        self.assertEqual(info["records"], 2)
        self.assertEqual(self.send([self.reject]), 0)
        self.assertEqual(self.send(rows), 3)

    def test_channel_errors_stop_sending_including_digest(self):
        rows = [
            sample("first", "P0"),
            self.reject,
            sample("next"),
            sample("later", "P2"),
        ]
        response = requests.Response()
        response.status_code = 429
        for error in (
            requests.ConnectionError(),
            requests.HTTPError(response=response),
        ):
            with self.subTest(error=type(error)):
                self.sender.reset_mock()
                self.sender.side_effect = error
                self.assertEqual(self.send(rows, hour=18), 0)
                self.sender.assert_called_once()
        self.sender.side_effect = None
        self.assertEqual(self.send(rows, hour=18), 4)

    def test_qq_payload_refusal_and_unknown_errors(self):
        settings = {"OH_ONEBOT_URL": "http://127.0.0.1", "OH_QQ_GROUP": "1234"}
        with patch.dict(os.environ, settings), patch("notify.requests.post") as post:
            response = post.return_value
            response.status_code = 200
            response.json.return_value = {"status": "failed", "retcode": 1413}
            with self.assertRaises(notify.BatchRejected):
                notify.send("qq", "message")
            response.json.return_value = {"status": "failed", "retcode": 1}
            with self.assertRaises(ValueError) as error:
                notify.send("qq", "message")
            self.assertNotIsInstance(error.exception, notify.BatchRejected)

    def test_platform_content_error_vs_rate_limit(self):
        url = "https://open.feishu.cn/open-apis/bot/v2/hook/test"
        with (
            patch.dict(os.environ, {"OH_FEISHU_URL": url}),
            patch("notify.requests.post") as post,
            patch("routing.time.sleep"),
        ):
            response = post.return_value
            response.status_code = 200
            response.json.side_effect = [
                {"code": 11232},
                {"code": 19024},
                {"code": 0},
                {"code": 0},
            ]
            rows = [self.reject, sample("later")]

            def send():
                return routing.deliver(self.db, rows, "feishu")["records"]

            self.assertEqual(send(), 0)
            self.assertEqual(post.call_count, 1)
            self.assertEqual(send(), 1)
            self.assertEqual(post.call_count, 3)
            self.assertEqual(send(), 1)
            self.assertEqual(send(), 0)

    def test_pending_digest_does_not_silence_retraction(self):
        self.send([sample(priority="P2")])
        self.assertEqual(self.send([self.reject]), 1)
        self.assertEqual(self.send([self.reject], hour=19), 0)
        self.assertEqual(
            self.db.execute("SELECT COUNT(*) FROM digest_queue").fetchone()[0], 0
        )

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
        stats = {
            "offline": False,
            "seeded": False,
            "records": len(rows),
            "mode": "full",
            "history": {}, "sources": {}, "warnings": [], "references": {}, "lifecycle": [],
            "months": 1,
            "groups": Counter(t["group"] for t in rows),
            "inventory": {"entries": 0},
        }
        stats["delta"] = ledger.archive(self.db, rows, stats)
        with patch.object(dashboard, "OUT", self.root):
            dashboard.export(stats, [dict(t, kind="上游") for t in rows], [])
        collect.dump(self.root / "summary.json", stats)
        run = storage.log_run(self.db, 1, 2, "full", {}, [])
        collect.dump(self.root / "last_poll.json", {"mode": "full", "view": stats["view_id"], "run": run})
        dashboard.finish(self.root, stats, run)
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
            patch.object(
                scheduler.cvelist,
                "INDEX",
                self.path if index else self.root / "missing",
            ),
            patch.object(
                scheduler.cvelist, "metadata", return_value={"tag_name": "tag"}
            ),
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
