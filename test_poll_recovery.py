import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import collect
import dashboard
import health
import monitor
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
        self.enterContext(patch.object(storage, "connect", lambda path=None: connect(path or self.db)))
        self.enterContext(patch.object(scheduler, "OUT", self.out))
        self.enterContext(patch.object(scheduler, "CACHE", self.root))
        self.enterContext(patch.object(scheduler, "CHECK", self.root / "poll.json"))
        self.enterContext(patch.object(scheduler.sources, "stats", {}))
        self.enterContext(
            patch.object(
                scheduler, "ThreadPoolExecutor", side_effect=AssertionError("unexpected poll")
            )
        )
        self.enterContext(patch.object(scheduler, "issues", []))
        self.enterContext(patch("builtins.print"))
        self.args = SimpleNamespace(fast=False, watch=None, offline=False, send=[])
        self.last = self.out / "last_poll.json"
        collect.dump(scheduler.CHECK, {"signature": "signature", "branches": []})
        collect.dump(self.last, {"mode": "full", "recomputed": True})
        self.summary = self.out / "summary.json"
        shards = {group: [] for group in dashboard.GROUPS}
        shards["维护分支公告"] = ["data/official-0"]
        collect.dump(
            self.summary,
            {
                "shards": shards,
                "months": 1,
                "offline": False,
                "groups": {"维护分支公告": 1},
                "inventory": {"entries": 0},
            },
        )
        collect.dump(self.out / "records.json", [])
        for f in ("index.html", "data/official-0.json", "data/official-0.js"):
            collect.save(self.out / f, b"test")
        self.report = Mock(return_value={"mode": "full", "warnings": []})

    def rebuild(self):
        self.report.reset_mock()
        self.assertEqual(scheduler.fast([], self.report)["mode"], "full")
        self.report.assert_called_once_with(False, [])

    def publish_baseline(self):
        stats = collect.load(self.summary)
        stats.update(mode="full", records=1, seeded=False, history={}, references={}, lifecycle=[],
                     sources={}, warnings=[])
        rows = [dict(id="DEMO", group="维护分支公告", kind="公告")]
        with closing(storage.connect()) as db:
            stats["delta"] = monitor.ledger.archive(db, rows, stats)
            run = storage.log_run(db, 1, 2, "full", {}, [])
        with patch.object(dashboard, "OUT", self.out):
            dashboard.export(stats, rows, [])
        collect.dump(self.summary, stats)
        collect.dump(self.last, dict(mode="full", view=stats["view_id"], run=run))
        dashboard.finish(self.out, stats, run)
        self.assertIsNotNone(scheduler.previous_poll())
        return stats

    def test_missing_http_or_local_files_trigger_full_refresh(self):
        self.publish_baseline()
        for name in ("summary.json", "index.html", "data/official-0.json", "data/official-0.js"):
            with self.subTest(name=name):
                path = self.out / name
                data = path.read_bytes()
                path.unlink()
                self.rebuild()
                path.write_bytes(data)

    def test_bad_poll_json_does_not_break_every_future_fast_pass(self):
        self.publish_baseline()
        scheduler.CHECK.write_text("{")
        self.rebuild()
        collect.dump(scheduler.CHECK, {"signature": "old"})
        self.rebuild()

    def test_invalid_manifest_cannot_skip_repair(self):
        stats = self.publish_baseline()
        shards = stats.pop("shards")
        collect.dump(self.summary, stats)
        self.rebuild()
        for manifest in (None, {}, [], {"维护分支公告": []}):
            collect.dump(self.summary, dict(stats, shards=manifest))
            self.rebuild()
        for names in (
            None,
            "data/official-0",
            1,
            {},
            [],
            [None],
            ["data/official-0", "data/official-0"],
        ):
            with self.subTest(names=names):
                shards["维护分支公告"] = names
                collect.dump(self.summary, dict(stats, shards=shards))
                self.rebuild()
        (self.out / "index.html").unlink()
        collect.dump(self.summary, {"months": 1, "offline": False})
        self.rebuild()

    def simulated_sources(self):
        branch = "OpenHarmony-6.1-LTS"
        body = f"| 6.1.x-LTS | tag |\n| 漏洞描述 | 受影响的版本 |\n| 示例 | {branch} |"
        pages = {
            m: {"body": body, "url": "https://example.org", "ts": 1_797_000_000}
            for m in ("2026-10", "2026-11")
        }
        inv = [
            {
                "branch": branch,
                "repo": "example",
                "name": "example",
                "version": "1",
                "channel": "未映射",
                "normalized": "1",
                "comparable": True,
                "multiple": False,
            }
        ]
        self.enterContext(patch.object(scheduler, "ThreadPoolExecutor", ThreadPoolExecutor))
        self.enterContext(patch.object(monitor, "OUT", self.out))
        self.enterContext(patch.object(dashboard, "OUT", self.out))
        self.enterContext(patch.object(monitor.cvelist, "INDEX", self.db))
        original = list(collect.BRANCHES)
        self.addCleanup(lambda: collect.BRANCHES.__setitem__(slice(None), original))
        self.addCleanup(collect.issues.clear)
        for obj, method, value in [
            (monitor, "notices", pages),
            (collect, "notices", pages),
            (collect, "projects", []),
            (monitor, "public_policy", {}),
            (monitor.governance, "fetch_notices", ([], {"listed": 0, "read": 0, "available": True})),
            (monitor, "inventory", inv),
            (monitor.assets, "augment", (inv, [], [])),
            (monitor.bulletins, "archive", ([], [])),
            (monitor.bulletins, "bilingual", []),
            (monitor.gitcode_watch, "collect", []),
            (monitor.advisory_feeds, "gather", []),
            (monitor.advisory_feeds, "github_details", []),
            (monitor.advisory_feeds, "relevant", []),
            (monitor.cvelist, "update", ({}, {})),
            (monitor.cvelist, "metadata", {}),
            (monitor, "osv", ([], [])),
            (monitor, "curlfeed", []),
            (monitor, "nvd", ({}, {})),
            (monitor, "states", {}),
            (monitor, "dispatch", ([], True)),
        ]:
            self.enterContext(patch.object(obj, method, return_value=value))
        return pages

    def test_seed_review_offline_export_preserves_decision_without_writes(self):
        pages = self.simulated_sources()
        for page in pages.values():
            page["body"] = ("| 6.1.x-LTS | tag |\n| SA | 受影响的仓库 | 受影响的版本 |\n"
                            "| TEST-11 | example | OpenHarmony-6.1-LTS |")
        self.db.unlink()
        monitor.report(True, [], initialize=True)
        with closing(storage.connect()) as db:
            draft = monitor.operations.template(db, "TEST-11")
            monitor.ledger.assess(db, dict(draft, author="PRIVATE", reason="CONFIDENTIAL"))
        before = self.db.read_bytes(), scheduler.CHECK.read_bytes()
        with patch.object(scheduler, "save_baseline", side_effect=AssertionError("checkpoint")):
            report = monitor.report(True, [])
        self.assertEqual(before, (self.db.read_bytes(), scheduler.CHECK.read_bytes()))
        with closing(monitor.operations.read_only(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 1)
        stem = report["shards"]["维护分支公告"][0]
        for target in ["records.json", "all.csv", stem + ".json", stem + ".js"]:
            raw = (self.out / target).read_text(encoding="utf8")
            self.assertIn("example · 1 · 待确认", raw)
            self.assertNotIn("PRIVATE", raw)
            self.assertNotIn("CONFIDENTIAL", raw)
            self.assertNotIn(draft["_basis"], raw)
        monitor.assets.augment.return_value[0][0]["version"] = "2"
        monitor.report(True, [])
        self.assertIn("证据已变化，需复核", (self.out / "records.json").read_text(encoding="utf8"))
        self.assertEqual(before, (self.db.read_bytes(), scheduler.CHECK.read_bytes()))
        with closing(monitor.operations.read_only(self.db)) as db:
            self.assertEqual(monitor.operations.reviews(db)["stale"], 0)

    def test_publication_window_requires_complete_live_index(self):
        index = dict(url="https://raw.gitcode.com/openharmony/security/raw/master/" + collect.INDEX + "README.md",
                     ts=101, body="/2026-11.md /2026-12.md")
        pages = {"2026-11", "2026-12"}
        day = date(2027, 1, 2)

        def state(data=index, months=pages, today=day):
            return collect.bulletin_window(months, data, today, 100)["state"]

        self.assertEqual(state(), "waiting")
        self.assertEqual(state(today=date(2027, 1, 5)), "missing")
        self.assertEqual(state(today=date(2027, 1, 31)), "missing")
        self.assertEqual(state(today=date(2027, 2, 1)), "unverified")
        self.assertEqual(state(dict(index, ts=99)), "unverified")
        self.assertEqual(state(dict(index, body=index["body"] + " /2027-01.html")), "unverified")
        self.assertEqual(state(dict(index, ts=None)), "unverified")
        self.assertEqual(state(dict(index, url="https://raw.githubusercontent.com/")), "unverified")
        self.assertEqual(state(months={"2026-12"}), "unverified")
        current = dict(index, body=index["body"] + " /2027-01.md")
        self.assertEqual(state(current), "unread")
        self.assertEqual(state(current, pages | {"2027-01"}), "available")

    def test_publication_wait_does_not_suppress_other_failures(self):
        pages = self.simulated_sources()
        pages["2026-12"] = pages.pop("2026-10")
        self.enterContext(patch.object(collect, "CACHE", self.root))
        self.enterContext(patch.object(monitor, "date", wraps=date)).today.return_value = date(2027, 1, 2)
        self.enterContext(patch.object(scheduler, "date", wraps=date)).today.return_value = date(2027, 1, 2)
        path = self.root / "security/master/zh/security-disclosure/README.md.json"

        def fetch(*args):
            collect.dump(path, dict(ts=collect.time.time(), body="/2026-11.md /2026-12.md",
                                    url="https://raw.gitcode.com/openharmony/security/raw/master/"
                                        + collect.INDEX + "README.md"))
            return pages

        monitor.notices.side_effect = fetch
        collect.notices.side_effect = fetch
        report = monitor.report(False, [])
        self.assertEqual(report["bulletin_window"]["checkpoint"], "2027-01-05")
        self.assertEqual(report["bulletin_window"]["state"], "waiting")
        self.assertNotIn("本月尚未检索到安全公告", report["warnings"])
        collect.notices.side_effect = None
        changed = scheduler.fast([], monitor.report)
        self.assertEqual(changed["bulletin_window"]["state"], "unverified")
        self.assertIn("本月尚未检索到安全公告", changed["warnings"])
        self.assertNotIn("bulletin_window", monitor.report(True, []))

    def test_missing_month_warning_persisted_before_archiving(self):
        pages = self.simulated_sources()
        pages["2001-01"] = pages.pop("2026-10")
        pages["2001-02"] = pages.pop("2026-11")
        monitor.report(False, [])
        warnings = collect.load(self.summary)["warnings"]
        self.assertIn("本月尚未检索到安全公告", warnings)
        with closing(storage.connect()) as db:
            for query in ("SELECT source_state FROM builds",
                          "SELECT details FROM source_runs WHERE source='overall'"):
                self.assertEqual(warnings, json.loads(db.execute(query).fetchone()[0])["warnings"])

    def test_real_report_recovers_and_still_rejects_regression(self):
        pages = self.simulated_sources()
        self.assertEqual(monitor.report(False, [])["months"], 2)
        index = self.out / "index.html"
        index.unlink()
        self.summary.write_text("{")
        self.assertEqual(scheduler.fast([], monitor.report)["months"], 2)
        self.assertTrue(index.is_file())
        self.assertFalse(scheduler.fast([], monitor.report)["changed"])
        good = [index, self.out / "records.json", scheduler.CHECK, self.out / "advisories.csv"]
        before = [path.read_bytes() for path in good]
        self.summary.write_text("{")
        pages.pop("2026-10")
        with self.assertRaisesRegex(RuntimeError, "公告数量下降"):
            scheduler.fast([], monitor.report)
        self.assertEqual([path.read_bytes() for path in good], before)

    def test_new_month_cannot_hide_lost_history_even_after_summary_damage(self):
        pages = self.simulated_sources()
        monitor.report(False, [])
        pages["2026-12"] = pages.pop("2026-10")
        old = (self.out / "bulletin_index.csv").read_bytes()
        for damaged in (False, True):
            if damaged:
                self.summary.write_text("{")
            with self.assertRaisesRegex(RuntimeError, "2026-10"):
                scheduler.fast([], monitor.report)
            self.assertEqual(old, (self.out / "bulletin_index.csv").read_bytes())
            with closing(storage.connect()) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM builds").fetchone()[0], 1)

    def test_legacy_bulletin_index_retains_specific_months(self):
        pages = self.simulated_sources()
        monitor.report(False, [])
        previous = collect.load(self.summary)
        previous.pop("bulletin_months")
        collect.dump(self.summary, previous)
        (self.root / "report-baseline.json").unlink()
        pages["2026-12"] = pages.pop("2026-10")
        with self.assertRaisesRegex(RuntimeError, "2026-10"):
            monitor.report(False, [])

    def stable_month_fixture(self):
        self.enterContext(patch.object(scheduler, "issues", collect.issues))
        self.enterContext(patch.object(collect, "CACHE", self.root))
        for mod in (scheduler, monitor):
            self.enterContext(patch.object(mod, "date", wraps=date)).today.return_value = date(2027, 1, 6)
        monitor.public_policy.return_value = {
            "lifecycle": {"body": "LTS 主动维护 2 年",
                          "url": "https://example.org/policy", "ts": 1_797_000_000}
        }

    def test_fast_publication_clears_only_the_month_warning(self):
        pages = self.simulated_sources()
        pages["2026-12"] = pages.pop("2026-10")
        self.stable_month_fixture()
        first = monitor.report(False, [])
        self.assertIn("本月尚未检索到安全公告", first["warnings"])
        pages["2027-01"] = dict(pages["2026-12"])
        fresh = scheduler.fast([], monitor.report)
        self.assertEqual(fresh["latest"], "2027-01")
        self.assertEqual(fresh["bulletin_window"]["state"], "available")
        self.assertEqual(fresh["warnings"], [])
        self.assertFalse(collect.load(scheduler.CHECK)["degraded"])
        self.assertFalse(scheduler.fast([], monitor.report)["changed"])

    def test_unrelated_failure_still_requires_full_collection(self):
        pages = self.simulated_sources()
        self.stable_month_fixture()
        monitor.governance.fetch_notices.return_value = ([], {"available": False, "listed": 1, "read": 0})
        monitor.report(False, [])
        pages["2027-01"] = dict(pages["2026-11"])
        new = scheduler.fast([], monitor.report)
        self.assertIn("本轮沿用降级数据，待完整采集后重新确认", new["warnings"])

    def test_direct_publication_then_index_convergence_and_idle(self):
        real_notices = collect.notices
        pages = self.simulated_sources()
        self.stable_month_fixture()
        months = ["2026-11", "2026-12"]
        template = pages["2026-11"]["body"]
        published = False

        def fetch(url):
            if url == collect.PRIMARY + "README.md":
                body = "\n".join(f"/{m[:4]}/{m}.md" for m in months)
            else:
                month = url[-10:-3]
                if month == "2027-01" and not published:
                    return Mock(status_code=404, ok=False)
                body = f"## {month[:4]}年{int(month[5:])}月安全漏洞\n" + template
            return Mock(status_code=200, ok=True, content=body.encode())

        self.enterContext(patch.object(collect, "get", side_effect=fetch))
        self.enterContext(patch.object(collect, "observations", {}))
        monitor.notices.side_effect = collect.notices.side_effect = (
            lambda *args: real_notices(*args, as_of=date(2027, 1, 6))
        )
        first = monitor.report(False, [])
        self.assertEqual(first["bulletin_window"]["state"], "missing")
        published = True
        direct = scheduler.fast([], monitor.report)
        self.assertEqual(direct["history"]["direct"], ["2027-01"])
        self.assertEqual(direct["history"]["cached_only"], [])
        self.assertEqual(direct["warnings"], [])
        self.assertEqual(direct["months"], 3)
        months.append("2027-01")
        indexed = scheduler.fast([], monitor.report)
        self.assertEqual(indexed["history"]["direct"], [])
        self.assertEqual(indexed["history"]["indexed"], 3)
        self.assertEqual(indexed["bulletin_window"]["state"], "available")
        self.assertFalse(scheduler.fast([], monitor.report)["changed"])
        with closing(storage.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM builds").fetchone()[0], 3)

    def test_unchanged_fast_poll_drains_upstream_and_stops_rebuilding(self):
        self.simulated_sources()
        cases = [dict(id=f"CVE-2026-{n:04}", repo="example", component="example",
                      branch="OpenHarmony-6.1-LTS", version="1", baseline="1", rule="test",
                      method="OSV", result="命中", desc="test", day="2026-11-01", level="",
                      aliases=[], url="https://example.org", source="https://example.org",
                      affected_files=[], affected_functions=[],
                      modules=[], platforms=[]) for n in range(13)]
        self.enterContext(patch.object(monitor, "evidence", return_value=cases))
        self.enterContext(patch.object(scheduler.sources, "CACHE", self.root))
        self.enterContext(patch.object(scheduler.sources, "cooldown", {}))

        def lookup(url, timeout):
            code = url.split("/")[-1]
            result = Mock(status_code=200)
            result.json.return_value = dict(cve_id=code, state="REJECTED" if code.endswith("0012") else "PUBLISHED")
            return result

        get = self.enterContext(patch.object(scheduler.sources, "get", side_effect=lookup))
        first = monitor.report(False, [])
        self.assertEqual(get.call_count, 12)
        self.assertEqual(first["sources"]["CVE-upstream"]["deferred"], 1)
        self.assertNotIn("items", first["sources"]["CVE-upstream"])
        self.assertEqual(first["queue_parts"], ["data/queue-0"])
        self.assertEqual(len(collect.load(self.out / "data/queue-0.json")), 13)
        with closing(monitor.operations.read_only(self.db)) as db:
            original = monitor.operations.queue_audit.report(db, pending_only=True)
            self.assertEqual([r["id"] for r in original["records"]], [cases[-1]["id"]])
        second = scheduler.fast([], monitor.report)
        self.assertEqual(get.call_count, 13)
        self.assertEqual(second["mode"], "fast")
        self.assertEqual(second["sources"]["CVE-upstream"]["queue"]["pending"], 0)
        records = collect.load(self.out / "records.json")
        target = next(t for t in records if t["id"] == cases[-1]["id"])
        self.assertEqual((target["group"], target["priority"]), ("已拒绝", "P3"))
        self.assertFalse(scheduler.fast([], monitor.report)["changed"])
        self.assertEqual(get.call_count, 13)
        with closing(storage.connect()) as db:
            status = monitor.operations.snapshot(db)
            self.assertEqual(status["counts"]["builds"], 2)
            reconciled = monitor.operations.queue_audit.report(db, compare=original["seq"])
            self.assertEqual(reconciled["comparison"]["confirmed"], [cases[-1]["id"]])
            self.assertEqual(reconciled["pending"], 0)
            self.assertEqual(status["counts"]["delivery_logs"], 0)
            self.assertEqual(status["upstream"]["queue"]["confirmed"], 13)
            self.assertEqual(status["latest_full"]["state"], "degraded")
            self.assertEqual(status["runs"][0]["mode"], "fast")
        (self.out / "data/queue-0.js").unlink()
        self.assertIsNone(scheduler.previous_poll())
        monitor.report(True, [])
        self.assertNotIn("queue_parts", collect.load(self.summary))
        self.assertEqual(len((self.out / "upstream_queue.csv").read_text(encoding="utf-8-sig").splitlines()), 1)

    def test_damaged_summary_without_baseline_requires_explicit_recovery(self):
        self.simulated_sources()
        self.summary.write_text("{")
        with self.assertRaisesRegex(RuntimeError, "基线.*恢复"):
            scheduler.fast([], monitor.report)
        self.assertEqual(self.summary.read_text(), "{")

    def test_bad_baseline_cannot_lower_the_minimum(self):
        self.simulated_sources()
        monitor.report(False, [])
        backup = self.root / "report-baseline.json"
        data = collect.load(backup)
        data["data"]["months"] = 1
        collect.dump(backup, data)
        self.assertEqual(monitor.previous_summary()["months"], 2)
        for broken in (None, {"months": True}, {"months": 0}, {"months": "2"}):
            collect.dump(self.summary, broken)
            with self.assertRaisesRegex(RuntimeError, "基线.*恢复"):
                scheduler.fast([], monitor.report)

    def test_first_run_can_start_without_an_export(self):
        self.simulated_sources()
        for path in (
            self.summary,
            self.out / "records.json",
            self.out / "index.html",
            scheduler.CHECK,
        ):
            path.unlink()
        self.assertEqual(monitor.report(False, [])["months"], 2)
        self.assertEqual(scheduler.verified_baseline()["months"], 2)

    def test_failed_poll_is_visible_and_recovers_without_losing_checkpoint(self):
        old = scheduler.CHECK.read_bytes()
        failed = Mock(side_effect=RuntimeError("private message"))
        with self.assertRaises(RuntimeError):
            scheduler.loop(self.args, failed)
        self.assertEqual(scheduler.CHECK.read_bytes(), old)
        info = collect.load(self.last)
        self.assertTrue(info["failed"])
        self.assertEqual(self.state(), "failed")
        self.assertNotIn("private message", str(info))
        self.assertIn("失败", (self.out / "changes.txt").read_text(encoding="utf-8-sig"))
        with closing(storage.connect()) as db:
            row = db.execute(
                "SELECT status,details FROM source_runs WHERE source='overall'"
            ).fetchone()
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
        self.publish_baseline()
        self.assertEqual(scheduler.previous_poll()["signature"], "signature")

    def state(self):
        status = dashboard.query(self.db, monitor.operations.snapshot)
        return dashboard.publication(self.out, status)["state"]

    def test_same_count_replaced_database_or_unfinished_view_cannot_be_reused(self):
        stats = self.publish_baseline()
        self.assertEqual(self.state(), "aligned")
        with closing(storage.connect()) as db:
            db.execute("UPDATE builds SET delta=?", (json.dumps(dict(stats["delta"], batch="other")),))
            db.commit()
        self.assertEqual(self.state(), "mismatch")
        self.rebuild()

    def test_process_kill_before_archive_forces_rebuild_then_fast_poll_with_own_sequence(self):
        self.simulated_sources()
        first = monitor.report(False, [])
        self.assertEqual(self.state(), "aligned")  # Source warnings are independent.
        dashboard.begin(self.out)
        self.assertEqual(self.state(), "updating")
        next_report = scheduler.fast([], monitor.report)
        self.assertEqual(next_report["delta"]["build"], first["delta"]["build"] + 1)
        poll = collect.load(self.last)
        self.assertEqual(self.state(), "aligned")
        fast = scheduler.fast([], monitor.report)
        self.assertEqual(fast["view"], next_report["view_id"])
        self.assertGreater(fast["run"], poll["run"])
        self.assertEqual(self.state(), "aligned")
        collect.dump(self.last, poll)
        self.assertEqual(self.state(), "mismatch")
        self.assertIsNone(scheduler.previous_poll())

    def test_torn_view_or_invalid_metadata_is_not_aligned(self):
        self.publish_baseline()
        for name in ("summary.json", "index.html", "publication.json", "last_poll.json"):
            path = self.out / name
            saved = path.read_bytes()
            for raw in (b"{", b"[]", b"null", b"{}"):
                with self.subTest(name=name, raw=raw):
                    path.write_bytes(raw)
                    self.assertNotEqual(self.state(), "aligned")
                    self.rebuild()
            path.write_bytes(saved)
        collect.dump(self.last, {"failed": True})
        self.assertEqual(self.state(), "failed")

    def test_seed_and_offline_recalculation_have_distinct_states(self):
        self.simulated_sources()
        self.db.unlink()
        monitor.report(True, [], initialize=True)
        self.assertEqual(self.state(), "aligned")
        monitor.report(True, [])
        self.assertEqual(self.state(), "offline")
        self.assertIsNone(scheduler.previous_poll())

    def test_core_sources_persist_across_idle_fast_poll_without_new_build(self):
        pages = self.simulated_sources()
        self.enterContext(patch.object(collect, "observations", {}))

        def full(*args):
            collect.observe("policy", "cached", 100)
            collect.observe("notices", "success", 200)
            return pages

        def fast(*args):
            collect.observe("notices", "failed", 200)
            scheduler.sources.track("GHSA", "failed", "https://example.org/private-query")
            return pages

        monitor.notices.side_effect = full
        collect.notices.side_effect = fast
        first = monitor.report(False, [])
        self.assertEqual(first["sources"]["notices"]["success"], 1)
        second = scheduler.fast([], monitor.report)
        self.assertFalse(second["changed"])
        self.assertEqual(second["sources"]["notices"]["failed"], 1)
        self.assertNotIn("private-query", self.last.read_text(encoding="utf8"))
        with closing(monitor.operations.read_only(self.db)) as db:
            history = monitor.operations.source_history(db)["runs"]
            self.assertEqual(len(history), 2)
            recent, earlier = history
            self.assertEqual(recent["seq"], second["run"])
            self.assertEqual(recent["state"], "degraded")
            self.assertEqual(recent["sources"]["notices"]["failed"], 1)
            self.assertNotIn("policy", recent["sources"])
            self.assertEqual(earlier["sources"]["policy"]["cached"], 1)
            self.assertEqual(earlier["sources"]["notices"]["last_success"], "1970-01-01T00:03:20+00:00")
            self.assertEqual(monitor.operations.snapshot(db)["counts"]["builds"], 1)
            self.assertEqual(health.summarize(db, scheduler.time.time())["failed_source_calls_7d"],
                             {"GHSA": 1, "notices": 1})

    def test_failed_run_keeps_observations_and_does_not_copy_previous_poll(self):
        self.enterContext(patch.object(collect, "observations", {"old": {"success": 1}}))

        def fail(*args):
            collect.observe("notices", "failed")
            raise RuntimeError("private-exception")

        with self.assertRaises(RuntimeError):
            scheduler.loop(self.args, fail)
        with closing(monitor.operations.read_only(self.db)) as db:
            result = monitor.operations.source_history(db)
            self.assertNotIn("private-exception", str(result))
            self.assertEqual(result["runs"][0]["state"], "failed")
            self.assertEqual(result["runs"][0]["sources"]["notices"]["failed"], 1)
            self.assertEqual(monitor.operations.snapshot(db)["latest_full"]["state"], "failed")
            self.assertIsNone(db.execute("SELECT 1 FROM source_runs WHERE source='old'").fetchone())
            summary = health.summarize(db, scheduler.time.time())["collection_7d"]
            self.assertEqual((summary["clean_runs"], summary["warning_runs"], summary["failed_runs"]), (0, 0, 1))
            self.assertIsNone(summary["last_clean_utc"])

    def test_source_history_bounds_redaction_and_legacy_values(self):
        with closing(storage.connect()) as db:
            self.assertEqual(monitor.operations.source_history(db)["runs"], [])
            storage.log_run(db, 10, 11, "full", {"notices": {"failed": 1, "errors": ["PRIVATE"]},
                                                "PRIVATE": {"cached": 2}}, ["PRIVATE"])
            storage.log_run(db, 10, 11, "fast", {"GHSA": {"success": True, "cached": -1,
                                                        "last_success": "PRIVATE"}}, [])
            result = monitor.operations.source_history(db)
            self.assertNotIn("PRIVATE", str(result))
            fast, full = result["runs"]
            self.assertEqual([fast["state"], full["state"]], ["ok", "degraded"])
            self.assertNotIn("notices", fast["sources"])
            self.assertIsNone(fast["sources"]["GHSA"]["success"])
            self.assertIsNone(fast["sources"]["GHSA"]["cached"])
            self.assertIsNone(full["sources"]["notices"]["success"])
            self.assertEqual(monitor.operations.snapshot(db)["runs"][0]["state"], "ok")
            summary = health.summarize(db, 12)["collection_7d"]
            self.assertEqual((summary["observed_runs"], summary["clean_runs"], summary["warning_runs"]), (2, 1, 1))
            self.assertEqual(summary["last_clean_utc"], storage.iso(11))
            one = monitor.operations.source_history(db, "notices", 1)["runs"]
            self.assertEqual(len(one), 1)
            self.assertEqual(one[0]["sources"], {})
            for limit in (0, 101, True):
                with self.assertRaises(ValueError):
                    monitor.operations.source_history(db, limit=limit)
            with self.assertRaises(ValueError):
                monitor.operations.source_history(db, "UNKNOWN")

    def test_dashboard_export_cleans_stale_shards_and_verify_consistent(self):
        import verify

        self.simulated_sources()
        stale_dir = self.out / "data"
        stale_dir.mkdir(parents=True, exist_ok=True)
        for name in ("official-9.json", "official-9.js", "queue-0.json", "queue-0.js"):
            (stale_dir / name).write_text("stale", encoding="utf8")
        stats = dict(
            mode="full",
            history={},
            sources={},
            warnings=[],
            references={},
            lifecycle=[],
            records=1,
            offline=False,
            seeded=False,
            as_of="2027-01-02",
        )
        rows = [dict(id="CVE-2026-0001", group="维护分支公告", kind="公告")]
        with closing(storage.connect()) as db:
            stats["delta"] = monitor.ledger.archive(db, rows, stats)
            run = storage.log_run(db, 1, 2, "full", {"notices": {"success": 1}}, [])
        with patch.object(dashboard, "OUT", self.out):
            dashboard.export(stats, rows, [], queue=[{"id": "CVE-2026-0002", "result": "已确认"}])
            self.assertTrue((stale_dir / "queue-0.json").is_file())
            self.assertFalse((stale_dir / "official-9.json").exists())
            dashboard.export(stats, rows, [], queue=None)
            self.assertFalse((stale_dir / "queue-0.json").exists())
            self.assertFalse((stale_dir / "queue-0.js").exists())
            expected_files = {
                f"{Path(stem).name}{ext}"
                for stem in stats["shard_sha256"]
                for ext in (".json", ".js")
            }
            self.assertEqual({p.name for p in stale_dir.iterdir()}, expected_files)
            collect.dump(self.summary, stats)
            collect.dump(self.last, {"view": stats["view_id"], "run": run, "mode": "full"})
            dashboard.finish(self.out, stats, run)
            verify.check_consistent(self.out, self.db)
            with closing(storage.connect()) as db:
                monitor.ledger.archive(db, rows, stats)
            with self.assertRaises(AssertionError):
                verify.check_consistent(self.out, self.db)
