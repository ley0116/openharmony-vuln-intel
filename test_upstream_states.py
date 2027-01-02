import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

import collect
import health
import notify
import operations
import queue_audit
import routing
import scheduler
import screen
import sources
import storage
import supplement


def item(code="CVE-2026-0001", **kwargs):
    row = {
        "id": code,
        "kind": "上游",
        "status": "",
        "group": "上游初筛",
        "sources": ["OSV"],
        "links": [],
        "possible": ["branch"],
        "branches": [],
        "repos": ["third_party_example"],
        "level": "高危",
        "score": 8,
    }
    row.update(kwargs)
    return row


def reply(code, state):
    res = Mock(status_code=200)
    res.json.return_value = {"cve_id": code, "state": state}
    return res


class MissingUpstreamStatuses(unittest.TestCase):
    def setUp(self):
        cache = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(sources, "CACHE", cache))
        self.enterContext(patch.object(sources, "stats", {}))
        self.enterContext(patch.object(sources, "cooldown", {}))
        self.enterContext(patch.object(scheduler, "issues", []))
        self.get = self.enterContext(patch.object(sources, "get"))

    def test_cold_offline_does_not_guess_from_nvd(self):
        row = item(nvd="Analyzed")
        supplement.upstream_states([row], True)
        self.get.assert_not_called()
        self.assertEqual(row["status"], "")
        self.assertEqual(row["sources"], ["OSV"])

    def test_failed_ids_yield_to_untried_ids_across_restarts(self):
        ids = [f"CVE-2026-{i:04}" for i in range(1, 14)]
        self.get.return_value = reply(ids[-1], "REJECTED")
        now = 1_800_000_000
        calls = []
        for turn in range(4):
            # Recreate the records and all volatile source state after every run.
            self.get.reset_mock()
            rows = [item(code) for code in ids]
            with (
                patch.object(sources, "stats", {}),
                patch.object(sources, "cooldown", {}),
                patch("time.time", return_value=now + turn * 6 * 3600),
            ):
                supplement.upstream_states(rows, False)
            calls.append([c.args[0].split("/")[-1] for c in self.get.call_args_list])
            self.assertLessEqual(len(calls[-1]), 12)
            if turn:
                self.assertEqual(rows[-1]["group"], "已拒绝")
                self.assertEqual(rows[-1]["status"], "REJECTED")
        self.assertEqual(calls[0], ids[:12])
        self.assertEqual(calls[1], [ids[-1]])
        self.assertEqual(calls[2], ids[:12])
        self.assertEqual(calls[3], [])

    def test_failed_refresh_retains_cached_status_and_waits_before_retry(self):
        first = item()
        now = 1_800_000_000
        self.get.side_effect = [
            reply(first["id"], "RESERVED"),
            reply("wrong", "PUBLISHED"),
            reply(first["id"], "PUBLISHED"),
        ]
        for hour in (0, 49, 55, 61):
            current = item()
            with patch("time.time", return_value=now + hour * 3600):
                supplement.upstream_states([current], False)
            self.assertEqual(current["status"], "PUBLISHED" if hour == 61 else "RESERVED")
        self.assertEqual(self.get.call_count, 3)

    def test_ordinary_publication_is_independent_of_source(self):
        blank = item(priority="P1")
        services = dict(blank, sources=["CVE Services"], status="PUBLISHED")
        listing = dict(services, sources=["CVE List"])
        for fingerprint in (notify.fingerprint, routing.fingerprint):
            self.assertEqual(fingerprint(blank), fingerprint(services))
            self.assertEqual(fingerprint(services), fingerprint(listing))
            for state in ("RESERVED", "REJECTED"):
                self.assertNotEqual(fingerprint(dict(listing, status=state)), fingerprint(listing))
            self.assertNotEqual(fingerprint(listing), fingerprint(dict(listing, score=9)))
            self.assertNotEqual(
                fingerprint(dict(blank, kind="自身")), fingerprint(dict(listing, kind="自身"))
            )

    def test_old_blank_checkpoint_is_quiet_without_suppressing_later_changes(self):
        folder = sources.CACHE / "state"
        row = item(
            status="PUBLISHED",
            sources=["CVE List"],
            date="",
            desc="sample",
            links=["https://example.org"],
        )
        # Previous releases hashed the raw empty status regardless of kind.
        old = notify.fingerprint(dict(row, kind="", status=""))
        collect.dump(folder / "local.json", {row["id"]: {"hash": old, "active": True}})
        self.assertEqual(notify.dispatch([row], folder=folder), ([], False))
        row.update(status="RESERVED")
        self.assertEqual(len(notify.dispatch([row], folder=folder)[0]), 1)
        row["status"] = "PUBLISHED"
        self.assertEqual(len(notify.dispatch([row], folder=folder)[0]), 1)
        row["sources"] = ["CVE Services"]
        self.assertEqual(notify.dispatch([row], folder=folder), ([], False))

    def test_existing_channel_checkpoints_do_not_resend_on_upgrade(self):
        row = item(
            priority="P1", status="PUBLISHED", date="", desc="sample", links=["https://example.org"]
        )
        sender = Mock()
        with closing(storage.connect(sources.CACHE / "state.sqlite3")) as db:
            for channel, old_status in (("qq", ""), ("feishu", "PUBLISHED")):

                def deliver(channel=channel):
                    return routing.deliver(db, [row], channel, transport=sender)["records"]

                row.update(
                    status="PUBLISHED", sources=["CVE Services"], priority="P1", group="上游初筛"
                )
                deliver()
                raw = routing.fingerprint(dict(row, kind="", status=old_status))
                with db:
                    db.execute("UPDATE routing SET fingerprint=? WHERE channel=?", (raw, channel))
                self.assertEqual(deliver(), 0)
                row.update(sources=["CVE List"])
                self.assertEqual(deliver(), 0)
                row.update(status="RESERVED")
                self.assertEqual(deliver(), 1)
                row.update(status="PUBLISHED")
                self.assertEqual(deliver(), 1)
                row.update(status="REJECTED", priority="P3", group="已拒绝")
                self.assertEqual(deliver(), 1)
                self.assertEqual(deliver(), 0)

    def test_budget_prioritizes_version_matches_and_reuses_warm_cache(self):
        a = item()
        b = item("CVE-2026-0002", group="待复核", possible=[])
        self.get.side_effect = [reply(a["id"], "PUBLISHED"), reply(b["id"], "RESERVED")]
        before = notify.fingerprint(a)
        supplement.upstream_states([b, a], False, budget=1)
        self.assertEqual(a["status"], "PUBLISHED")
        self.assertEqual(b["status"], "")
        self.assertEqual(sources.stats["CVE-upstream"]["deferred"], 1)
        self.assertEqual(notify.fingerprint(a), before)
        self.assertIn("CVE Services", a["sources"])
        self.assertEqual(a["links"], ["https://cveawg.mitre.org/api/cve-id/" + a["id"]])
        fresh = item()
        supplement.upstream_states([b, fresh], False, budget=1)
        self.assertEqual(fresh, a)
        self.assertEqual(b["status"], "RESERVED")
        restored = item()
        supplement.upstream_states([restored], True)
        self.assertEqual(restored, a)
        self.assertEqual(self.get.call_count, 2)

    def test_rejection_wins_over_version_match(self):
        row = item()
        self.get.return_value = reply(row["id"], "REJECTED")
        before = notify.fingerprint(row)
        supplement.upstream_states([row], False)
        self.assertEqual(row["group"], "已拒绝")
        self.assertNotEqual(before, notify.fingerprint(row))
        self.assertEqual(screen.prioritize(row, {"branch": "主动"})[0], "P3")

    def test_bad_reply_is_reported_without_promoting_or_blocking_other_alerts(self):
        a = item()
        b = item("CVE-2026-0002")
        self.get.side_effect = [reply(b["id"], "PUBLISHED"), reply(b["id"], "unknown")]
        supplement.upstream_states([a, b], False)
        self.assertFalse(a["status"] or b["status"])
        self.assertEqual(sources.stats["CVE-upstream"]["failed"], 2)
        self.assertFalse(scheduler.degraded_inputs())

    def test_only_missing_public_upstream_ids_are_queried(self):
        rows = [
            item(kind="自身"),
            item(status="RESERVED"),
            item("GHSA-a-b-c"),
            item(kind="邮件线索"),
            item(group="已拒绝"),
        ]
        supplement.upstream_states(rows, False)
        self.get.assert_not_called()

    def test_queue_counts_absence_backoff_and_budget_without_assuming_published(self):
        rows = [item(f"CVE-2026-{n:04}") for n in range(4)]
        self.get.side_effect = [reply(rows[0]["id"], "PUBLISHED"), Mock(status_code=404),
                                reply("wrong-id", "RESERVED")]
        now = 1_800_000_000
        with patch("time.time", return_value=now):
            supplement.upstream_states(rows, False, budget=3)
        queue = sources.stats["CVE-upstream"]["queue"]
        self.assertEqual((queue["total"], queue["confirmed"], queue["absent"]), (4, 1, 1))
        self.assertEqual((queue["failed"], queue["budget_wait"], queue["pending"]), (1, 1, 2))
        self.assertEqual([row["status"] for row in rows], ["PUBLISHED", "", "", ""])
        self.get.side_effect = [reply(rows[-1]["id"], "REJECTED")]
        with patch("time.time", return_value=now + 900), patch.object(sources, "stats", {}):
            supplement.upstream_states([item(row["id"]) for row in rows], False)
            q = sources.stats["CVE-upstream"]["queue"]
            self.assertEqual((q["backoff"], q["pending"], q["next_due"]), (1, 1, now + 43200))
            self.assertFalse(scheduler.upstream_due({"sources": sources.stats}))
        self.assertEqual(self.get.call_count, 4)

    def test_cooldown_does_not_claim_unattempted_requests(self):
        now = 1_800_000_000
        sources.cooldown["cveawg.mitre.org"] = now + 1800
        with patch("time.time", return_value=now):
            supplement.upstream_states([item(), item("CVE-2026-0002")], False)
            q = sources.stats["CVE-upstream"]["queue"]
            self.assertEqual((q["limited"], q["pending"], q["next_due"]), (2, 2, now + 1800))
            self.assertFalse(scheduler.upstream_due({"sources": sources.stats}))
        with patch("time.time", return_value=now + 1800):
            self.assertTrue(scheduler.upstream_due({"sources": sources.stats}))
        self.get.assert_not_called()

    def test_large_backlog_drains_in_poll_sized_batches(self):
        ids = [f"CVE-2026-{n:04}" for n in range(87)]
        self.get.side_effect = lambda url, timeout: reply(url.split("/")[-1], "PUBLISHED")
        counts = []
        sequences = []
        db = self.enterContext(closing(storage.connect(sources.CACHE / "backfill.sqlite3")))
        for batch in range(8):
            rows = [item(code) for code in ids]
            with (
                patch("time.time", return_value=1_800_000_000 + 900 * batch),
                patch.object(sources, "stats", {}),
            ):
                items = supplement.upstream_states(rows, False)
                result = sources.stats["CVE-upstream"]
                q = result["queue"]
                sequences.append(storage.log_run(db, batch, batch + 1, "fast", {
                    "CVE-upstream": dict(result, items=items)
                }, []))
                self.assertLessEqual(result["requests"], 12)
                self.assertEqual(q["confirmed"], sum(t["status"] == "PUBLISHED" for t in rows))
                self.assertEqual(scheduler.upstream_due({"sources": sources.stats}), batch < 7)
                counts.append(q["pending"])
        self.assertEqual(counts, [75, 63, 51, 39, 27, 15, 3, 0])
        self.assertEqual(self.get.call_count, 87)
        comparison = queue_audit.report(db, sequences[-1], sequences[1])["comparison"]
        self.assertEqual(comparison["confirmed"], ids[24:])
        self.assertEqual(comparison["initial_pending"], 63)
        for field in ("pending", "new_pending", "absent", "outside"):
            self.assertEqual(comparison[field], [])

    def test_expired_fallback_is_not_counted_as_new_confirmation(self):
        now = 1_800_000_000
        self.get.return_value = reply("CVE-2026-0001", "RESERVED")
        with patch("time.time", return_value=now):
            supplement.upstream_states([item()], False)
        with patch("time.time", return_value=now + 49 * 3600), patch.object(sources, "stats", {}):
            row = item()
            items = supplement.upstream_states([row], False, budget=0)
            self.assertEqual(row["status"], "RESERVED")
            self.assertEqual(items, [(row["id"], "budget_wait", "deferred", "RESERVED", now)])
            q = sources.stats["CVE-upstream"]["queue"]
            self.assertEqual((q["confirmed"], q["pending"], q["budget_wait"]), (0, 1, 1))
        self.assertEqual(self.get.call_count, 1)

    def test_per_id_outcomes_match_real_cache_and_retry_transition(self):
        now = 1_800_000_000
        codes = [f"CVE-2026-{n:04}" for n in range(4)]
        self.get.side_effect = [reply(codes[0], "PUBLISHED"), Mock(status_code=404),
                                reply("wrong", "REJECTED")]
        with patch("time.time", return_value=now):
            items = supplement.upstream_states([item(c) for c in codes], False, budget=3)
        queue_audit.validate(items, sources.stats["CVE-upstream"]["queue"])
        self.assertEqual([x[1] for x in items], ["confirmed", "absent", "failed", "budget_wait"])
        self.assertEqual([x[2] for x in items], ["request", "request", "request", "deferred"])
        self.assertEqual([x[4] for x in items], [now, now, 0, 0])
        self.get.side_effect = [reply(codes[-1], "REJECTED")]
        with patch("time.time", return_value=now + 900), patch.object(sources, "stats", {}):
            retry = supplement.upstream_states([item(c) for c in codes], False)
            queue_audit.validate(retry, sources.stats["CVE-upstream"]["queue"])
            outcomes = {x[0]: x[1:] for x in retry}
            self.assertEqual(outcomes[codes[0]], ("confirmed", "cache", "PUBLISHED", now))
            self.assertEqual(outcomes[codes[1]], ("absent", "cache", "", now))
            self.assertEqual(outcomes[codes[2]], ("backoff", "deferred", "", 0))
            self.assertEqual(outcomes[codes[3]], ("confirmed", "request", "REJECTED", now + 900))

    def test_failed_refresh_marks_previous_confirmation_as_stale(self):
        code = "CVE-2026-1234"
        now = 1_800_000_000
        self.get.side_effect = [reply(code, "RESERVED"), reply("wrong", "PUBLISHED")]
        with patch("time.time", return_value=now):
            supplement.upstream_states([item(code)], False)
        with patch("time.time", return_value=now + 49 * 3600), patch.object(sources, "stats", {}):
            rows = supplement.upstream_states([item(code)], False)
            queue_audit.validate(rows, sources.stats["CVE-upstream"]["queue"])
            self.assertEqual(rows, [(code, "failed", "request", "RESERVED", now)])

    def test_audit_compares_identical_timestamps_with_different_membership(self):
        codes = [f"CVE-2026-{n:04}" for n in range(5)]
        self.get.side_effect = [reply(codes[0], "RESERVED"), Mock(status_code=404)]
        path = sources.CACHE / "queue.sqlite3"

        def write(db, keys, budget):
            with patch.object(sources, "stats", {}):
                items = supplement.upstream_states([item(c) for c in keys], False, budget)
                stats = sources.telemetry()
                self.assertNotIn("items", stats["CVE-upstream"])
                stats["CVE-upstream"].update(items=items, errors=["PRIVATE"])
                return storage.log_run(db, 100, 101, "fast", stats, [])

        with closing(storage.connect(path)) as db:
            before = write(db, codes[:4], 0)
            after = write(db, codes[:3] + codes[4:], 2)
            idle = storage.log_run(db, 100, 101, "fast", {}, [])
        with closing(operations.read_only(path)) as db:
            report = queue_audit.report(db, compare=before, pending_only=True)
            self.assertEqual(report["seq"], after)
            self.assertNotIn("PRIVATE", str(report))
            self.assertEqual(report["comparison"], dict(
                seq=before, initial_pending=4, confirmed=codes[:1], absent=codes[1:2],
                pending=codes[2:3], outside=codes[3:4], new_pending=codes[4:]))
            self.assertEqual([r["id"] for r in report["records"]], codes[2:3] + codes[4:])
            self.assertEqual(queue_audit.report(db, before)["pending"], 4)
            self.assertRaises(ValueError, queue_audit.report, db, idle)
            self.assertRaises(ValueError, queue_audit.report, db, before, after)
            self.assertRaises(ValueError, queue_audit.report, db, 0)
            self.assertRaises(ValueError, queue_audit.report, db, 2**63)

    def test_legacy_missing_and_invalid_audit_evidence_never_claim_success(self):
        with closing(storage.connect(sources.CACHE / "legacy.sqlite3")) as db:
            self.assertFalse(queue_audit.report(db)["available"])
            storage.log_run(db, 1, 2, "fast", {"CVE-upstream": {"deferred": 1}}, [])
            self.assertFalse(queue_audit.report(db)["available"])
            items = supplement.upstream_states([item()], False, budget=0)
            row = sources.telemetry()["CVE-upstream"]
            for invalid in ([], items * 2, [("PRIVATE", *items[0][1:])],
                            [(*items[0][:-1], float("nan"))]):
                storage.log_run(db, 3, 4, "full", {"CVE-upstream": dict(row, items=invalid)}, [])
                self.assertRaises(ValueError, queue_audit.report, db)
            storage.log_run(db, 5, 6, "fast", {"CVE-upstream": dict(row, items=items)}, [], failed=True)
            self.assertFalse(queue_audit.report(db)["available"])

    def test_wrong_id_or_invalid_cache_must_be_refetched_within_budget(self):
        code = "CVE-2026-1234"
        url = "https://cveawg.mitre.org/api/cve-id/" + code
        cache = sources.cachepath("CVE-upstream", url)
        for broken in [dict(ok=True, url=url+"0", ts=1234, value="REJECTED"),
                       dict(ok=True, url=url, ts=1234, value="garbage"),
                       dict(ok=True, url=url, ts=1234567, value="PUBLISHED"), None]:
            with self.subTest(cache=broken), patch("time.time", return_value=1300):
                if broken is None:
                    cache.write_bytes(b"{")
                else:
                    collect.dump(cache, broken)
                invalid = cache.read_bytes()
                self.get.reset_mock()
                row = item(code)
                supplement.upstream_states([row], True)
                self.assertEqual(row["status"], "")
                queued = supplement.upstream_states([row], False, budget=0)
                self.assertEqual(queued, [(code, "budget_wait", "deferred", "", 0)])
                self.get.assert_not_called()
                self.assertEqual(invalid, cache.read_bytes())
                self.get.return_value = reply(code, "PUBLISHED")
                items = supplement.upstream_states([row], False, budget=1)
                self.assertEqual(items, [(code, "confirmed", "request", "PUBLISHED", 1300)])
                self.get.assert_called_once()
                self.assertEqual(collect.load(cache)["url"], url)

    def test_valid_empty_queue_is_distinct_from_a_missing_history(self):
        with closing(storage.connect(sources.CACHE / "empty.sqlite3")) as db:
            items = supplement.upstream_states([], False)
            report = sources.telemetry()["CVE-upstream"]
            storage.log_run(db, 1, 2, "full", {"CVE-upstream": dict(report, items=items)}, [])
            result = queue_audit.report(db)
            self.assertTrue(result["available"])
            self.assertEqual((result["total"], result["pending"], result["records"]), (0, 0, []))
            self.get.assert_not_called()

    def test_legacy_summary_and_offline_do_not_invent_queue_results(self):
        self.assertTrue(scheduler.upstream_due({"sources": {"CVE-upstream": {"deferred": 3}}}))
        self.assertFalse(scheduler.upstream_due({"sources": {}}))
        supplement.upstream_states([item()], True)
        self.assertNotIn("queue", sources.stats["CVE-upstream"])
        self.get.assert_not_called()

    def test_full_state_and_last_queue_survive_twelve_clean_fast_polls(self):
        with closing(storage.connect(sources.CACHE / "runs.sqlite3")) as db:
            self.assertIsNone(operations.snapshot(db)["upstream"])
            storage.log_run(db, 100, 101, "full", {"CVE-upstream": {"deferred": 1}}, [])
            self.assertIsNone(operations.snapshot(db)["upstream"])
            self.get.return_value = reply("CVE-2026-0001", "PUBLISHED")
            supplement.upstream_states([item()], False)
            sources.stats["CVE-upstream"]["queue"]["private"] = "DO_NOT_EXPOSE"
            storage.log_run(db, 110, 111, "fast", sources.stats, [])
            for i in range(12):
                storage.log_run(db, 120 + i, 121 + i, "fast", {}, [])
            result = operations.snapshot(db)
            self.assertEqual(len(result["runs"]), 12)
            self.assertTrue(all(r["state"] == "ok" for r in result["runs"]))
            self.assertEqual(result["latest_full"]["state"], "degraded")
            self.assertEqual(result["upstream"]["queue"]["confirmed"], 1)
            self.assertNotIn("DO_NOT_EXPOSE", str(result))
            self.assertIsNone(health.summarize(db, 105)["upstream"])
            report = health.summarize(db, 150)
            self.assertEqual(report["deferred_source_calls_7d"]["CVE-upstream"], 1)
            self.assertEqual(report["upstream"], result["upstream"])
            self.assertEqual(report["upstream"]["queue"]["pending"], 0)
