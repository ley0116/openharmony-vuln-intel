"""Regression coverage for public data, conditional matching, scheduling and isolated alerts."""

import json
import os
import tempfile
import threading
import time
import unittest
from datetime import date, datetime
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import advisory_feeds
import assets
import collect
import feeds
import gitcode_watch
import health
import local_inventory
import notify
import routing
import scheduler
import screen
import sources
import storage
import supplement
from versions import check, maintenance_stage, normalize_version, order_key


def sample(key="CVE-2026-0001", priority="P1"):
    return {
        "id": key,
        "priority": priority,
        "group": {"P0": "维护分支公告", "P1": "上游初筛", "P2": "内核初筛", "P3": "已拒绝"}[priority],
        "desc": "公开公告演示",
        "branches": [],
        "possible": ["a"],
        "level": "高危",
        "score": 7.0,
        "status": "PUBLISHED",
        "repos": ["example"],
        "date": "2026-12-01",
        "links": ["https://example.org/public"],
        "reason": "演示",
    }


class ScreeningTests(unittest.TestCase):
    def test_chromium_routing(self):
        def route(**changes):
            item = dict(sample(), repos=["third_party_chromium"])
            item.update(changes)
            level = screen.prioritize(item, {"a": "主动", "b": "被动"})[0]
            return level, item["chromium_broad"]

        self.assertEqual(route(desc="Desktop Autofill", score=9.8), ("P2", True))
        self.assertEqual(route(desc="V8引擎", score=7), ("P1", False))
        self.assertEqual(route(desc="V8", score=6.9), ("P2", True))
        self.assertEqual(route(desc="V8", score=7, group="待复核"), ("P2", True))
        self.assertEqual(route(desc="notV8test", score=10), ("P2", True))
        self.assertEqual(route(desc="Activity outside the sandbox via a page", score=9), ("P2", True))
        self.assertEqual(route(desc="Action inside a sandbox", score=8), ("P2", True))
        self.assertEqual(route(desc="Sandbox component security notice", score=9), ("P1", False))
        self.assertEqual(route(desc="inside the sandbox, module V8", score=9), ("P1", False))
        self.assertEqual(route(desc="Skia", score=6.9, possible=["b"]), ("P2", True))
        self.assertEqual(route(group="维护分支公告"), ("P0", False))
        self.assertEqual(
            route(related_issues=[{"org": "openharmony-tpc", "repo": "chromium_src"}]), ("P1", False)
        )
        self.assertEqual(
            route(matched_repos=["third_party_chromium", "third_party_curl"]), ("P1", False)
        )

    def test_chromium_batch_threshold(self):
        browser = [("P1", dict(sample(str(i)), repos=["tpc_chromium_v8"])) for i in range(8)]
        for ch in ("feishu", "qq"):
            self.assertEqual(len(routing.plan(browser[:3], ch)), 3)
            batches = routing.plan(browser + [("P1", sample())], ch)
            self.assertEqual(
                [(k, len(rows)) for k, rows in batches], [(routing.CHROME_BATCH, 8), ("P1", 1)]
            )
            self.assertIn("Chromium/ArkWeb", routing.card(*batches[0])["header"]["title"]["content"])

    def test_chinese_boundaries(self):
        text = "114_trunk_5.1.0-Release修复CVE-2025-5068漏洞"
        self.assertEqual(gitcode_watch.codes(text), ["CVE-2025-5068"])
        self.assertEqual(feeds.CVE.findall(text), ["CVE-2025-5068"])
        self.assertEqual(
            gitcode_watch.codes("修复AVD-2025-1133漏洞，通告GHSA-pf26-2rq7-37g6发布"),
            ["AVD-2025-1133", "GHSA-pf26-2rq7-37g6"],
        )
        self.assertEqual(gitcode_watch.codes("XCVE-2025-5068 CVE-2025-5068a"), [])

    def test_profiles(self):
        self.assertEqual(normalize_version("vulkan-sdk-1.3.275.0", "vulkan"), "1.3.275.0")
        self.assertEqual(normalize_version("m133", "third_party_skia"), "133.0")
        self.assertEqual(normalize_version("R_2_6_3", "expat"), "2.6.3")
        self.assertEqual(normalize_version("2024-07-02", "re2"), "2024.07.02")
        self.assertIsNone(order_key("v1.9z", "openssl"))
        self.assertLess(order_key("1.1.1", "openssl"), order_key("1.1.1a", "openssl"))
        self.assertLess(order_key("R0.15a", "FatFs"), order_key("R0.15b", "FatFs"))

    def test_python_prereleases(self):
        keys = [order_key(s, "python") for s in ("3.13.0a2", "3.13.0b1", "3.13.0rc2", "3.13.0")]
        self.assertTrue(all(keys))
        self.assertEqual(keys, sorted(set(keys)))
        self.assertIsNone(order_key("3.13.0a2", "unrelated"))

    def test_rpm_comparison_keeps_package(self):
        v = "2.1.5-2.oe2203sp3"
        p = {"repo": "third_party_example", "name": "openEuler:lib", "version": v}
        self.assertEqual(normalize_version(v, p["repo"]), "2.1.5")
        self.assertEqual(supplement.requested(p), [("openEuler:22.03-LTS-SP3", "lib", v)])
        self.assertEqual(p["version"], v)

    def test_osv_dual_git_tags_commit(self):
        p = {
            "repo": "third_party_opus",
            "name": "opus",
            "version": "v1.3.1",
            "multiple": True,
            "upstream": "https://github.com/xiph/opus",
        }
        self.assertEqual({t[2] for t in supplement.requested(p)}, {"v1.3.1", "1.3.1"})
        p["version"] = "e" * 40
        self.assertEqual(supplement.requested(p), [("commit", p["version"], p["version"])])
        self.assertFalse(normalize_version(p["version"], p["repo"]))

    def test_cna_hints_and_platform(self):
        def rule(platforms):
            item = {
                "vendor": "curl",
                "product": "curl",
                "programFiles": ["test.c"],
                "programRoutines": [{"name": "f"}],
                "platforms": platforms,
                "modules": ["sample"],
                "versions": [{"version": "1.0", "lessThan": "2.0", "status": "affected"}],
            }
            with patch.object(feeds, "PAIRS", {"curl:curl": "curl"}):
                return next(feeds.rules({"affected": [{"affectedData": [item]}]}))[3]

        r = rule([])
        self.assertEqual(
            (r["affected_files"], r["affected_functions"], r["modules"]), (["test.c"], ["f"], ["sample"])
        )
        self.assertTrue(check("1.5", r, "curl"))
        self.assertFalse(check("2.0", r, "curl"))
        self.assertTrue(rule(["macOS", "Windows 11"])["excluded"])
        self.assertNotIn("excluded", rule(["Windows", "Linux"]))
        self.assertIsNone(check("1.5", rule(["unknown OS"]), "curl"))

    def test_version_change_points(self):
        r = {
            "versionStartIncluding": "0",
            "versionEndExcluding": "4",
            "initial": "unaffected",
            "changes": [{"at": "2", "status": "unaffected"}, {"at": "1", "status": "affected"}],
        }
        self.assertEqual(
            [check(v, r) for v in ("0", "1", "2", "3", "4")], [False, True, False, False, False]
        )
        r["changes"].append({"at": "2", "status": "affected"})
        self.assertIsNone(check("2", r))
        self.assertIsNone(check("1", dict(r, kind="git")))
        self.assertIsNone(check("1", {"manual": True, "exact": "1"}))

    def test_lifecycle(self):
        self.assertEqual(maintenance_stage("X-LTS", "2024-02-29", date(2026, 2, 28)), "被动")
        self.assertEqual(maintenance_stage("X-Release", "2025-02-28", date(2026, 2, 27)), "主动")
        self.assertEqual(maintenance_stage("X", "", date(2026, 2, 1), True), "已停维")
        self.assertEqual(screen.match_branches("OpenHarmony-6.1-Release", ["OpenHarmony-6.1-LTS"]), [])

    def test_priority_edges(self):
        def get(**kwargs):
            return screen.prioritize(dict(sample(), **kwargs), {"a": "主动", "b": "被动"})[0]

        self.assertEqual(get(score=4, level="中危"), "P1")
        self.assertEqual(get(score="", level="未评级"), "P1")
        self.assertEqual(get(score=3.9, level="低危"), "P2")
        self.assertEqual(get(possible=["b"], score=6.9), "P2")
        self.assertEqual(get(possible=["b"], score=""), "P2")
        self.assertEqual(get(possible=["b"], score=7), "P1")
        self.assertEqual(get(group="内核初筛"), "P2")
        self.assertEqual(get(group="内核初筛", score=6.9), "P3")
        self.assertEqual(get(group="历史公告", possible=[]), "P3")
        self.assertEqual(get(group="维护分支公告", branches=["a"]), "P0")
        self.assertEqual(get(group="已拒绝", declared_notice=True), "P3")


class SourceTests(unittest.TestCase):
    def test_deferred_retains_cursor(self):
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(gitcode_watch, "ARCHIVE", Path(td) / "archive.json"),
            patch.object(sources, "CACHE", Path(td)),
            patch.object(sources, "stats", {}),
            patch.object(sources, "cooldown", {"api.gitcode.com": time.time() + 90}),
            patch("sources.get") as get,
        ):
            gitcode_watch.collect([{"repo": "third_party_x"}], False, 2)
            state = collect.load(gitcode_watch.ARCHIVE)
            self.assertEqual((state["cursor"], state["since"]), (0, {}))
            self.assertGreater(sources.stats["gitcode"]["deferred"], 0)
            self.assertEqual(sources.stats["gitcode"]["failed"], 0)
            get.assert_not_called()

    def test_tokens_are_scoped(self):
        with (
            patch.dict(
                os.environ, {"OH_GITCODE_TOKEN": "gitcode-sample", "GITHUB_TOKEN": "github-sample"}
            ),
            patch("requests.Session.get") as call,
        ):
            for host, tok in [
                ("api.gitcode.com", "gitcode-sample"),
                ("api.github.com", "github-sample"),
            ]:
                collect.get("https://" + host + "/public")
                self.assertEqual(call.call_args.kwargs["headers"]["Authorization"], "Bearer " + tok)
                self.assertFalse(call.call_args.kwargs["allow_redirects"])
            collect.get("https://raw.gitcode.com/sample")
            self.assertNotIn("headers", call.call_args.kwargs)

    def test_github_search_alias(self):
        html = '<a href="/advisories/GHSA-pf26-2rq7-37g6">OpenHarmony 公告</a><span>CVE-2023-4753</span>'
        self.assertEqual(advisory_feeds.search_page(html)[0]["id"], "CVE-2023-4753")
        with self.assertRaises(ValueError):
            advisory_feeds.search_page("<html>Interruption</html>")

    def test_only_bridged_avd(self):
        with patch("advisory_feeds.resource") as call:
            list(advisory_feeds.domestic(True))
            call.assert_not_called()

    def test_deep_declaration_and_pagination(self):
        entry = assets.recursive_page(
            {"tree": [{"path": "inner/lib/README.OpenSource", "type": "blob"}]}
        )
        self.assertEqual(entry["paths"], ["inner/lib/README.OpenSource"])
        first = dict(entry, n=100, first="a", last="b")
        with patch("assets.resource", side_effect=[first, entry]) as request:
            a = assets.recurse("https://example.org/", "main", {}, False)
            self.assertFalse(a["complete"])
            b = assets.recurse("https://example.org/", "main", dict(a, ts=0), False)
            self.assertTrue(b["complete"])
            self.assertIn("&page=2", request.call_args.args[1])
        with self.assertRaises(ValueError):
            assets.recursive_page({"tree": [{"path": "../x"}]})

    def test_unassigned_explicit_public_security_label(self):
        issue = gitcode_watch.public_item(
            "openharmony",
            "sample",
            "issues",
            {"number": 27, "title": "社区记录", "labels": [{"name": "安全响应"}]},
        )
        item = screen.merge([], [], {}, {}, [], community=[issue])[0]
        self.assertEqual(screen.prioritize(item, {})[0], "P2")
        self.assertEqual(item["id"], "OH-ISSUE-sample-27")

    def test_nested_metadata_and_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "r" / "vendor" / "sdk" / "README.OpenSource"
            path.parent.mkdir(parents=True)
            path.write_text('{"Name":"inner","Version Number":"1.3.4"}', encoding="utf-8")
            entry = {"branch": "current", "repo": "third_party_example", "path": "r", "ref": "current"}
            snapshot = local_inventory.inspect_tree(root, [entry, dict(entry, path="../invalid")])
            self.assertEqual((snapshot["read"], snapshot["missing"]), (1, 1))
            self.assertEqual(snapshot["entries"][0]["version"], "1.3.4")
            collect.dump(root / "current.json", snapshot)
            inv = []
            local_inventory.merge(inv, [entry], root)
            local_inventory.merge(inv, [entry], root)
            self.assertEqual(len(inv), 1)
            self.assertIsNone(supplement.osv_pkg(inv[0]))
            self.assertNotEqual(screen.repo_key(inv[0]), "example")

    def test_supplied_and_disclosed_only(self):
        def item(**kw):
            return gitcode_watch.public_item(
                "openharmony", "sample", "issues", dict({"number": 1, "title": "Bug"}, **kw)
            )

        self.assertIsNone(item())
        self.assertIsNone(item(title="Security fix", private=True))
        self.assertIsNone(item(title="Security fix", html_url="https://example.org/1"))
        plain = gitcode_watch.public_item(
            "openharmony", "sample", "issues", {"number": "3", "title": "Bug"}, True
        )
        self.assertFalse(plain["declared"])
        self.assertEqual(item(title="security fix CVE-2026-0001")["ids"], ["CVE-2026-0001"])
        self.assertNotIn("body", item(title="security fix", body="other material"))

    def test_unambiguous_official_link(self):
        link = "https://gitcode.com/openharmony/sample/pull/3"
        issue = gitcode_watch.public_item(
            "openharmony", "sample", "pulls", {"number": "3", "title": "security fix"}
        )
        self.assertEqual(
            gitcode_watch.canonical(link),
            gitcode_watch.canonical(link.replace("pull", "merge_requests")),
        )
        row = {
            "id": "CVE-2026-0003",
            "kind": "自身",
            "level": "高危",
            "score": 7,
            "desc": "说明",
            "impact": "待核",
            "month": "2026-11",
            "repo": "sample",
            "sa": "OpenHarmony-SA-2026-0003",
            "versions": "",
            "url": "https://example.org/notice",
            "fixes": [link],
        }
        result = screen.merge([row], [], {}, {}, [], community=[issue])
        self.assertEqual(len(result), 1)
        self.assertIn(incident := issue["id"], result[0]["aliases"])
        multi = screen.merge(
            [row, dict(row, id="CVE-2026-0004", sa="")], [], {}, {}, [], community=[issue]
        )
        self.assertTrue(any(t["id"] == incident for t in multi))

    def test_webhook_loopback_idempotent(self):
        event = {
            "type": "watchvuln-vulninfo",
            "content": {
                "unique_key": "ADV-001",
                "title": "OpenHarmony 通告",
                "from": "https://example.org/news",
                "cve": "CVE-2026-0001",
                "description": "描述",
            },
        }
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(advisory_feeds, "QUEUE", Path(td)),
            patch.dict(os.environ, {"OH_INGEST_KEY": "X" * 28}),
            advisory_feeds.webhook(0) as srv,
            requests.Session() as session,
        ):
            session.trust_env = False
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f"http://127.0.0.1:{srv.server_port}/watch/"

                def post(value, key="X" * 28):
                    return session.post(url + key, json=value, timeout=3).status_code

                self.assertEqual(post(event, "wrong"), 403)
                self.assertFalse(list(Path(td).glob("*.json")))
                self.assertEqual(post({"type": "other"}), 400)
                self.assertEqual([post(event), post(event)], [204, 204])
                files = list(Path(td).glob("*.json"))
                self.assertEqual(len(files), 1)
                self.assertEqual(json.loads(files[0].read_bytes())["id"], "CVE-2026-0001")
            finally:
                srv.shutdown()
                t.join(2)

    def test_scheduler_detects_reference_changes(self):
        e = advisory_feeds.event("test", "ADV-01", "OpenHarmony 公告", "https://example.org")

        def sig(v):
            return scheduler.signature({}, [], [], [], [v], "T")

        self.assertEqual(sig(e), sig(e.copy()))
        self.assertNotEqual(sig(e), sig(dict(e, ids=["CVE-2026-0001"])))

    def test_single_writer(self):
        with tempfile.TemporaryDirectory() as td, patch.object(scheduler, "CACHE", Path(td)):
            with scheduler.single_writer(), self.assertRaises(OSError), scheduler.single_writer():
                self.fail("second writer acquired the lock")
            with scheduler.single_writer():
                self.assertTrue((Path(td) / "writer.lock").exists())


class DeliveryTests(unittest.TestCase):
    def test_health_counts_partial_rounds_once(self):
        now = time.time()
        for i, (stats, warnings) in enumerate([
            ({"gitcode": {"failed": 1}, "AVD": {"deferred": 2}}, []),
            ({"gitcode": {"deferred": 3}}, []),
            ({"AVD": {"failed": 1}}, ["warning"]),
            ({"gitcode": {"cached": 1, "absent": 1}}, []),
        ]):
            storage.log_run(self.db, now - 10 + i, now - 9 + i, "fast", stats, warnings)
        report = health.summarize(self.db, now)
        self.assertEqual(report["collection_7d"]["observed_runs"], 4)
        self.assertEqual(report["collection_7d"]["degraded_runs"], 3)
        self.assertEqual(report["failed_source_calls_7d"], {"gitcode": 1, "AVD": 1})
        self.assertEqual(report["deferred_source_calls_7d"], {"gitcode": 3, "AVD": 2})

    def test_partial_poll_message_preserves_changes_and_routing(self):
        stats = {"gitcode": {"failed": 1}, "AVD": {"failed": 0, "deferred": 2}}
        with patch.object(sources, "stats", stats), patch.object(scheduler, "issues", []):
            self.assertFalse(scheduler.degraded_inputs())
            message = scheduler.change_summary("新增记录")
            self.assertIn("gitcode", message)
            self.assertIn("AVD", message)
            self.assertIn("新增记录", message)
            self.assertIn("采集不完整", scheduler.change_summary("已获取的数据无变化"))
            stats.clear()
            self.assertEqual(scheduler.change_summary("本轮无变化"), "本轮无变化")

    def test_health_empty_does_not_claim_success(self):
        report = health.summarize(self.db, time.time())
        self.assertFalse(report["collection_7d"]["regular_observations"])
        self.assertIsNone(report["receipts_72h"]["feishu"]["success_pct"])

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = storage.connect(Path(td.name) / "test.sqlite3")
        self.addCleanup(self.db.close)
        self.sender = Mock()
        self.addCleanup(collect.issues.clear)
        self.assertTrue(self.send([])["baseline"])

    def send(self, items, hour=10, day=22, **kwargs):
        storage.observe(self.db, items, [], time.time() - 2, time.time() - 1)
        return routing.deliver(
            self.db, items, "feishu", now=datetime(2026, 12, day, hour), transport=self.sender, **kwargs
        )

    def test_failure_retry_and_withdrawal(self):
        self.sender.side_effect = requests.Timeout("do not log contents")
        self.assertEqual(self.send([sample()])["records"], 0)
        self.sender.side_effect = None
        self.assertEqual(self.send([sample()])["records"], 1)
        self.assertEqual(self.send([sample()])["records"], 0)
        self.assertEqual(self.send([sample(priority="P3")])["records"], 1)
        self.assertEqual(self.send([sample(priority="P3")])["records"], 0)
        m, logs = storage.metrics(self.db)
        self.assertEqual([x["kind"] for x in logs], ["状态撤销", "P1", "P1"])
        self.assertEqual(logs[-1]["detail"], "Timeout")
        self.assertGreaterEqual(m["feishu"]["delta_sys_median"], 1)
        self.assertIsNone(m["qq"]["success_pct"])
        self.assertIsNone(logs[0]["delta_total"])

    def test_no_withdrawal_from_silence(self):
        t = sample()
        self.send([t])
        self.assertEqual(routing.corrections(self.db, {}, [], {}, {}), [])
        x = {"id": t["id"], "result": "平台不适用"}
        self.assertFalse(routing.corrections(self.db, {}, [x, dict(x, result="待复核")], {}, {}))
        self.assertEqual(routing.corrections(self.db, {}, [x], {}, {})[0]["priority"], "P3")
        self.assertEqual(
            routing.corrections(self.db, {}, [], {t["id"]: {"state": "REJECTED"}}, {})[0]["status"],
            "REJECTED",
        )

    def test_queue_daily_and_escalation(self):
        a = sample("A", "P2")
        b = sample("B", "P2")
        self.assertEqual(self.send([a])["records"], 0)
        self.assertEqual(self.send([a], 18, degraded=True)["records"], 0)
        self.assertEqual(self.send([a], 18)["records"], 1)
        self.assertEqual(self.send([a, b], 19)["records"], 0)
        self.assertEqual(self.send([a, b], 19, 23)["records"], 1)
        self.assertEqual(self.send([a, sample("B", "P1")], 20, 23)["records"], 1)
        self.assertEqual(self.sender.call_count, 3)

    def test_batch_limit_and_independent_channels(self):
        items = [sample(str(i), "P0") for i in range(6)]
        self.assertEqual(self.send(items), {"baseline": False, "batches": 1, "records": 6})
        self.assertEqual(self.sender.call_args.args[1]["schema"], "2.0")
        self.assertTrue(routing.deliver(self.db, items, "qq", transport=self.sender)["baseline"])
        self.assertEqual(self.sender.call_count, 1)
        batch = [sample("item" + str(i)) for i in range(11)]
        self.assertEqual(len(routing.plan([("P1", x) for x in batch], "qq")), 2)
        self.assertEqual(self.send(batch, limit=3)["records"], 3)
        self.assertEqual(self.send(batch)["records"], 8)

    def test_signed_feishu_response(self):
        with (
            patch.dict(
                os.environ,
                {
                    "OH_FEISHU_URL": "https://open.feishu.cn/open-apis/bot/v2/hook/test",
                    "OH_FEISHU_SECRET": "example",
                },
            ),
            patch("notify.requests.post") as post,
        ):
            response = post.return_value
            response.status_code = 200
            response.json.return_value = {"code": 0}
            notify.send("feishu", routing.card("P1", [sample()]))
            body = post.call_args.kwargs["json"]
            self.assertEqual(body["msg_type"], "interactive")
            self.assertIn("sign", body)
            response.json.return_value = {"code": 1}
            with self.assertRaises(ValueError):
                notify.send("feishu", "text")

    def test_date_precision(self):
        self.assertIsNone(storage.publication({"disclosure_dates": ["2026-02", "2026-02-01"]}))
        self.assertIsNotNone(storage.publication({"disclosure_dates": ["2026-02-01T00:00:01Z"]}))


if __name__ == "__main__":
    unittest.main()
