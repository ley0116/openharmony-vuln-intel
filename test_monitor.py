"""Deterministic tests. All remote responses are simulated. Only QQ loopback uses a socket."""

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import collect
import cvelist
import feeds
import monitor
import notify
import sbom
import screen
import supplement


class Formats(unittest.TestCase):
    def test_end_of_life_note_has_priority(self):
        pages = {
            "2026-12": {
                "body": "| 6.1.x-LTS | https://example.org/1 |\n| 5.0.3.x | old |\n"
                "备注：OpenHarmony-5.0.3-Release分支当前已停止维护。"
            }
        }
        self.assertEqual(screen.maintenance(pages), ["OpenHarmony-6.1-LTS"])
        rows = list(
            screen.lifecycle(pages, {"notes": {"body": "OpenHarmony v5.0.3 Release (2025-03-21)"}})
        )
        self.assertEqual(rows[0]["tag"], "6.1.x-LTS")
        self.assertEqual(rows[0]["patch"], "https://example.org/1")
        self.assertEqual(rows[1]["status"], "公告明示停止维护")
        self.assertEqual(rows[1]["date"], "2025-03-21")

    def test_libcoap_release_order_only(self):
        bounds = {"versionStartIncluding": "4.3.5-rc1", "versionEndIncluding": "4.3.5b"}
        for v in ("4.3.5-rc1", "4.3.5-rc2", "4.3.5-rc3", "4.3.5", "v4.3.5a", "4.3.5b"):
            self.assertIs(screen.check(v, bounds, "libcoap"), True)
        for v in ("4.3.4", "4.3.6"):
            self.assertIs(screen.check(v, bounds, "libcoap"), False)
        self.assertIs(screen.check("4.3.5b", {"versionEndExcluding": "v4.3.5b"}, "libcoap"), False)
        self.assertIsNone(screen.check("4.3.5", bounds, "other"))
        self.assertIsNone(screen.check("4.3.5c", bounds, "libcoap"))
        self.assertIsNone(screen.check("4.3.5", dict(bounds, manual=True), "libcoap"))

    def test_interval_boundaries(self):
        for key, expected in [
            ("versionStartIncluding", True),
            ("versionStartExcluding", False),
            ("versionEndIncluding", True),
            ("versionEndExcluding", False),
        ]:
            with self.subTest(key=key):
                self.assertIs(screen.check("v1.2.0", {key: "1.2"}), expected)
        self.assertIs(
            screen.check("8.8.0", {"versionStartIncluding": "8.7", "versionEndExcluding": "8.10"}), True
        )
        self.assertIs(
            screen.check("2.0.0", {"versionStartExcluding": "2.1", "versionEndIncluding": "2.5"}), False
        )

    def test_manual_not_safe(self):
        for text in ("3.0.0-beta", "v2.0-1.oe2203sp3", "*", "unknown", "m133", "0123456789abcdef" * 2):
            self.assertIsNone(screen.check(text, {"exact": "3.0"}))
        self.assertIsNone(screen.check("8.8", {"manual": True, "exact": "8.8"}))
        self.assertIsNone(screen.check("8.8", {"exact": "*"}))
        self.assertIsNone(screen.check("8.8", {"versionEndExcluding": "9.x"}))

    def test_numeric_tags(self):
        self.assertEqual(screen.number("cares-1_34_5"), screen.number("1.34.5"))
        self.assertEqual(screen.number("STABLE-2_2_1_RELEASE"), screen.number("2.2.1"))
        self.assertEqual(screen.number("version-3.44.4"), screen.number("3.44.4"))

    def test_severity(self):
        self.assertEqual(
            [screen.severity(x) for x in [9, 8.9, 7, 6.9, 4, 3.9, 0, None, "尚未提供"]],
            ["致命", "高危", "高危", "中危", "中危", "低危", "未评级", "未评级", "未评级"],
        )

    def test_cpe_strict_vendor_and_logic(self):
        def matches(vendor="haxx", vulnerable=True, op="OR"):
            v = {
                "configurations": [
                    {
                        "operator": op,
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": vulnerable,
                                        "criteria": f"cpe:2.3:a:{vendor}:curl:*:*:*:*:*:*:*:*",
                                        "versionEndExcluding": "8.9",
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
            return list(feeds.rules(v))

        self.assertFalse(matches("other"))
        self.assertFalse(matches(vulnerable=False))
        self.assertTrue(matches(op="AND")[0][-1]["manual"])
        self.assertTrue(screen.check("8.8", matches()[0][-1]))

    def test_cna_version_exception(self):
        rule = {
            "vendor": "curl",
            "product": "curl",
            "versions": [
                {
                    "status": "affected",
                    "version": "8.1",
                    "lessThan": "9",
                    "changes": [{"at": "8.2", "status": "unaffected"}],
                }
            ],
        }
        changes = next(feeds.rules({"affected": [{"affectedData": [rule]}]}))[-1]
        self.assertIs(screen.check("8.8", changes), False)
        self.assertIs(screen.check("8.2", changes), False)
        self.assertIs(screen.check("8.1", changes), True)

    def test_maintained_switch(self):
        pages = {
            "2026-01": {"body": "| 5.0.3.x | example |"},
            "2026-02": {"body": "| 6.1.x-LTS | example |\n| 6.0.x | example |"},
        }
        self.assertEqual(screen.maintenance(pages), ["OpenHarmony-6.1-LTS", "OpenHarmony-6.0-Release"])
        with patch.object(screen, "BRANCHES", screen.maintenance(pages)):
            self.assertEqual(
                screen.match_branches("OpenHarmony-v6.0-Release / OpenHarmony-v6.1-Release"),
                ["OpenHarmony-6.0-Release"],
            )
            self.assertEqual(
                screen.match_branches("OpenHarmony-v6.0-Releas"), ["OpenHarmony-6.0-Release"]
            )

    def test_legacy_table_and_link_id(self):
        rows = screen.official(
            {
                "2021-03": {
                    "body": """| 漏洞编号 | 相关漏洞 | 漏洞描述 | 受影响的版本 | 修复链接 |
|--|--|--|--|--|
|OpenHarmony-SA-2021-0301|NA|测试样例|OpenHarmony-1.0|[ref](https://example.org/CVE-2020-1111)|
| CVE | 严重程度 | 受影响的仓库 | 受影响的OpenHarmony版本 | 修复链接 |
|--|--|--|--|--|
|CVE-2021-2222|高|third_party_example|OpenHarmony-6.0-Release<br/>OpenHarmony-7.0-Release|[fix](https://example.org/CVE-2021-3333)|"""
                }
            }
        )
        self.assertEqual([x["id"] for x in rows], ["OpenHarmony-SA-2021-0301", "CVE-2021-2222"])
        self.assertEqual(rows[1]["kind"], "第三方")
        self.assertEqual(rows[1]["level"], "高危")

    def test_source_classification(self):
        p = {"name": "OpenBSD", "repo": "third_party_musl", "multiple": True, "version": "7.8"}
        self.assertNotEqual(screen.repo_key(p), "musl")
        self.assertEqual(screen.repo_key(dict(p, name="musl")), "musl")
        self.assertEqual(
            screen.repo_key(dict(p, name="hostapd", repo="third_party_wpa_supplicant")),
            "wpa_supplicant@hostapd",
        )

    def test_osv_eco(self):
        p = {
            "name": "openEuler:libxml2",
            "repo": "third_party_libxml2",
            "version": "2.9.14-9.oe2203sp3",
            "multiple": False,
        }
        self.assertEqual(supplement.osv_pkg(p), ("openEuler:22.03-LTS-SP3", "libxml2"))
        self.assertEqual(supplement.osv_pkg(dict(p, version="a" * 40))[0], "commit")
        self.assertEqual(
            supplement.osv_pkg(dict(p, version="1.2", repo="third_party_rust_rust-openssl")),
            ("crates.io", "openssl"),
        )

    def test_label_only_is_review(self):
        p = {
            "name": "test",
            "repo": "third_party_x",
            "version": "1.2.1",
            "upstream": "https://github.com/example/test",
            "multiple": False,
            "branch": "test",
        }
        matches = [
            ("OSV-TEST", p, "OSV-TEST", [], {"summary": "x", "affected": [{"versions": ["1.2.10"]}]})
        ]
        h = next(screen.evidence([p], {}, matches, []))
        self.assertEqual(h["result"], "待复核")

    def test_git_exact(self):
        p = {
            "name": "test",
            "repo": "third_party_x",
            "version": "1.2.1",
            "upstream": "https://github.com/example/test/releases/tag/v1.2.1",
            "multiple": False,
            "branch": "test",
        }
        matches = [
            ("OSV-TEST", p, "OSV-TEST", [], {"summary": "x", "affected": [{"versions": ["v1.2.1"]}]})
        ]
        h = next(screen.evidence([p], {}, matches, []))
        self.assertEqual(h["result"], "命中")

    def test_sbom_identity(self):
        p = {
            "name": "openssl",
            "repo": "third_party_rust_rust-openssl",
            "multiple": False,
            "version": "v0.10.70",
            "branch": "OpenHarmony-7.0-Release",
        }
        result = sbom.document(p["branch"], [p])
        self.assertEqual(result["components"][0]["purl"], "pkg:cargo/openssl@0.10.70")


class PublicRecords(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.i = "CVE-2026-10001"
        collect.issues.clear()

    def test_explicit_reserved_only(self):
        def response(status, obj):
            r = Mock(status_code=status)
            r.json.return_value = obj
            return r

        missing = response(404, {"error": "CVE_RECORD_DNE"})
        with (
            patch.object(supplement, "CACHE", self.folder),
            patch.object(
                supplement,
                "get",
                side_effect=[
                    missing,
                    missing,
                    missing,
                    response(200, {"cve_id": self.i, "state": "RESERVED"}),
                ],
            ),
        ):
            self.assertEqual(supplement.lookup("CVE-2026-10002", False)["state"], "未查到公开记录")
            self.assertEqual(supplement.lookup(self.i, False)["state"], "RESERVED")
            self.assertEqual(supplement.lookup(self.i, True)["state"], "RESERVED")

    def test_cve_merge_priority(self):
        a = {
            "id": self.i,
            "sa": "",
            "month": "2026-10",
            "kind": "第三方",
            "desc": "",
            "impact": "",
            "repo": "third_party_curl",
            "score": "7.5",
            "level": "高危",
            "versions": "OpenHarmony-6.0-Release",
            "url": "https://example.org/sa",
        }
        b = dict(a, month="2026-11")
        h = {
            "id": self.i,
            "result": "命中",
            "repo": a["repo"],
            "method": "OSV",
            "branch": "OpenHarmony-7.0-Release",
            "desc": "example",
            "day": "2026-10-11",
            "level": "低危",
            "url": "https://example.org/osv",
            "aliases": ["GHSA-ABCD"],
        }
        with patch.object(screen, "BRANCHES", ["OpenHarmony-6.0-Release", "OpenHarmony-7.0-Release"]):
            result = screen.merge(
                [a, b],
                [h],
                {},
                {self.i: {"state": "RESERVED"}},
                [{"ids": [self.i], "link": "https://example.org/mail"}],
            )
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["group"], "维护分支公告")
            self.assertEqual(result[0]["branches"], ["OpenHarmony-6.0-Release"])
            self.assertEqual(result[0]["possible"], ["OpenHarmony-7.0-Release"])
            self.assertEqual(result[0]["level"], "高危")
            self.assertEqual(
                screen.merge([a], [h], {}, {self.i: {"state": "REJECTED"}}, [])[0]["group"], "已拒绝"
            )

    def test_mail_no_cve(self):
        m = {"ids": [], "link": "https://example.org/letter", "title": "公告待核"}
        result = screen.merge([], [], {}, {}, [m, m])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["kind"], "邮件线索")

    def test_kernel_same_line(self):
        meta = {"cveId": self.i, "state": "PUBLISHED", "assignerShortName": "Linux"}
        a = {
            "product": "Linux",
            "vendor": "Linux",
            "defaultStatus": "affected",
            "versions": [
                {"status": "unaffected", "version": "0", "versionType": "semver", "lessThan": "6.4"},
                {"status": "affected", "version": "6.4"},
                {
                    "status": "unaffected",
                    "versionType": "semver",
                    "version": "6.6.105",
                    "lessThanOrEqual": "6.6.*",
                },
            ],
        }
        rec = cvelist.project({"cveMetadata": meta, "containers": {"cna": {"affected": [a]}}}, set())
        self.assertEqual(rec["kernel"], [("6.6", "6.4", "6.6.105")])
        inventory = [
            {
                "name": "Linux",
                "repo": "kernel_linux_6.6",
                "version": v,
                "branch": "test",
                "multiple": False,
            }
            for v in ["6.6.89", "6.6.105"]
        ]
        inventory.append(dict(inventory[0], repo="kernel_linux_5.10", version="5.10.210"))
        self.assertEqual(
            [x["result"] for x in screen.evidence(inventory, {}, [], [], {self.i: rec})],
            ["命中", "区间外"],
        )

    def test_public_rejection_retained(self):
        v = {"cveMetadata": {"cveId": self.i, "state": "REJECTED"}, "containers": {"cna": {}}}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(self.i + ".json", json.dumps(v))
        old = {self.i: {"state": "PUBLISHED"}}
        with zipfile.ZipFile(buf) as z:
            cvelist.apply_archive(z, old, set())
        self.assertEqual(old[self.i]["state"], "REJECTED")

    def test_checksum(self):
        with self.assertRaises(ValueError):
            cvelist.verify({"digest": "sha256:a"}, "b")

    def test_day_rollover_applies_previous_final_then_hourly(self):
        def make_pack(i, label):
            buf = io.BytesIO()
            obj = {"cveMetadata": {"cveId": i, "state": "PUBLISHED"}, "containers": {"cna": {}}}
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(i + ".json", json.dumps(obj))
            raw = buf.getvalue()
            asset = {
                "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
                "name": label + "_delta_CVEs_test.zip",
                "browser_download_url": label,
            }
            return {"assets": [asset]}, Mock(content=raw)

        second = "CVE-2026-10002"
        end, old = make_pack(self.i, "previous")
        hourly, current = make_pack(second, "latest")
        hourly["tag_name"] = "cve_2026-12-28_0100Z"
        idx = self.folder / "test.json"
        collect.dump(
            idx,
            {
                "schema": cvelist.signature(),
                "day": "2026-12-27",
                "tag": "cve_2026-12-27_2300Z",
                "items": {},
            },
        )
        with (
            patch.object(cvelist, "INDEX", idx),
            patch.object(cvelist, "metadata", return_value=hourly),
            patch.object(
                cvelist, "get", side_effect=[Mock(json=Mock(return_value=end)), old, current]
            ) as get,
        ):
            result, meta = cvelist.update(False, {self.i, second})
            self.assertEqual(set(result), {self.i, second})
            self.assertEqual(meta["tag"], hourly["tag_name"])
            self.assertIn("cve_2026-12-27_at_end_of_day", get.call_args_list[0].args[0])
            self.assertEqual(cvelist.update(False, set()), (result, meta))
            self.assertEqual(get.call_count, 3)
            self.assertEqual(collect.issues, [])

    def test_newer_rejection_uses_absolute_time(self):
        old = {self.i: {"ts": 1798502400, "state": "PUBLISHED"}}
        newer = {
            self.i: {
                "updated": "2026-12-29T00:01:00Z",
                "state": "REJECTED",
                "cna": "test",
                "reserved": "",
                "published": "",
            }
        }
        with patch.object(monitor, "states", return_value=old):
            value = monitor.resolve_states({}, {self.i}, newer, {"indexed": "2026-12-29"}, True)
            self.assertEqual(value[self.i]["state"], "REJECTED")

    def test_csv_formula(self):
        with patch.object(monitor, "OUT", self.folder):
            monitor.table("example", [{"col": " =SUM(1,1)"}], {"col": "单元格"})
            with (self.folder / "example.csv").open(encoding="utf-8-sig") as f:
                self.assertTrue(list(csv.reader(f))[1][0].startswith("'"))

    def test_cached_fallback(self):
        with (
            patch.object(collect, "CACHE", self.folder),
            patch.object(collect, "get", return_value=Mock(ok=False, status_code=404)),
        ):
            collect.dump(self.folder / "index.json", {"ts": 0, "body": "last good"})
            self.assertEqual(
                collect.fetch("index.json", ["https://example.org"], 0)["body"], "last good"
            )
            self.assertIn("旧缓存", collect.issues[0])


class Delivery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.r = {
            "id": "CVE-2026-10001",
            "group": "维护分支公告",
            "kind": "自身",
            "desc": "示例",
            "level": "中危",
            "date": "2026-12",
            "repos": ["demo"],
            "branches": ["OpenHarmony-6.0-Release"],
            "possible": [],
            "links": ["https://example.org/demo"],
        }
        collect.issues.clear()

    @patch("notify.time.sleep")
    @patch("notify.send")
    def test_first_silent_retry_and_dedup(self, send, sleep):
        def run(records):
            return notify.dispatch(records, "feishu", self.path)

        self.assertTrue(run([self.r])[1])
        self.assertFalse(send.called)
        changed = [dict(self.r, level="高危")]
        send.side_effect = ValueError("平台未确认")
        self.assertEqual(run(changed)[0], [])
        send.side_effect = None
        self.assertIn("更新", run(changed)[0][0])
        self.assertFalse(run(changed)[0])
        self.assertEqual(send.call_count, 2)
        self.assertTrue(notify.dispatch(changed, "qq", self.path)[1])
        self.assertEqual(send.call_count, 2)

    def test_degraded_sources(self):
        notify.dispatch([self.r], folder=self.path)
        revised = dict(self.r, group="历史公告")
        new = dict(self.r, id="CVE-2026-10002")
        events, _ = notify.dispatch([revised, new], folder=self.path, degraded=True)
        self.assertEqual(len(events), 1)
        self.assertIn("新增", events[0])
        self.assertIn("转为非预警", notify.dispatch([revised, new], folder=self.path)[0][0])

    def test_review_appears_locally_without_remote_send(self):
        pending = dict(self.r, group="待复核", kind="上游", branches=[], uncertain=["特殊版本"])
        with patch("notify.send") as send:
            for channel in ["local", "feishu"]:
                notify.dispatch([], channel, self.path)
                changes, _ = notify.dispatch([pending], channel, self.path)
                if channel == "local":
                    self.assertIn("新增 · 仅本地 · 待复核", changes[0])
                    self.assertIn("特殊版本", changes[0])
                else:
                    self.assertFalse(changes)
                self.assertFalse(notify.dispatch([pending], channel, self.path)[0])
            send.assert_not_called()

    def test_missing_evidence_does_not_remove_review(self):
        pending = dict(self.r, group="待复核", kind="上游", branches=[], uncertain=["说明一"])
        notify.dispatch([pending], folder=self.path)
        revised = dict(pending, uncertain=["说明二"])
        self.assertIn("说明二", notify.dispatch([revised], folder=self.path)[0][0])
        evidence = {self.r["id"]: {"repo": "demo", "url": "https://example.org/test"}}
        self.assertFalse(notify.dispatch([], folder=self.path)[0])
        self.assertFalse(notify.dispatch([], folder=self.path, outside=evidence, degraded=True)[0])
        self.assertIn("区间外", notify.dispatch([], folder=self.path, outside=evidence)[0][0])
        self.assertFalse(notify.dispatch([], folder=self.path, outside=evidence)[0])

    def test_feishu_ack_and_signature(self):
        with (
            patch.dict(
                os.environ,
                {
                    "OH_FEISHU_URL": "https://open.feishu.cn/open-apis/bot/v2/hook/test",
                    "OH_FEISHU_SECRET": "test-only",
                },
            ),
            patch("notify.time.time", return_value=1000),
            patch("notify.requests.post") as post,
        ):
            post.return_value.json.return_value = {"code": 0}
            notify.send("feishu", "OpenHarmony 本地测试")
            sent = post.call_args.kwargs["json"]
            sig = base64.b64encode(hmac.digest(b"1000\ntest-only", b"", "sha256")).decode()
            self.assertEqual(sent["sign"], sig)
            self.assertEqual(sent["msg_type"], "text")
            post.return_value.json.return_value = {"code": 19021}
            with self.assertRaises(ValueError):
                notify.send("feishu", "模拟拒收")

    def test_qq_local_http(self):
        collected = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                collected.append(
                    (
                        self.path,
                        json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                        self.headers.get("Authorization"),
                    )
                )
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"status":"ok","retcode":0}')

        with HTTPServer(("127.0.0.1", 0), Handler) as http:
            http.timeout = 5
            worker = threading.Thread(target=http.handle_request, daemon=True)
            worker.start()
            with patch.dict(
                os.environ,
                {
                    "NO_PROXY": "127.0.0.1",
                    "no_proxy": "127.0.0.1",
                    "OH_ONEBOT_URL": f"http://127.0.0.1:{http.server_port}",
                    "OH_ONEBOT_TOKEN": "test-only",
                    "OH_QQ_GROUP": "12345",
                },
            ):
                notify.send("qq", notify.message(self.r, "预览"))
            worker.join(timeout=6)
        path, data, auth = collected[0]
        self.assertEqual(path, "/send_group_msg")
        self.assertTrue(data["auto_escape"])
        self.assertEqual(data["group_id"], 12345)
        self.assertIn(self.r["id"], data["message"])
        self.assertEqual(auth, "Bearer test-only")

    def test_qq_insecure_remote_is_rejected(self):
        with (
            patch.dict(os.environ, {"OH_ONEBOT_URL": "http://example.org"}),
            patch("notify.requests.post") as post,
        ):
            with self.assertRaises(ValueError):
                notify.send("qq", "test")
            self.assertFalse(post.called)


if __name__ == "__main__":
    unittest.main()
