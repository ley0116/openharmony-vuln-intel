"""Offline contract tests for public provenance, fallback and review tooling."""

import io
import json
import unittest
from contextlib import closing
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import requests

import advisory_feeds
import collect
import governance
import insight
import ledger
import operations
import sources
import storage


class Ratings(unittest.TestCase):
    def setUp(self):
        self.row = dict(id="CVE-2026-10000")
        self.key = self.row["id"]
        self.osv = {"database_specific": {"severity": "HIGH"}}
        self.package = (self.key, {}, "RUSTSEC-TEST", [self.key, "GHSA-test"], self.osv)
        self.event = dict(
            source="GHSA",
            id="GHSA-test",
            severity="moderate",
            url="https://github.com/advisories/GHSA-test",
        )
        self.curl = dict(id="CURL-" + self.key, database_specific={"severity": "LOW"})

    def test_vector_only_has_no_inferred_score_or_level(self):
        for version in ("3.0", "3.1", "4.0"):
            vector = "CVSS:" + version + "/AV:N"
            self.osv.clear()
            self.osv["severity"] = [{"type": "CVSS_V3", "score": vector}]
            insight.ratings([self.row], [], {}, {}, [self.package] * 2)
            self.assertEqual(len(self.row["ratings"]), 1)
            item = self.row["ratings"][0]
            self.assertEqual(
                (item["vector"], item["version"], item["score"], item["level"]),
                (vector, version, "", "未评级"),
            )
            self.assertFalse(item["selected"])

    def test_placeholder_falls_back_to_osv_then_cna_wins(self):
        official = [
            dict(id=self.key, score="-", level="未评级", month="2026-12", url="https://example.org")
        ]
        for cves, selected in (({}, "OSV"), ({self.key: {"score": 5.6}}, "CVE List")):
            insight.ratings([self.row], official, cves, {}, [self.package])
            self.assertEqual(self.row["score_source"], selected)
            self.assertEqual(self.row["ratings"][-1]["raw_level"], "HIGH")
            self.assertEqual(self.row["ratings"][-1]["score"], "")
            self.assertEqual(sum(r["selected"] for r in self.row["ratings"]), 1)

    def test_official_ghsa_metric(self):
        event = advisory_feeds.event(
            "GHSA",
            "GHSA-test",
            "sample",
            self.event["url"],
            other=[self.key],
            severity="HIGH",
            cvss={"score": 7.4, "vector_string": "CVSS:3.1/AV:N"},
        )
        insight.ratings([self.row], [], {}, {}, [], [event])
        self.assertEqual((self.row["score"], self.row["cvss"]), (7.4, "3.1"))

    def test_linked_ghsa_and_curl_conflict(self):
        insight.ratings([self.row], [], {}, {}, [self.package], [self.event], [self.curl])
        self.assertEqual([r["source"] for r in self.row["ratings"]], ["OSV", "GHSA", "curl"])
        self.assertTrue(self.row["rating_conflict"])
        self.assertEqual((self.row["level"], self.row["score"]), ("高危", ""))
        insight.ratings([self.row], [], {}, {}, [], [dict(self.event, id=self.key)], [self.curl])
        self.assertEqual((self.row["score_source"], self.row["level"]), ("GHSA", "中危"))
        insight.ratings([self.row], [], {}, {}, [], [self.event], [self.curl])
        self.assertEqual((self.row["score_source"], self.row["level"]), ("curl", "低危"))


class ReleaseSources(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.multiple(sources, CACHE=root, stats={}, cooldown={}, last_request={}))
        self.enterContext(patch.object(governance, "issues", []))
        self.enterContext(patch.object(sources.time, "sleep"))
        self.get = self.enterContext(patch.object(sources, "get"))
        self.directory = Mock(status_code=200)
        self.directory.json.return_value = [
            {"type": "file", "name": name}
            for name in (
                "OpenHarmony生命周期发布公告.md",
                "OpenHarmony 5.1&6.0-Release分支停止维护公告.md",
            )
        ]
        self.body = Mock(
            status_code=200,
            content="OpenHarmony 5.1&6.0-Release两个分支从即日起停止维护。Release SIG<br/>2026年11月24日".encode(),
        )

    def test_primary_and_effective_issuance(self):
        self.get.side_effect = [self.directory, self.body]
        docs, meta = governance.fetch_notices(False)
        self.assertEqual(self.get.call_args_list[0].args[0], governance.DIRECTORY)
        self.assertEqual(meta["read"], 1)
        self.assertTrue(docs[0]["url"].startswith(governance.RELEASE))
        self.assertFalse(list(governance.adjustments(docs, date(2026, 11, 23))))
        events = list(governance.adjustments(docs, date(2026, 11, 24)))
        self.assertEqual([r["version"] for r in events], ["5.1", "6.0"])
        self.assertTrue(governance.applies("OpenHarmony-5.1.0-Release", events[0]))
        self.assertFalse(governance.applies("OpenHarmony-5.1.1-Release", events[0]))
        self.assertFalse(governance.applies("OpenHarmony-6.0-LTS", events[1]))

    def test_directory_and_body_fallback(self):
        self.get.side_effect = [requests.Timeout(), self.directory, requests.Timeout(), self.body]
        docs, meta = governance.fetch_notices(False)
        self.assertEqual(meta["url"], governance.MIRROR)
        self.assertTrue(docs[0]["url"].startswith(governance.RAW_MIRROR))
        self.assertFalse(governance.issues)

    def test_stale_cache_survives_dual_failure(self):
        self.get.side_effect = [self.directory, self.body]
        with patch.object(sources.time, "time", return_value=100000):
            before, _ = governance.fetch_notices(False)
        self.get.side_effect = requests.Timeout()
        after, _ = governance.fetch_notices(False)
        self.assertEqual(before, after)
        self.assertIn("双源不可用，沿用旧缓存", str(governance.issues))

    def test_old_seed_without_roadmap_and_new_archive(self):
        with (
            patch.object(collect, "CACHE", sources.CACHE),
            patch.object(collect, "raw", return_value={}) as raw,
        ):
            self.assertEqual(collect.public_policy(True)["roadmap"], {})
            self.assertEqual(raw.call_count, 3)
            doc = dict(url="https://example.org/plan", ts=1797000000, body="OpenHarmony |")
            raw.return_value = doc
            policy = collect.public_policy(False)
            self.assertIn("roadmap", policy)
            self.assertIn(doc["url"], [row[1] for row in ledger.publications({}, policy, [])])


class ReviewTools(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.home / "data.db"
        self.db = self.enterContext(closing(storage.connect(self.path)))
        self.enterContext(patch.object(storage, "DB", self.path))
        self.row = dict(
            id="SAMPLE", group="上游初筛", branches=[], possible=["A", "B"], repos=["x", "y"]
        )
        self.stats = dict(mode="full", history={}, references={}, sources={}, warnings=[], lifecycle=[])
        ledger.archive(self.db, [self.row], self.stats)
        with self.db:
            for b, r in (("A", "x"), ("B", "y")):
                self.db.execute(
                    "INSERT INTO evidence (id,branch,repo,result,version,url) VALUES ('SAMPLE',?,?,'命中','1.7','https://example.org')",
                    (b, r),
                )

    def test_valid_prefill_and_reject_unrelated_pair(self):
        draft = operations.template(self.db, "SAMPLE", repo="y")
        self.assertEqual(len(draft), 13)
        self.assertEqual(
            (draft["version"], draft["reference"], draft["branch"]), ("1.7", "https://example.org", "B")
        )
        with self.assertRaises(ValueError):
            operations.template(self.db, "unknown")
        with self.assertRaises(ValueError):
            operations.template(self.db, "SAMPLE", "A", "y")

    def test_no_overwrite(self):
        path = self.home / "review.json"
        with patch("sys.argv", ["operations.py", "template", "SAMPLE", "-o", str(path)]):
            operations.main()
            self.assertEqual(json.loads(path.read_text(encoding="utf8"))["decision"], "待确认")
            path.write_bytes(b"keep")
            with patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                operations.main()
            self.assertEqual(path.read_bytes(), b"keep")

    def test_stale_only_and_latest_review(self):
        item = operations.template(self.db, "SAMPLE")
        for _ in range(2):
            ledger.assess(self.db, dict(item, author="private"))
        same = ledger.archive(self.db, [dict(self.row, assessments=["redacted"])], self.stats)
        self.assertEqual(same["changed"], 0)
        self.assertEqual(operations.reviews(self.db, True)["items"], [])
        ledger.archive(self.db, [dict(self.row, score="3.0")], self.stats)
        ledger.assess(self.db, operations.template(self.db, "SAMPLE", "B"))
        result = operations.reviews(self.db, True)
        self.assertEqual((result["total"], result["returned"], result["stale"]), (2, 1, 1))
        self.assertEqual(result["items"][0]["status"], "证据已变化，需复核")
        self.assertNotIn("private", str(result))
