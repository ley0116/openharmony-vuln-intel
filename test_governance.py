"""Decision boundaries for the local evidence store. No network or group access."""

import json
import sqlite3
import unittest
from contextlib import closing
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import governance
import insight
import ledger
import operations
import sbom
import storage
from feeds import compact
from screen import official

BRANCH = "OpenHarmony-5.1.0-Release"
POLICY = {
    "lifecycle": {"body": "| OpenHarmony 5.1 Release |认证截至2026/12/30 |"},
    "notes": {"body": "OpenHarmony v5.1.0 Release (2025-04-30)"},
}
PAGES = {"2026-12": {"body": "_发布于2026.12.01_\n| 5.1.0.x | https://example.org/p |"}}


def branch(doc="", pages=None, policy=None):
    return governance.assess(
        pages or PAGES,
        POLICY if policy is None else policy,
        date(2026, 12, 31),
        [{"body": doc, "url": "https://example.org/release"}],
        [BRANCH],
    )[0]


class BranchPolicy(unittest.TestCase):
    def test_certification_is_not_eol(self):
        row = branch()
        self.assertEqual(
            (row["active_end"], row["default_end"], row["certification"]),
            ("2026-04-30", "2027-04-30", "2026-12-30"),
        )
        self.assertEqual(row["stage"], "被动")
        self.assertEqual(row["bulletin_date"], "2026-12-01")
        self.assertTrue(row["maintained"])
        self.assertEqual(row["official_end"], "")

    def test_signed_stop_overrides_tag(self):
        row = branch("OpenHarmony 5.1.0-Release分支从6月30日起停止维护。Release SIG<br/>2026年7月7日")
        self.assertFalse(row["tracked"])
        self.assertEqual(row["stage"], "已停维")
        self.assertEqual(row["official_end"], "2026-06-30")

    def test_release_family_not_other_versions(self):
        text = "OpenHarmony 5.0.x-Release分支从6月30日起停止维护。Release SIG<br/>2026年7月7日"
        self.assertTrue(branch(text)["tracked"])
        event = next(governance.adjustments([{"body": text, "url": "a"}], date(2026, 8, 1)))
        self.assertTrue(governance.applies("OpenHarmony-5.0.3-Release", event))
        self.assertFalse(governance.applies("OpenHarmony-5.0.3-LTS", event))

    def test_unknown_and_extension(self):
        before = branch()
        missing = branch(pages={"2026-12": {"body": "无法取得补丁表"}})
        self.assertFalse(missing["maintained"])
        self.assertEqual(missing["stage"], "待确认")
        self.assertEqual(branch(policy={})["stage"], "待确认")
        self.assertEqual(governance.transitions([before], [missing])[0]["after"], "待确认")
        self.assertEqual(governance.transitions([before], [before]), [])
        text = "OpenHarmony-5.1.0-Release分支维护期延长至2027年8月1日。Release SIG<br/>2026年12月15日"
        self.assertEqual(branch(text)["official_end"], "2027-08-01")
        self.assertEqual(branch(text.replace("2026年12月15日", "2027年12月15日"))["official_end"], "")

    def test_new_release_and_no_unsourced_status(self):
        rows = governance.assess(
            PAGES,
            dict(
                POLICY,
                notes={"body": POLICY["notes"]["body"] + "\nOpenHarmony v8.0 Release (2026-12-21)"},
            ),
            date(2026, 12, 31),
            [],
        )
        self.assertTrue(any(x["version"] == "8.0" and not x["tracked"] for x in rows))
        self.assertEqual(governance.transitions([], rows)[0]["before"], "未登记")


class Provenance(unittest.TestCase):
    def setUp(self):
        self.rows = official(
            {
                "2026-05": {
                    "body": "| CVE | CVSS 3.1得分 | 严重程度 | 受影响的版本 |\n"
                    "| CVE-2026-12345 | 6.8 | 中危 | OpenHarmony-5.1.0-Release |"
                }
            }
        )
        self.key = self.rows[0]["id"]
        self.t = {"id": self.key, "level": "未评级", "score": ""}

    def test_alternatives_conflict_and_unknown_version(self):
        insight.ratings([self.t], self.rows, {self.key: {"score": 9.1}}, {self.key: {"score": 6.8}})
        self.assertEqual(self.t["cvss"], "3.1")
        self.assertEqual(self.t["score_source"], "OpenHarmony 公告")
        self.assertTrue(self.t["rating_conflict"])
        self.assertEqual(sum(r["selected"] for r in self.t["ratings"]), 1)
        self.assertEqual(self.t["ratings"][1]["version"], "")

    def test_no_numeric_value_falls_back_without_faking_version(self):
        self.rows[0].update(level="未评级", score="尚未提供", raw_level="无")
        insight.ratings([self.t], self.rows, {self.key: {"score": 7.8}}, {})
        self.assertEqual(
            (self.t["score"], self.t["level"], self.t["score_source"], self.t["cvss"]),
            (7.8, "高危", "CVE List", ""),
        )
        self.assertFalse(self.t["rating_conflict"])

    def test_raw_nvd_issuer_and_versions(self):
        v = compact(
            {
                "metrics": {
                    "cvssMetricV40": [{"cvssData": {"baseScore": 9.1}}],
                    "cvssMetricV31": [{"source": "CNA", "cvssData": {"baseScore": 6.8}}],
                }
            }
        )
        self.assertEqual(v["score"], 6.8)
        self.assertEqual(v["ratings"][0]["publisher"], "CNA")
        self.assertEqual([i["version"] for i in v["ratings"]], ["3.1", "4.0"])

    def test_separate_chromium_only_and_pending(self):
        self.assertEqual(insight.describe({"group": "上游初筛", "chromium_only": False}), "普通组件")
        self.assertEqual(
            insight.describe({"group": "上游初筛", "chromium_only": True}), "Chromium 专项"
        )
        self.assertEqual(insight.describe({"group": "待复核", "chromium_only": True}), "待复核")
        self.assertEqual(
            insight.months_between("2025-11", "2026-01"), ["2025-11", "2025-12", "2026-01"]
        )

    def test_card_counts_declarations_and_matches_generated_manifest(self):
        item = dict(repo="sample", name="one", branch=BRANCH, multiple=True,
                    channel="未映射", version="")
        with TemporaryDirectory() as tmp, patch.object(sbom, "osv_pkg", return_value=None):
            rows = [item, dict(item, name="two", channel="OSV", version="1")]
            card = sbom.export(Path(tmp), [BRANCH], rows)[BRANCH]
            manifest = json.loads((Path(tmp) / "sbom" / (BRANCH + ".cdx.json")).read_bytes())
            self.assertEqual(card["timestamp"], manifest["metadata"]["timestamp"])
            self.assertEqual(card["version"], "1.6")
            self.assertEqual((card["entries"], card["mapped"], card["unmapped"], card["missing"]),
                             (2, 1, 1, 1))

    def test_sbom_scope(self):
        meta = sbom.document(BRANCH, [])["metadata"]
        self.assertIn("timestamp", meta)
        self.assertIn("源码声明", str(meta["properties"]))


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.original = self.home / "data.db"
        self.db = self.enterContext(closing(storage.connect(self.original)))
        self.row = {
            "id": "SA-TEST",
            "group": "维护分支公告",
            "priority": "P0",
            "branches": [BRANCH],
            "repos": ["sample"],
            "possible": [],
            "score": "5.1",
        }
        self.s = {
            "mode": "full",
            "history": {},
            "references": {},
            "sources": {},
            "warnings": [],
            "lifecycle": [branch()],
            "checks": {},
        }
        self.review = dict(
            id="SA-TEST",
            branch=BRANCH,
            repo="sample",
            version="1.0",
            decision="待确认",
            author="private reviewer",
            reason="private detail",
            backport="待确认",
            adopted="待确认",
            environment="待确认",
            configuration="待确认",
            official="待确认",
            reference="待确认",
        )

    def build(self, items):
        return ledger.archive(
            self.db, items, self.s, [("公告", "https://example.org", "2026-12", "v1")]
        )

    def test_repeated_missing_and_returning(self):
        self.assertTrue(self.build([self.row])["initial"])
        self.assertEqual(self.build([dict(reversed(list(self.row.items())))])["changed"], 0)
        self.assertEqual(self.build([])["absent"], 1)
        self.assertEqual(self.build([self.row])["added"], 1)
        self.assertEqual(self.build([dict(self.row, score=9.0)])["changed"], 1)
        a = operations.snapshot(self.db)["counts"]
        self.assertEqual((a["revisions"], a["publications"], a["delivery_logs"]), (4, 1, 0))

    def test_human_review_separation_and_staleness(self):
        self.s["inventory_digest"] = storage.observe(
            self.db, [], [dict(branch=BRANCH, repo="sample", version="1.0")], 1, 1
        )
        self.build([self.row])
        ledger.assess(self.db, self.review)
        self.assertNotIn("private", json.dumps(operations.timeline(self.db, "SA-TEST")))
        with self.assertRaises(ValueError):
            ledger.assess(self.db, dict(self.review, decision="已修复"))
        with self.assertRaises(ValueError):
            ledger.assess(self.db, dict(self.review, branch="other"))
        self.build([dict(self.row, score="6.0")])
        self.assertIn("证据已变化", str(ledger.public_decisions(self.db)))

    def test_backup_is_consistent_and_cannot_overwrite(self):
        self.build([self.row])
        target = self.home / "new.db"
        self.assertEqual(operations.backup(self.original, target)["integrity"], "ok")
        with closing(operations.read_only(target)) as saved:
            self.assertEqual(operations.snapshot(saved), operations.snapshot(self.db))
            with self.assertRaises(sqlite3.OperationalError):
                saved.execute("DELETE FROM builds")
        with self.assertRaises(FileExistsError):
            operations.backup(self.original, target)

    def test_seed_failure_does_not_install_partial_database(self):
        path = self.home / "seed.db"
        with patch.object(storage, "DB", path):
            with self.assertRaises(ValueError):
                ledger.initialize(storage, [], [], [], dict(self.s, checks={"命中": 1}), [])
            self.assertFalse(path.exists())
            ledger.initialize(storage, [], [], [], self.s, [])
            with self.assertRaises(ValueError):
                ledger.initialize(storage, [], [], [], self.s, [])
            with closing(operations.read_only(path)) as db:
                self.assertEqual(operations.snapshot(db)["counts"]["delivery_logs"], 0)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM channels").fetchone()[0], 0)

    def test_sbom_export_removes_stale_branch_files(self):
        old_branch = "OpenHarmony-6.0-Release"
        sbom.export(self.home, [BRANCH, old_branch], [])
        self.assertEqual(
            {p.name for p in (self.home / "sbom").glob("*.cdx.json")},
            {f"{BRANCH}.cdx.json", f"{old_branch}.cdx.json"},
        )
        sbom.export(self.home, [BRANCH], [])
        self.assertEqual(
            {p.name for p in (self.home / "sbom").glob("*.cdx.json")},
            {f"{BRANCH}.cdx.json"},
        )
