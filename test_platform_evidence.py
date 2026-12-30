"""An upstream version tag alone cannot settle a platform disagreement."""

import unittest
from unittest.mock import patch

import screen


class PlatformEvidence(unittest.TestCase):
    def setUp(self):
        self.code = "CVE-2026-0001"
        self.item = {
            "repo": "third_party_python",
            "branch": "OpenHarmony-6.1-LTS",
            "name": "python",
            "version": "3.11.4",
            "multiple": False,
        }
        self.rule = (
            "python",
            "vendor:python",
            "CNA",
            {
                "exact": "*",
                "versionStartIncluding": "3.11.0",
                "versionEndExcluding": "3.11.9",
                "platforms": ["Windows"],
                "excluded": True,
            },
        )
        self.cve = {
            "own": False,
            "state": "PUBLISHED",
            "desc": "Example",
            "published": "2026-03-20",
            "score": 7.2,
            "rules": [self.rule],
        }

    def check_rows(self, labels, official=()):
        osv = [
            (
                self.code,
                self.item,
                "ADV-1",
                [self.code, "ADV-1"],
                {"_label": label, "affected": [{"versions": ["v3.11.4"]}]},
            )
            for label in labels
        ]
        cves = {self.code: self.cve}
        rows = list(screen.evidence([self.item], {}, osv, [], cves))
        result = screen.merge(official, rows, {}, {}, [], cves)[0]
        priority, _ = screen.prioritize(result, {self.item["branch"]: "主动"})
        return [r for r in rows if r["method"] == "OSV"], result, priority

    def test_conflicting_osv_label_remains_visible_for_review(self):
        rows, result, priority = self.check_rows(["3.11.4", "v3.11.4"])
        self.assertEqual([h["result"] for h in rows], ["待复核", "待复核"])
        self.assertIn("Windows", rows[1]["rule"])
        self.assertIn("v3.11.4", rows[1]["rule"])
        self.assertEqual(result["possible"], [])
        self.assertEqual(result["group"], "待复核")
        self.assertEqual(priority, "P2")
        self.assertIn("OSV", result["sources"])
        self.assertIn("CVE List", result["sources"])

    def test_mixed_platforms_or_unrelated_product_do_not_override_the_hit(self):
        for rule in [
            ("python", "vendor:python", "CNA", {"exact": "3.11.4"}),
            ("python", "vendor:python", "CNA", {"exact": "3.10.0", "platforms": ["Linux"]}),
        ]:
            self.cve["rules"] = [self.rule, rule]
            self.assertEqual(self.check_rows(["v3.11.4"])[0][0]["result"], "命中")
        self.cve["rules"] = [("other", *self.rule[1:])]
        rows, _, priority = self.check_rows(["v3.11.4"])
        self.assertEqual(rows[0]["result"], "命中")
        self.assertEqual(priority, "P1")

    def test_official_maintenance_notice_takes_precedence(self):
        notice = {
            "id": self.code,
            "month": "2026-03",
            "kind": "第三方",
            "level": "高危",
            "score": "7.2",
            "desc": "notice",
            "impact": "",
            "sa": "",
            "repo": self.item["repo"],
            "versions": self.item["branch"],
            "url": "https://example.org/bulletin",
        }
        with patch.object(screen, "BRANCHES", [self.item["branch"]]):
            _, result, priority = self.check_rows(["v3.11.4"], [notice])
        self.assertEqual(result["group"], "维护分支公告")
        self.assertEqual(priority, "P0")
