import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import notify
import scheduler
import screen
import sources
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
