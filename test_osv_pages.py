import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import supplement


def page(*results):
    response = Mock()
    response.json.return_value = {"results": list(results)}
    return response


class OsvPages(unittest.TestCase):
    def setUp(self):
        self.cache = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(supplement, "CACHE", self.cache))
        self.warnings = self.enterContext(patch.object(supplement, "issues", []))
        self.enterContext(patch.object(supplement, "requested", lambda p: [("PyPI", p, "1.0")]))
        self.enterContext(patch.object(supplement, "fetch", return_value={}))
        self.enterContext(patch.object(supplement.time, "sleep"))
        self.post = self.enterContext(patch.object(supplement.requests, "post"))

    def test_repeated_cursor_retries_and_preserves_cache(self):
        self.post.return_value = page({"vulns": [{"id": "TEST-123"}]})
        expected = supplement.osv(["a"], False)
        cache = next(self.cache.rglob("*.json"))
        cache.write_text(json.dumps(dict(json.loads(cache.read_bytes()), ts=0)))
        old = cache.read_bytes()
        self.post.reset_mock()
        self.post.side_effect = [page({"next_page_token": k}) for k in ["a", "b", "a"] * 3]
        self.assertEqual(supplement.osv(["a"], False), expected)
        self.assertEqual(self.post.call_count, 9)
        self.assertIn("OSV 批量查询失败", self.warnings)
        self.assertEqual(cache.read_bytes(), old)

    def test_cursors_are_per_query_and_results_stay_aligned(self):
        more = {"next_page_token": "same"}
        self.post.side_effect = [page(more, {}, more), page({}, {"vulns": [{"id": "TEST-123"}]})]
        rows, count = supplement.osv(["c", "b", "a"], False)
        self.assertEqual(count, 3)
        self.assertEqual([(r[0], r[1]) for r in rows], [("TEST-123", "c")])
        self.assertEqual(supplement.osv(["a", "b", "c"], True), (rows, count))
        self.assertEqual(self.post.call_count, 2)
        self.assertFalse(self.warnings)

    def test_invalid_page_does_not_poison_cache(self):
        for bad in (None, {"vulns": [{}]}, {"vulns": None}, {"next_page_token": [1]}):
            with self.subTest(bad=bad):
                self.post.return_value = page(bad)
                self.assertEqual(supplement.osv(["a"], False), ([], 0))
                self.assertFalse(list(self.cache.rglob("*.json")))

    def test_incomplete_cache_cannot_silently_drop_a_query(self):
        self.post.return_value = page({}, {})
        self.assertEqual(supplement.osv(["a", "b"], False), ([], 2))
        cache = next(self.cache.rglob("*.json"))
        for broken in ("{", '{"results":[[]]}', '{"results":[[],[{}]]}'):
            cache.write_text(broken)
            self.assertEqual(supplement.osv(["a", "b"], True), ([], 0))
        self.assertIn("OSV 批量缓存不完整，已忽略", self.warnings)
        self.assertEqual(self.post.call_count, 1)
