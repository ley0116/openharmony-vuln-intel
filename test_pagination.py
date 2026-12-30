"""Bounded, isolated GitCode paging. Never contact GitCode."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import gitcode_watch as watch
import sources
from collect import dump, load


class GitCodePages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.archive = Path(temp.name) / "community.json"
        self.enterContext(patch.object(watch, "ARCHIVE", self.archive))
        self.enterContext(patch.object(watch, "references", return_value=[]))
        self.enterContext(patch.object(watch, "resource", self.fetch))
        self.enterContext(patch.object(sources, "stats", {}))
        self.scope = "openharmony/third_party_curl/"
        self.start = "2023-01-01T00:00:00Z"
        self.rows = {}
        self.seen = []
        self.failed = set()

    def populate(self, kind, count):
        self.rows[kind] = [
            {"number": n, "title": "security fix", "updated_at": "2024-01-01T08:00:00+08:00"}
            for n in range(1, count + 1)
        ]

    def fetch(self, name, url, *args, outcome):
        kind = urlsplit(url).path.split("/")[-1]
        if self.scope not in url or kind not in self.rows:
            outcome.append("success")
            return []
        q = parse_qs(urlsplit(url).query)
        page = int(q["page"][0])
        self.seen.append((kind, page, "since" in q))
        if (kind, page) in self.failed:
            outcome.append("failed")
            return []
        outcome.append("success")
        return self.rows[kind][(page - 1) * 30 : page * 30]

    def run_poll(self):
        self.seen.clear()
        return watch.collect([], False, limit=0)

    def checkpoint(self, kind, legacy=False):
        key = self.scope + kind
        state = {"cursor": 0, "since": {key: self.start}, "items": {}}
        if not legacy:
            state["paging"] = {key: None}
        dump(self.archive, state)
        return key

    def test_first_and_legacy_read_second_page(self):
        self.populate("issues", 31)
        self.populate("pulls", 31)
        self.assertEqual(len(self.run_poll()), 62)
        self.checkpoint("issues", legacy=True)
        self.assertEqual(len(self.run_poll()), 62)
        self.assertIn(("issues", 2, False), self.seen)

    def test_partial_issue_window_survives_restart_and_failure(self):
        key = self.checkpoint("issues")
        self.populate("issues", 91)
        self.assertEqual(len(self.run_poll()), 90)
        state = load(self.archive)
        self.assertEqual(state["since"][key], self.start)
        through = state["paging"][key]["through"]
        self.assertEqual(state["paging"][key]["page"], 4)
        self.failed.add(("issues", 4))
        self.assertEqual(len(self.run_poll()), 90)
        self.assertEqual(load(self.archive)["since"][key], self.start)
        self.failed.clear()
        self.assertEqual(len(self.run_poll()), 91)
        self.assertEqual(self.seen, [("issues", 4, True)])
        self.assertEqual(load(self.archive)["since"][key], through)

    def test_incremental_pr_stops_at_old_timestamp(self):
        key = self.checkpoint("pulls")
        self.populate("pulls", 61)
        self.rows["pulls"][59]["updated_at"] = "2023-01-01T07:30:00+08:00"
        self.assertEqual(len(self.run_poll()), 60)
        self.assertEqual(self.seen, [("pulls", 1, False), ("pulls", 2, False)])
        self.assertNotEqual(load(self.archive)["since"][key], self.start)

    def test_failed_second_page_keeps_old_watermark(self):
        key = self.checkpoint("pulls")
        self.populate("pulls", 31)
        self.failed.add(("pulls", 2))
        self.assertEqual(len(self.run_poll()), 30)
        self.assertEqual(load(self.archive)["since"][key], self.start)
        self.failed.clear()
        self.assertEqual(len(self.run_poll()), 31)

    def test_repeated_failure_does_not_starve_the_rest_of_the_rotation(self):
        roots = [{"repo": "third_party_" + letter} for letter in "abcdefghijkl"]
        name = roots[0]["repo"]
        key = "openharmony/" + name + "/issues"
        dump(self.archive, {"cursor": 0, "since": {key: self.start}, "items": {}})
        touched = set()
        status = "failed"

        def partial(source, url, *args, outcome):
            repo = urlsplit(url).path.split("/")[-2]
            touched.add(repo)
            outcome.append(status if repo == name else "success")
            return []

        with patch.object(watch, "resource", partial):
            watch.collect(roots, False, limit=2)
            self.assertEqual(load(self.archive)["cursor"], 0)
            status = "deferred"
            watch.collect(roots, False, limit=2)
            self.assertEqual(load(self.archive)["cursor"], 0)
            status = "failed"
            for _ in range(7):
                watch.collect(roots, False, limit=2)
            self.assertFalse({r["repo"] for r in roots} - touched)
            self.assertEqual(load(self.archive)["since"][key], self.start)
            status = "success"
            for _ in range(8):
                watch.collect(roots, False, limit=2)
            self.assertNotEqual(load(self.archive)["since"][key], self.start)
