"""Public monthly bulletins, using mocked transports and a temporary cache."""

import tempfile
import time
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import collect


DAY = date(2027, 1, 2)
CURRENT = collect.PRIMARY + "2027/2027-01.md"


def body(month):
    return (f"## {month[:4]}年{int(month[5:])}月安全漏洞\n"
            "| 6.1.x-LTS | tag |\n| 漏洞描述 | 受影响的版本 |\n| 示例 | OpenHarmony-6.1-LTS |")


class MonthlyBulletinCollection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(collect, "CACHE", self.root))
        self.enterContext(patch.object(collect, "observations", {}))
        self.enterContext(patch.object(collect, "issues", []))
        self.months = ["2026-11", "2026-12"]
        self.reply = 404
        self.get = self.enterContext(patch.object(collect, "get", side_effect=self.respond))
        self.folder = self.root / "security/master" / collect.INDEX

    def respond(self, url):
        if url == collect.PRIMARY + "README.md":
            data = "\n".join(f"/{m[:4]}/{m}.md" for m in self.months)
        elif url == CURRENT:
            data = self.reply
        else:
            self.assertTrue(url.startswith(collect.PRIMARY), url)
            data = body(url[-10:-3])
        if isinstance(data, Exception):
            raise data
        if isinstance(data, int):
            return Mock(ok=False, status_code=data, content=b"")
        return Mock(ok=True, status_code=200, content=data.encode())

    def read(self, offline=False):
        start = time.time()
        pages = collect.notices(offline, quick=True, as_of=DAY)
        index = collect.load(self.folder / "README.md.json")
        return pages, collect.bulletin_window(pages, index, DAY, start)

    def test_early_body_then_index_catches_up(self):
        first, info = self.read()
        self.assertEqual(set(first), set(self.months))
        self.assertEqual((info["state"], info["probe"]), ("waiting", "absent"))
        self.assertEqual(collect.observations["notices"]["absent"], 1)
        self.reply = body("2027-01")
        next_pages, info = self.read()
        self.assertEqual((info["state"], info["probe"]), ("direct", "found"))
        self.assertEqual(next_pages["2027-01"]["url"], CURRENT)
        self.assertNotIn("2027-01", collect.load(self.folder / "README.md.json")["body"])
        self.months.append("2027-01")
        self.get.reset_mock()
        last, info = self.read()
        self.assertEqual((info["state"], info["probe"]), ("available", None))
        self.assertEqual(last["2027-01"]["body"], next_pages["2027-01"]["body"])
        self.assertEqual(sum(c.args == (CURRENT,) for c in self.get.call_args_list), 1)
        self.assertFalse(collect.issues)
        self.get.reset_mock()
        self.assertEqual(self.read(offline=True)[0], last)
        self.get.assert_not_called()

    def test_invalid_or_unreachable_body_does_not_grant_waiting_or_pollute_cache(self):
        for response in (403, 429, 503, requests.Timeout(), "<html>安全|</html>", body("2026-12"),
                         "## 2027年1月安全漏洞\n| 未完成 |"):
            with self.subTest(response=response):
                self.reply = response
                pages, info = self.read()
                self.assertEqual((info["state"], info["probe"]), ("unverified", "failed"))
                self.assertTrue(collect.needs_month_warning(info))
                self.assertNotIn("2027-01", pages)
                self.assertFalse((self.folder / "2027/2027-01.md.json").exists())

    def test_late_historical_entry_is_fetched_during_fast_poll(self):
        self.read()
        self.months.insert(0, "2026-06")
        pages, _ = self.read()
        self.assertEqual(pages["2026-06"]["body"], body("2026-06"))
        self.assertFalse(collect.issues)
        self.get.reset_mock()
        self.read()
        self.assertFalse(any("2026-06" in c.args[0] for c in self.get.call_args_list))
        path = self.folder / "2026/2026-06.md.json"
        path.write_bytes(b"{")
        repaired, _ = self.read()
        self.assertEqual(collect.load(path), repaired["2026-06"])
        self.assertEqual(repaired["2026-06"]["body"], body("2026-06"))
        self.assertTrue(any("本地缓存损坏" in message for message in collect.issues))

    def test_unlisted_body_disappears_without_erasing_previous_evidence(self):
        self.reply = body("2027-01")
        original, _ = self.read()
        self.reply = 404
        later, info = self.read()
        self.assertEqual(info["state"], "unverified")
        self.assertEqual(original["2027-01"], later["2027-01"])
        self.assertTrue(collect.issues)

    def test_invalid_months_are_not_requested(self):
        self.assertEqual(collect.disclosure_months("/2026-00.md /2026-13.md /2026-12.md"), {"2026-12"})
