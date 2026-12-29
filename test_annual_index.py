import hashlib
import json
import lzma
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import feeds


def pack(items, count=None):
    header = {"cve_count": len(items) if count is None else count, "cve_items": items}
    return lzma.compress(json.dumps(header, indent=2).encode())


class AnnualFeed(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(feeds, "CACHE", root))
        self.enterContext(patch.object(feeds, "get", side_effect=AssertionError("unexpected network")))
        self.fetch = self.enterContext(patch.object(feeds, "fetch"))
        self.enterContext(patch("builtins.print"))
        self.warn = self.enterContext(patch.object(feeds, "issues", []))
        self.index = root / "nvd" / "2015.json"
        self.path = self.index.with_name("CVE-2015.json.xz")
        self.old = {"CVE-2015-0001": {"desc": "previous"}}
        feeds.dump(
            self.index, {"items": self.old, "count": 1, "key": "old", "url": "test", "stamp": "2015"}
        )
        self.asset = {
            "name": self.path.name,
            "updated_at": "2015",
            "browser_download_url": "https://example.org/test",
        }
        self.saved = self.index.read_bytes()

    def listing(self, **extra):
        self.fetch.return_value = {"body": json.dumps({"assets": [dict(self.asset, **extra)]})}

    def test_single_record_and_split_record(self):
        for items in [
            [{"id": "CVE-2015-0002"}],
            [{"id": "CVE-2015-0002", "summary": "a" * (2**20 + 12)}, {"id": "CVE-2015-0003"}],
        ]:
            self.path.write_bytes(pack(items))
            self.assertEqual(list(feeds.records(self.path)), items)

    def test_missing_release_or_digest_does_not_drop_previous_year(self):
        for body in ({}, {"body": "{"}, {"body": '{"assets":null}'}, {"body": '{"assets":[null]}'}):
            self.fetch.return_value = body
            self.assertEqual(feeds.nvd(set(), True)[0], self.old)
        for fields in ({}, {"digest": None}, {"digest": "bad"}):
            self.listing(**fields)
            self.assertEqual(feeds.nvd(set(), True)[0], self.old)
        self.assertEqual(self.index.read_bytes(), self.saved)
        self.assertTrue(self.warn)

    def test_incomplete_or_invalid_year_is_not_published(self):
        for body in (
            pack([]),
            lzma.compress(lzma.decompress(pack([{"id": "CVE-2015-0002"}]))[:-1]),
            pack([{"id": "CVE-2015-0002"}], 2),
            pack([{"id": "not-a-cve"}]),
            pack([{"id": "CVE-2015-0002", "descriptions": None}]),
            pack([{"id": "CVE-2015-0002"}])[:-9],
        ):
            self.path.write_bytes(body)
            self.listing(digest="sha256:" + hashlib.sha256(body).hexdigest())
            self.assertEqual(feeds.nvd(set(), True)[0], self.old)
            self.assertEqual(self.index.read_bytes(), self.saved)
        self.assertGreaterEqual(len(self.warn), 5)

    def test_rebuilds_a_corrupt_index_with_a_verified_archive(self):
        self.index.write_text("{")
        key = "CVE-2015-0002"
        body = pack([{"id": key}])
        self.path.write_bytes(body)
        self.listing(digest="sha256:" + hashlib.sha256(body).hexdigest())
        self.assertEqual(set(feeds.nvd({key}, True)[0]), {key})
        self.assertEqual(set(feeds.load(self.index)["items"]), {key})
