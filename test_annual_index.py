import hashlib
import json
import lzma
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest.mock import Mock, patch

import requests

import collect
import feeds
import verify


def pack(items, count=None):
    header = {"cve_count": len(items) if count is None else count, "cve_items": items}
    return lzma.compress(json.dumps(header, indent=2).encode())


class AnnualFeed(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(feeds, "CACHE", root))
        self.enterContext(patch.object(feeds, "OUT", root / "output"))
        self.enterContext(
            patch.object(feeds, "get", side_effect=AssertionError("unexpected network"))
        )
        self.fetch = self.enterContext(patch.object(feeds, "fetch"))
        self.enterContext(patch("builtins.print"))
        self.warn = self.enterContext(patch.object(feeds, "issues", []))
        self.index = root / "nvd" / "2015.json"
        self.path = self.index.with_name("CVE-2015.json.xz")
        self.old = {"CVE-2015-0001": {"desc": "previous"}}
        feeds.dump(
            self.index,
            {
                "items": self.old,
                "count": 1,
                "key": "old",
                "url": "https://example.org/test",
                "stamp": "2015",
            },
        )
        self.asset = {
            "name": self.path.name,
            "updated_at": "2015",
            "browser_download_url": "https://example.org/test",
        }
        self.saved = self.index.read_bytes()
        feeds.dump(
            feeds.OUT / "summary.json",
            {
                "as_of": "2015-12-15",
                "feeds": {"2015": {"url": "https://example.org/test", "stamp": "2015", "count": 1}},
            },
        )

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


class OfflineSnapshot(unittest.TestCase):
    """Exercise the real outer fetch cache, release body and yearly indexes."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for module in (collect, feeds):
            self.enterContext(patch.object(module, "CACHE", root / "cache"))
            self.enterContext(patch.object(module, "OUT", root / "output"))
            self.enterContext(patch.object(module, "get", side_effect=AssertionError("network")))
        self.warnings = []
        self.enterContext(patch.object(feeds, "issues", self.warnings))
        self.enterContext(patch.object(collect, "issues", self.warnings))
        self.path = feeds.CACHE / "nvd"
        self.enterContext(patch.object(verify, "CACHE", feeds.CACHE))
        self.release = self.path / "release.json"
        self.tag = "v2016.12.30-010000"
        self.assets = []
        self.saved = {}
        for year in (2015, 2016, 2017):
            name = f"CVE-{year}.json.xz"
            tag = self.tag if year != 2017 else "v2017.01.01-010000"
            url = f"https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/{tag}/{name}"
            meta = {"url": url, "stamp": f"{tag[1:5]}-12-30T01:05:00Z", "count": 1}
            digest = "sha256:" + "a" * 64
            key = digest + hashlib.sha256(b"v4" + feeds.MAP.read_bytes()).hexdigest()
            items = {f"CVE-{year}-0001": {"desc": str(year)}}
            feeds.dump(self.path / f"{year}.json", dict(meta, key=key, items=items))
            if year <= 2016:
                self.saved[str(year)] = meta
                self.assets.append(
                    {
                        "name": name,
                        "browser_download_url": url,
                        "updated_at": meta["stamp"],
                        "digest": digest,
                    }
                )
        feeds.dump(feeds.OUT / "summary.json", {"as_of": "2016-12-31", "feeds": self.saved})
        self.write_release(self.assets[:1])

    def write_release(self, assets):
        body = json.dumps({"tag_name": self.tag, "assets": assets})
        feeds.dump(self.release, {"body": body, "url": feeds.API, "ts": 1})

    def check_snapshot(self):
        before = {p: p.read_bytes() for p in self.path.glob("*.json")}
        records, versions = feeds.nvd(set(), True)
        self.assertEqual(set(records), {"CVE-2015-0001", "CVE-2016-0001"})
        self.assertEqual(versions, self.saved)
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_nonempty_listing_without_last_year(self):
        self.check_snapshot()
        self.assertTrue(any("2016" in w and "沿用" in w for w in self.warnings))

    def test_summary_missing_last_year_recovers_from_matching_release(self):
        self.write_release(self.assets)
        partial = {"as_of": "2016-12-31", "feeds": {"2015": self.saved["2015"]}}
        feeds.dump(feeds.OUT / "summary.json", partial)
        self.check_snapshot()
        self.assertTrue(any("摘要" in w and "2016" in w for w in self.warnings))
        with self.assertRaisesRegex(AssertionError, "2016"):
            verify.check_nvd_years(partial)
        verify.check_nvd_years(dict(partial, feeds=self.saved))

    def test_unconfirmed_tail_does_not_overwrite_snapshot(self):
        partial = {"as_of": "2016-12-31", "feeds": {"2015": self.saved["2015"]}}
        feeds.dump(feeds.OUT / "summary.json", partial)
        path = self.path / "2016.json"
        original = feeds.load(path)
        self.write_release(self.assets)
        for changes in ({"stamp": "2017"}, {"url": "https://example.org/wrong"}, {"key": "other"}):
            with self.subTest(changes=changes):
                feeds.dump(path, dict(original, **changes))
                before = path.read_bytes()
                with self.assertRaisesRegex(RuntimeError, "不完整"):
                    feeds.nvd(set(), True)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(feeds.load(feeds.OUT / "summary.json"), partial)
        feeds.dump(path, original)
        self.release.write_text("{")
        with self.assertRaisesRegex(RuntimeError, "不完整"):
            feeds.nvd(set(), True)

    def test_conflicting_release_or_asset_cannot_extend_cutoff(self):
        partial = {"as_of": "2016-12-31", "feeds": {"2015": self.saved["2015"]}}
        feeds.dump(feeds.OUT / "summary.json", partial)
        self.write_release([*self.assets, {"name": "CVE-2017.json.xz"}])
        with self.assertRaisesRegex(RuntimeError, "不完整"):
            feeds.nvd(set(), True)
        self.write_release([*self.assets, self.assets[-1]])
        with self.assertRaisesRegex(RuntimeError, "重复年度包"):
            feeds.nvd(set(), True)
        foreign = dict(self.assets[0], browser_download_url="https://example.org/foreign")
        self.write_release([foreign, self.assets[1]])
        with self.assertRaisesRegex(RuntimeError, "来源与清单冲突"):
            feeds.nvd(set(), True)
        self.tag = "v2017.01.01-010000"
        self.write_release(self.assets)
        with self.assertRaisesRegex(RuntimeError, "不完整"):
            feeds.nvd(set(), True)

    def test_online_repairs_truncated_file_once_then_hits_cache(self):
        self.release.write_text("{")
        body = json.dumps({"tag_name": self.tag, "assets": self.assets}).encode()
        response = Mock(ok=True, status_code=200, content=body)
        with (
            patch.object(collect, "get", return_value=response) as get,
            patch.object(feeds, "date", self.clock()),
        ):
            self.assertEqual(feeds.nvd(set(), False)[1], self.saved)
            get.assert_called_once_with(feeds.API)
            self.assertEqual(feeds.load(self.release)["body"], body.decode())
            self.warnings.clear()
            self.assertEqual(feeds.nvd(set(), False)[1], self.saved)
            self.assertEqual(self.warnings, [])
            get.assert_called_once()

    def test_online_failure_does_not_publish_an_unconfirmed_partial_snapshot(self):
        saved = {"as_of": "2016-12-31", "feeds": {"2015": self.saved["2015"]}}
        feeds.dump(feeds.OUT / "summary.json", saved)
        self.release.write_text("{")
        with (
            patch.object(collect, "get", side_effect=requests.Timeout()) as get,
            patch.object(feeds, "date", self.clock()),
            self.assertRaisesRegex(RuntimeError, "不完整"),
        ):
            feeds.nvd(set(), False)
        get.assert_called_once_with(feeds.API)
        self.assertEqual(feeds.load(feeds.OUT / "summary.json"), saved)
        self.assertEqual(self.release.read_text(), "{")

    def clock(self):
        clock = Mock(wraps=date)
        clock.today.return_value = date(2016, 12, 31)
        return clock

    def online_download(self, outcomes):
        self.write_release(self.assets)
        response = Mock(ok=True, status_code=200, content=feeds.load(self.release)["body"].encode())
        self.enterContext(patch.object(feeds, "date", self.clock()))
        self.enterContext(patch.object(collect, "get", return_value=response))
        self.enterContext(patch.object(feeds.time, "sleep"))
        return self.enterContext(patch.object(feeds, "get", side_effect=outcomes))

    def test_online_timeout_protects_existing_year_and_next_run_can_rebuild(self):
        index = self.path / "2016.json"
        index.write_text("{", encoding="utf-8")
        summary = feeds.OUT / "summary.json"
        before = summary.read_bytes()
        code = "CVE-2016-0001"
        body = pack([{"id": code}])
        self.assets[-1]["digest"] = "sha256:" + hashlib.sha256(body).hexdigest()
        get = self.online_download([requests.Timeout()] * 4 + [Mock(content=body)])
        with self.assertRaisesRegex(RuntimeError, "不完整.*2016"):
            feeds.nvd({code}, False)
        self.assertEqual(get.call_count, 4)
        self.assertEqual(summary.read_bytes(), before)
        self.assertEqual(index.read_text(encoding="utf-8"), "{")
        self.warnings.clear()
        records, years = feeds.nvd({code}, False)
        self.assertEqual(years, self.saved)
        self.assertIn(code, records)
        self.assertIn(code, feeds.load(index)["items"])
        self.assertEqual(get.call_count, 5)

    def test_online_timeout_can_still_use_valid_previous_index(self):
        index = self.path / "2016.json"
        before = index.read_bytes()
        self.assets[-1]["digest"] = "sha256:" + "b" * 64
        get = self.online_download(requests.Timeout())
        records, years = feeds.nvd(set(), False)
        self.assertEqual(get.call_count, 4)
        self.assertEqual(years, self.saved)
        self.assertEqual(records["CVE-2016-0001"], {"desc": "2016"})
        self.assertEqual(index.read_bytes(), before)
        self.assertTrue(any("2016" in w and "沿用旧索引" in w for w in self.warnings))

    def test_new_year_without_history_is_not_treated_as_a_lost_year(self):
        (self.path / "2016.json").unlink()
        summary = feeds.OUT / "summary.json"
        summary.unlink()
        get = self.online_download(requests.Timeout())
        _, years = feeds.nvd(set(), False)
        self.assertEqual(get.call_count, 4)
        self.assertEqual(set(years), {"2015"})
        self.assertTrue(any("2016" in w and "无可用索引" in w for w in self.warnings))
        feeds.dump(summary, {"as_of": "2015-12-31", "feeds": years})
        self.assertEqual(feeds.nvd(set(), False)[1], years)

    def test_incomplete_summary_and_damaged_index_cannot_hide_existing_year(self):
        summary = feeds.OUT / "summary.json"
        (self.path / "2016.json").write_text("{", encoding="utf-8")
        feeds.dump(feeds.OUT / "records.json", [])
        get = self.online_download(requests.Timeout())
        partial = {"as_of": "2016-12-31", "feeds": {"2015": self.saved["2015"]}}
        for raw in (json.dumps(partial), "{"):
            with self.subTest(raw=raw):
                summary.write_text(raw, encoding="utf-8")
                get.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "不完整.*2016"):
                    feeds.nvd(set(), False)
                self.assertEqual(get.call_count, 4)
                self.assertEqual(summary.read_text(encoding="utf-8"), raw)

    def test_foreign_cached_year_is_not_a_fallback_on_timeout(self):
        index = self.path / "2016.json"
        index.write_bytes((self.path / "2017.json").read_bytes())
        self.assets[-1]["digest"] = "sha256:" + "b" * 64
        get = self.online_download(requests.Timeout())
        with self.assertRaisesRegex(RuntimeError, "不完整.*2016"):
            feeds.nvd(set(), False)
        self.assertEqual(get.call_count, 4)

    def test_valid_current_index_is_reusable_before_summary_catches_up(self):
        # An earlier run may have saved this index before failing on another year.
        older = dict(self.saved["2016"], stamp="2016-12-29T01:05:00Z")
        saved = {**self.saved, "2016": older}
        feeds.dump(feeds.OUT / "summary.json", {"as_of": "2016-12-29", "feeds": saved})
        get = self.online_download(requests.Timeout())
        self.assertEqual(feeds.nvd(set(), False)[1], self.saved)
        get.assert_not_called()
        self.assertEqual(self.warnings, [])

    def test_earlier_clock_cannot_silently_truncate_years(self):
        get = self.online_download(requests.Timeout())
        feeds.date.today.return_value = date(2015, 12, 31)
        with self.assertRaisesRegex(RuntimeError, "不完整.*2016"):
            feeds.nvd(set(), False)
        get.assert_not_called()

    def test_failed_or_invalid_redownload_keeps_old_indexes(self):
        self.release.write_text("{")
        incomplete = json.dumps({"tag_name": self.tag, "assets": self.assets[:1]}).encode()
        bad = [requests.ConnectionError(), Mock(ok=True, status_code=200, content=incomplete)]
        for outcome in bad:
            self.warnings.clear()
            with (
                patch.object(collect, "get", side_effect=[outcome]) as get,
                patch.object(feeds, "date", self.clock()),
            ):
                before = {p: p.read_bytes() for p in self.path.glob("*.json")}
                self.assertEqual(feeds.nvd(set(), False)[1], self.saved)
                self.assertEqual(before, {p: p.read_bytes() for p in before})
                get.assert_called_once_with(feeds.API)
                self.assertTrue(any("重取失败" in w for w in self.warnings))

    def test_outer_cache_and_body_damage_are_distinguished(self):
        self.release.write_text("{")
        self.check_snapshot()
        self.assertTrue(any("外层" in w for w in self.warnings))
        self.warnings.clear()
        feeds.dump(self.release, {"body": "{", "ts": 1, "url": feeds.API})
        self.check_snapshot()
        self.assertTrue(any("正文" in w for w in self.warnings))

    def test_another_release_cannot_supply_a_missing_year(self):
        path = self.path / "2016.json"
        original = feeds.load(path)
        for changes in ({"url": "https://example.org/other"}, {"stamp": "2017"}, {"count": 2}):
            feeds.dump(path, dict(original, **changes))
            before = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError, "不完整"):
                feeds.nvd(set(), True)
            self.assertTrue(any("2016" in w and "不完整" in w for w in self.warnings))
            self.assertEqual(path.read_bytes(), before)

    def test_release_tag_can_anchor_missing_year_when_summary_is_unavailable(self):
        (feeds.OUT / "summary.json").unlink()
        self.check_snapshot()
        self.assertTrue(any("2016" in w for w in self.warnings))

    def test_summary_cannot_extend_the_snapshot_past_its_date(self):
        for day in ("2015-12-31", "bad-date"):
            feeds.dump(feeds.OUT / "summary.json", {"as_of": day, "feeds": self.saved})
            with self.assertRaisesRegex(RuntimeError, "不完整.*快照"):
                feeds.nvd(set(), True)

    def test_invalid_cached_items_are_not_reused_for_missing_year(self):
        index = self.path / "2016.json"
        feeds.dump(index, dict(feeds.load(index), items={"CVE-2016-0001": None}))
        with self.assertRaisesRegex(RuntimeError, "不完整"):
            feeds.nvd(set(), True)

    def test_no_reliable_cutoff_does_not_import_every_local_file(self):
        (feeds.OUT / "summary.json").unlink()
        self.release.write_text("{")
        with self.assertRaisesRegex(RuntimeError, "不完整"):
            feeds.nvd(set(), True)

    def test_complete_release_has_no_warning(self):
        self.write_release(self.assets)
        self.check_snapshot()
        self.assertEqual(self.warnings, [])

    def test_new_year_utc_lag_and_early_january_before_first_bundle(self):
        (self.path / "2017.json").unlink()
        self.write_release(self.assets)
        clock = self.clock()
        clock.today.return_value = date(2017, 1, 1)
        response = Mock(ok=True, status_code=200, content=feeds.load(self.release)["body"].encode())
        with (
            patch.object(collect, "get", return_value=response),
            patch.object(feeds, "date", clock),
        ):
            _, years = feeds.nvd(set(), False)
        self.assertEqual(years, self.saved)
        self.assertEqual(self.warnings, [])
        rollover = {"as_of": "2017-01-01", "feeds": years}
        feeds.dump(feeds.OUT / "summary.json", rollover)
        self.assertEqual(feeds.nvd(set(), True)[1], self.saved)
        verify.check_nvd_years(rollover)

        # Early-Jan manifest before any CVE-2017 exists is also accepted, but not past Jan 7.
        early_body = json.dumps({"tag_name": "v2017.01.02-010000", "assets": [
            dict(a, browser_download_url=a["browser_download_url"].replace(self.tag, "v2017.01.02-010000"))
            for a in self.assets
        ]})
        self.assertTrue(feeds.valid_release(early_body))
        late_body = early_body.replace("v2017.01.02-010000", "v2017.01.08-010000")
        self.assertFalse(feeds.valid_release(late_body))

        # A stale previous-year release in mid-January must still be rejected.
        stale = {"as_of": "2017-01-10", "feeds": years}
        feeds.dump(feeds.OUT / "summary.json", stale)
        with self.assertRaisesRegex(RuntimeError, "冲突"):
            feeds.nvd(set(), True)
        with self.assertRaisesRegex(AssertionError, "不符"):
            verify.check_nvd_years(stale)
