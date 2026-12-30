import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import advisory_feeds as feeds
import scheduler
import sources


class AdvisoryInputs(unittest.TestCase):
    def test_chinese_title_without_spaces(self):
        for title in ("OpenHarmony安全公告", "新版ArkWeb通告"):
            e = feeds.event("test", "ADV-12", title, "https://example.org")
            self.assertTrue(e["topic"])
        self.assertFalse(feeds.event("test", "ADV-12", "MyArkWebApp", "https://example.org")["topic"])

    def test_missing_source_key_needs_an_explicit_id(self):
        with tempfile.TemporaryDirectory() as td, patch.object(feeds, "CACHE", Path(td)):
            e = feeds.event("OSCS", None, "OpenHarmony安全公告 CVE-2024-12345", "https://example.org")
            self.assertEqual(feeds.relevant([e], set(), True)[0]["key"], "CVE-2024-12345")
            self.assertIsNone(feeds.event("OSCS", None, "OpenHarmony", "https://example.org"))

    def test_reference_shape_and_missing_key(self):
        content = {"unique_key": "ID-01", "references": "https://example.org"}
        raw = {"type": "watchvuln-vulninfo", "content": content}
        self.assertEqual(feeds.watch_event(raw)["url"], content["references"])
        content["references"] = 42
        self.assertIsNone(feeds.watch_event(raw))
        content.update(unique_key=None, references=["https://example.org"])
        self.assertIsNone(feeds.watch_event(raw))

    def test_invalid_entries_do_not_hide_later_events(self):
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(feeds, "BASE", Path(td)),
            patch.object(feeds, "CACHE", Path(td)),
            patch.object(feeds, "QUEUE", Path(td) / "queue"),
            patch.object(feeds, "resource", return_value=None),
            patch.object(feeds, "track") as track,
        ):
            feeds.QUEUE.mkdir()
            (feeds.QUEUE / "1.json").write_text("{")
            (feeds.QUEUE / "2.json").write_text("{}")
            e = feeds.event("watchvuln", "ID-01", "OpenHarmony公告", "https://example.org")
            e["topic"] = False
            (feeds.QUEUE / "3.json").write_text(json.dumps(e))
            inbox = feeds.BASE / "inbox"
            inbox.mkdir()

            def raw(link):
                return {"type": "watchvuln-vulninfo", "content": {"unique_key": "ID-02", "from": link}}

            (inbox / "batch.json").write_text(json.dumps([raw("https://["), raw("https://example.org")]))
            rows = feeds.gather(True)
            self.assertEqual([r["key"] for r in rows], ["ID-01", "ID-02"])
            self.assertTrue(rows[0]["topic"])
            for name in ("1.json", "2.json", "batch.json"):
                track.assert_any_call("watchvuln", "failed", name)

    def test_malformed_optional_rows_are_isolated(self):
        post = {
            "title": {"$t": "Stable update"},
            "link": [{"href": "https://example.org", "rel": "alternate"}],
            "content": {"$t": "CVE-2024-12345"},
            "published": {"$t": "2024-12-31"},
        }
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(feeds, "BASE", Path(td)),
            patch.object(feeds, "CACHE", Path(td)),
            patch.object(feeds, "QUEUE", Path(td) / "queue"),
            patch.object(feeds, "resource", side_effect=[[None], {"feed": {"entry": [None, post]}}, [], []]),
            patch.object(feeds, "track") as track,
        ):
            (feeds.CACHE / "oscs.json").write_text(json.dumps({"rows": [None, {}]}))
            self.assertEqual([r["key"] for r in feeds.gather(True)], ["CVE-2024-12345"])
            for name, url in (("Chrome", feeds.CHROME), ("OSCS", feeds.OSCS), ("GHSA", feeds.GH)):
                track.assert_any_call(name, "failed", url)

    def test_optional_import_failure_keeps_other_alerts_running(self):
        with patch.object(sources, "stats", {}), patch.object(scheduler, "issues", []):
            sources.track("watchvuln", "failed", "bad.json")
            self.assertEqual(sources.stats["watchvuln"]["failed"], 1)
            self.assertFalse(scheduler.degraded_inputs())
            sources.track("primary", "failed")
            self.assertTrue(scheduler.degraded_inputs())
