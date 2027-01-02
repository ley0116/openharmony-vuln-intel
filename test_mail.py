"""Public bulletin mail sometimes loses the boundary between ID and score."""

import unittest

from bulletins import align_mail


class MailTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            {
                "month": "2024-02",
                "id": "CVE-2023-7104",
                "score": "7.3",
                "kind": "第三方",
            },
            {
                "month": "2024-02",
                "id": "CVE-2023-5678",
                "score": "5.3",
                "kind": "第三方",
            },
        ]
        self.item = {
            "title": "[Security-bulletin] 2024年2月安全公告",
            "date": "2024-02-02",
            "ids": ["CVE-2023-71047", "CVE-2023-56785"],
        }

    def test_flattened_table_and_raw_poll_inputs(self):
        corrected = align_mail([self.item], self.rows)
        self.assertEqual(corrected[0]["ids"], ["CVE-2023-5678", "CVE-2023-7104"])
        self.assertEqual(self.item["ids"], ["CVE-2023-71047", "CVE-2023-56785"])
        self.assertEqual(align_mail(corrected, self.rows), corrected)

    def test_integer_score_and_supplement(self):
        self.rows[0]["score"] = "7"
        item = dict(self.item, title="[请阅] 补发2月提前披露安全公告")
        self.assertIn("CVE-2023-7104", align_mail([item], self.rows)[0]["ids"])

    def test_rfc2822_pubdate_and_early_january_december_bulletin(self):
        rss_item = dict(
            self.item,
            title="[Security-bulletin] 2月安全公告",
            date="Fri, 02 Feb 2024 10:15:00 +0800",
        )
        self.assertEqual(align_mail([rss_item], self.rows)[0]["ids"], ["CVE-2023-5678", "CVE-2023-7104"])
        dec_rows = [dict(r, month="2026-12") for r in self.rows]
        jan_archive = dict(
            self.item,
            title="[Security-bulletin] 12月安全公告",
            date="Fri, 01 Jan 2027 08:30:00 +0800",
        )
        self.assertEqual(
            align_mail([jan_archive], dec_rows)[0]["ids"], ["CVE-2023-5678", "CVE-2023-7104"]
        )

    def test_no_guess_from_length_or_incomplete_evidence(self):
        for item in (
            dict(self.item, title="2024年3月安全公告"),
            dict(self.item, title="普通邮件"),
            dict(self.item, ids=["CVE-2023-71047"]),
            dict(self.item, ids=["CVE-2023-71047", "CVE-2023-56786"]),
            dict(self.item, title="2024年2月安全公告 CVE-2023-71047"),
        ):
            self.assertEqual(align_mail([item], self.rows), [item])
        for extra in ("CVE-2023-9999", "CVE-2023-71047"):
            rows = self.rows + [dict(self.rows[0], id=extra)]
            self.assertEqual(align_mail([self.item], rows), [self.item])
