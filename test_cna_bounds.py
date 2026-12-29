"""CVE Record Format versions[].lessThan permits a final asterisk."""

import unittest

import screen
from versions import check


def span(start, end, **fields):
    return {"exact": "*", "versionStartIncluding": start, "versionEndExcluding": end, **fields}


class CnaBounds(unittest.TestCase):
    def test_single_or_multiple_numeric_prefixes(self):
        for start, end, inside, outside in [
            ("4.0", "4.*", ["4", "4.999.3"], ["3.9", "5.0", "18.20.1"]),
            ("1.2.3", "1.2.*", ["1.2.3", "1.2.44"], ["1.2.2", "1.3"]),
            ("1.0", "2.*", ["1.0", "1.8", "2.9.1"], ["0.9", "3.0"]),
        ]:
            for v in inside + outside:
                with self.subTest(version=v, upper=end):
                    self.assertIs(check(v, span(start, end), cna=True), v in inside)

    def test_unbounded_still_honours_lower_bound_and_status_changes(self):
        rule = span("2.0", "*", changes=[{"at": "3.2", "status": "unaffected"}])
        self.assertIs(check("1.9", rule, cna=True), False)
        self.assertIs(check("2", rule, cna=True), True)
        self.assertIs(check("3.2", rule, cna=True), False)
        self.assertIs(check("42.3", span("2", "*"), cna=True), True)

    def test_unknown_and_non_cna_formats_stay_conservative(self):
        self.assertIsNone(check("2.0", span("2", "2.*")))
        for rule in [
            {"exact": "*"},
            {"versionEndExcluding": "2.*"},
            {"versionStartIncluding": "0", "versionEndIncluding": "2.*"},
            span("1", "2.*", manual=True),
            span("1", "2.*", kind="git"),
            span("1", "2.*", excluded=True),
            span("1", "2*"),
            span("1", "2.*.3"),
            span("unknown", "*"),
        ]:
            with self.subTest(rule=rule):
                self.assertIsNone(check("2.0", rule, cna=True))
        self.assertIsNone(check("unknown", span("2", "*"), cna=True))

    def test_cna_source_controls_interpretation_of_the_cached_rule(self):
        item = {
            "repo": "third_party_node",
            "name": "Node.js",
            "branch": "sample",
            "version": "18.20.1",
            "multiple": False,
        }
        code = "CVE-2026-0001"
        rule = ("node", "vendor:node", "CNA", span("4", "4.*"))
        cve = {"rules": [rule]}
        rows = list(screen.evidence([item], {}, [], [], {code: cve}))
        self.assertEqual(rows[0]["result"], "区间外")
        self.assertIn("4.*", rows[0]["rule"])
        nvd = {"rules": [rule, ("node", "vendor:node", "CPE", span("4", "4.*"))]}
        rows = list(screen.evidence([item], {code: nvd}, [], []))
        self.assertEqual([x["result"] for x in rows], ["区间外", "待复核"])
