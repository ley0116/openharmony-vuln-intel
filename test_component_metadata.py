import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import collect


class ComponentMetadata(unittest.TestCase):
    def test_missing_version_cannot_shift_across_components(self):
        body = (
            '[{"Name":"A"},{"Name":"B","Version Number":"2","Upstream URL":"https://example.org/b",},]'
        )
        self.assertEqual(collect.parse_readme(body), [("A", ""), ("B", "2")])
        self.assertEqual(
            collect.readme_components(body), [("A", "", ""), ("B", "2", "https://example.org/b")]
        )

    def test_irregular_fields_are_not_fake_versions(self):
        for body in (None, "null", "7", '"Name"', "true", "[]"):
            self.assertEqual(collect.parse_readme(body), [])
        self.assertEqual(collect.parse_readme('{"Name":null,"Version Number":["2"]}'), [("", "")])
        self.assertEqual(collect.parse_readme('{"Name":"A","Version Number":true}'), [("A", "")])
        self.assertEqual(collect.parse_readme('{"Name":"A","Version Number":0}'), [("A", "0")])

    def test_filtered_rows_do_not_shift_upstream_urls(self):
        body = json.dumps(
            [
                None,
                {"Name": "A", "Version Number": "1", "Upstream URL": "https://example.org/a"},
                {"Name": "B", "Version Number": "2", "Upstream URL": "https://example.org/b"},
            ]
        )
        base = {"branch": "branch", "repo": "third_party_example", "ref": "ref", "path": "path"}
        with (
            patch.object(collect, "BRANCHES", ["branch"]),
            patch.object(collect, "projects", return_value=[base]),
            patch.object(
                collect, "raw", return_value={"body": body, "url": "https://example.org", "ts": 1}
            ),
        ):
            rows = collect.inventory(True)
        self.assertEqual(
            [(r["name"], r["version"], r["upstream"]) for r in rows],
            [("A", "1", "https://example.org/a"), ("B", "2", "https://example.org/b")],
        )

    def test_error_page_does_not_replace_a_valid_cached_declaration(self):
        answer = Mock(ok=True, status_code=200, content=b"<html>Name and Version missing</html>")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(collect, "CACHE", Path(tmp)),
            patch.object(collect, "issues", []) as issues,
            patch.object(collect, "get", return_value=answer),
        ):
            old = {"body": '{"Name":"A","Version Number":"1"}', "ts": 1}
            path = Path(tmp) / "example/main/README.OpenSource.json"
            collect.dump(path, old)
            self.assertEqual(collect.raw("example", "main", "README.OpenSource", 0, False), old)
            self.assertEqual(collect.load(path), old)
            self.assertTrue(issues)
