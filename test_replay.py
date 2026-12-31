import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import dashboard
from unittest.mock import patch

import replay
import storage


class Rehearsal(unittest.TestCase):
    def test_read_only_dashboard_never_ignores_a_wal(self):
        with TemporaryDirectory() as root:
            path = Path(root) / "history.sqlite3"
            path.touch()
            before = dashboard.closed_checkpoint(path)
            Path(str(path) + "-wal").write_bytes(b"pending")
            with self.assertRaises(sqlite3.OperationalError):
                dashboard.closed_checkpoint(path)
            self.assertGreaterEqual(len(before), 3)

    def test_reproducible_and_isolated(self):
        path = storage.DB
        with patch("requests.sessions.Session.request", side_effect=AssertionError("network")):
            result = replay.run()
            self.assertEqual(result, replay.run())
        self.assertEqual(storage.DB, path)
        self.assertTrue(result["simulation"])
        self.assertFalse(result["network"])
        self.assertEqual(len(result["stages"]), 7)
