import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor


class FirstRun(unittest.TestCase):
    def test_serve_requires_generated_index(self):
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(monitor, "OUT", Path(td)),
            patch.object(sys, "argv", ["monitor.py", "--serve"]),
            patch.object(monitor.dashboard, "serve") as serve,
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            with self.assertRaises(SystemExit) as exc:
                monitor.main()
            self.assertEqual(exc.exception.code, 2)
            self.assertIn("output/index.html", err.getvalue())
            serve.assert_not_called()
            (Path(td) / "index.html").touch()
            monitor.main()
            serve.assert_called_once_with(8765)

    def test_offline_cache_hint_only_for_offline_mode(self):
        with (
            patch.object(sys, "argv", ["monitor.py", "--offline"]),
            patch.object(monitor.scheduler, "loop", side_effect=RuntimeError("无法读取公告索引")),
            contextlib.redirect_stderr(io.StringIO()) as err,
        ):
            with self.assertRaises(SystemExit) as exc:
                monitor.main()
            self.assertEqual(exc.exception.code, 2)
            self.assertIn("无法读取公告索引", err.getvalue())
            self.assertIn("cache", err.getvalue())
            with patch.object(sys, "argv", ["monitor.py"]), self.assertRaises(RuntimeError):
                monitor.main()
