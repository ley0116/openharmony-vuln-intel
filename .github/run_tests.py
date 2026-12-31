"""Reject missing tests, skipped Linux coverage, unexpected skips or failures."""
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
suite = unittest.defaultTestLoader.discover(str(root))
result = unittest.TextTestRunner(verbosity=2).run(suite)
unexpected = [test.id() for test, reason in result.skipped if
              sys.platform == "linux" or not test.id().startswith("test_linux.LinuxLauncher.")
              or reason != "Linux distribution only"]
if not result.wasSuccessful() or unexpected or result.testsRun < 161:
    raise SystemExit(f"CI failed, discovered {result.testsRun}, unexpected skips {unexpected}")
