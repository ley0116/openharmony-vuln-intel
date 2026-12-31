"""Fail the release replay on a partially imported or accidentally overwritten seed."""

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

summary = json.loads(Path("output/summary.json").read_bytes())
database = Path("state/monitor.sqlite3")
if not database.is_file() or not summary["seeded"] or not summary["offline"]:
    raise SystemExit("No offline import")


def check():
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        expected = {
            "vulnerabilities": summary["records"],
            "revisions": summary["records"],
            "builds": 1,
            "inventory_snapshots": 1,
            "channels": 0,
            "delivery_logs": 0,
            "source_runs": 0,
            "evidence": sum(summary["checks"].values()),
        }
        for table, count in expected.items():
            assert db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0] == count, table
        assert (
            db.execute("SELECT COUNT(*) FROM publications WHERE kind='公告'").fetchone()[0]
            == summary["months"]
        )
        return db.execute("SELECT * FROM builds").fetchone()


if not __debug__:
    raise SystemExit("Enable assertions")
before = check()
second = subprocess.run(
    [sys.executable, "-X", "utf8", "monitor.py", "--initialize"], capture_output=True
)
assert second.returncode == 2 and "已有数据库" in second.stderr.decode("utf-8")
assert check() == before
print("Database integrity, history, notification isolation and overwrite protection passed")
