"""Local operator commands. Never enables deliveries or changes the scheduler."""

import argparse
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import ledger
import scheduler
import storage


def read_only(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)


def snapshot(db):
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def count(table):
        return db.execute("SELECT count(*) FROM " + table).fetchone()[0] if table in tables else 0

    counts = {
        t: count(t)
        for t in (
            "builds",
            "revisions",
            "publications",
            "vulnerabilities",
            "inventory_snapshots",
            "evidence",
            "assessments",
            "delivery_logs",
        )
    }
    runs = []
    if "source_runs" in tables:
        for start, finish, mode, status, details, partial in db.execute("""
            SELECT a.started_at,a.finished_at,a.mode,a.status,a.details,
            EXISTS(SELECT 1 FROM source_runs b WHERE b.started_at=a.started_at AND b.status='degraded')
            FROM source_runs a WHERE a.source='overall' ORDER BY a.seq DESC LIMIT 12"""):
            runs.append(
                {
                    "time": datetime.fromtimestamp(finish, UTC).isoformat(timespec="seconds"),
                    "mode": mode,
                    "state": "degraded" if partial else status,
                    "seconds": round(finish - start, 2),
                    "warnings": len(json.loads(details).get("warnings", [])),
                }
            )
    builds = []
    if "builds" in tables:
        for seq, when, mode, total, delta in db.execute(
            "SELECT seq,finished,mode,total,delta FROM builds ORDER BY seq DESC LIMIT 12"
        ):
            builds.append(dict(seq=seq, time=when, mode=mode, total=total, **json.loads(delta)))
    return {"counts": counts, "runs": runs, "builds": builds}


def timeline(db, key):
    entries = []
    for seq, created, mode, raw in db.execute(
        """SELECT r.build,b.finished,b.mode,r.payload FROM revisions r
            JOIN builds b ON b.seq=r.build WHERE r.id=? ORDER BY r.build DESC LIMIT 25""",
        (key,),
    ):
        record = json.loads(raw) if raw else {}
        entries.append(
            dict(
                build=seq,
                time=created,
                mode=mode,
                group=record.get("group", "本轮未见"),
                priority=record.get("priority"),
                score=record.get("score"),
                source=record.get("score_source"),
                level=record.get("level"),
                branches=record.get("branches", []),
                possible=record.get("possible", []),
            )
        )
    return {"id": key, "changes": entries, "reviews": ledger.public_decisions(db).get(key, [])}


def backup(path, target):
    if not path.is_file():
        raise ValueError("缺少数据库")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb"):
        pass
    with closing(read_only(path)) as db, closing(sqlite3.connect(target)) as dest:
        db.backup(dest)
        if dest.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("备份完整性校验失败")
        return {"file": target.name, "integrity": "ok", "size": target.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description="本地数据库和证据管理。默认仅查询，不触发通知。")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="历史建库与近 12 轮状态")
    sub.add_parser("history", help="编号变更与人工结论").add_argument("id")
    sub.add_parser("backup", help="新建 SQLite 一致性备份").add_argument("destination", type=Path)
    sub.add_parser("review", help="追加一条经授权的人工复核记录").add_argument("file", type=Path)
    args = parser.parse_args()
    if not storage.DB.is_file():
        parser.error("未初始化历史数据库")
    try:
        if args.cmd == "review":
            item = json.loads(args.file.read_text(encoding="utf-8-sig"))
            with scheduler.single_writer(), closing(storage.connect()) as db:
                output = {"review": ledger.assess(db, item)}
        elif args.cmd == "backup":
            output = backup(storage.DB, args.destination)
        else:
            with closing(read_only(storage.DB)) as db:
                output = timeline(db, args.id) if args.cmd == "history" else snapshot(db)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.error(str(exc))
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
