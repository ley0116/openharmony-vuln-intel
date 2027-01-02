"""Local operator commands. Never enables deliveries or changes the scheduler."""

import argparse
import json
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import ledger
import queue_audit
import scheduler
import sources
import storage


def read_only(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)


def run_summary(row):
    return dict(
        seq=row["seq"],
        time=datetime.fromtimestamp(row["end"], UTC).isoformat(timespec="seconds"),
        mode=row["mode"] if row["mode"] in {"fast", "full"} else "unknown",
        state=row["state"], seconds=round(row["end"] - row["start"], 2),
        warnings=row["warnings"],
    )


def source_history(db, key=None, limit=12):
    """Only export counters and verified timestamps for registered sources."""
    from insight import SOURCES

    if key is not None and key not in SOURCES:
        raise ValueError("未知来源，请使用来源同步表的标识")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("轮数范围为 1 至 100")
    runs = []
    for row in storage.polls(db, limit=limit):
        results = {}
        for name, values in row["sources"].items():
            if name not in SOURCES or key is not None and key != name:
                continue
            item = {}
            for field in sources.COUNTS:
                n = values.get(field)
                item[field] = n if type(n) is int and n >= 0 else None
            stamp = storage.ts(values.get("last_success"))
            item["last_success"] = (
                datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")
                if stamp is not None else None
            )
            results[name] = item
        runs.append(dict(run_summary(row), sources=results))
    return {"runs": runs}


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
    latest_full = upstream = None
    if "source_runs" in tables:
        upstream = storage.latest_upstream(db)
        runs = [run_summary(row) for row in storage.polls(db)]
        # The last full sync can fall outside the latest 12 short polls.
        latest_full = next((item for item in runs if item["mode"] == "full"), None)
        if not latest_full:
            latest_full = next((run_summary(r) for r in storage.polls(db, full=True, limit=1)), None)
    builds = []
    if "builds" in tables:
        for seq, when, mode, total, delta in db.execute(
            "SELECT seq,finished,mode,total,delta FROM builds ORDER BY seq DESC LIMIT 12"
        ):
            builds.append(dict(seq=seq, time=when, mode=mode, total=total, **json.loads(delta)))
    return {"counts": counts, "runs": runs, "builds": builds, "latest_full": latest_full,
            "upstream": upstream}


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
    return {"id": key, "changes": entries, "reviews": ledger.public_decisions(db, key).get(key, [])}


def template(db, key, branch=None, repo=None):
    for (b, r), target in ledger.review_targets(db, key).items():
        if (branch is None or branch == b) and (repo is None or repo == r):
            break
    else:
        raise ValueError("未找到关联分支与仓库的命中证据或官方声明")
    return dict(
        id=key,
        branch=b,
        repo=r,
        version=target["version"],
        author="请填写复核人",
        decision="待确认",
        backport="待确认",
        adopted="待确认",
        configuration="待确认",
        environment="待确认",
        official="待确认",
        reference=target["reference"],
        reason="待确认",
        _basis=target["token"],
    )


def reviews(db, stale_only=False):
    all_rows = list(ledger.latest_decisions(db))
    stale = [x for x in all_rows if x["stale"]]
    rows = stale if stale_only else all_rows
    return dict(
        total=len(all_rows),
        stale=len(stale),
        returned=len(rows),
        decisions=dict(Counter(x["decision"] for x in all_rows)),
        current=dict(Counter(x["status"] for x in all_rows)),
        items=rows,
    )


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
    source = sub.add_parser("sources", help="按轮次查看来源计数和最近单项成功时间")
    source.add_argument("--key", help="来源同步表的标识，如 notices、nvd")
    source.add_argument("--limit", type=int, default=12, help="最近 1 至 100 轮，默认 12")
    queue = sub.add_parser("queue", help="按轮询序号查询或比较上游 CVE 补查明细")
    queue.add_argument("--at", type=int, help="目标轮询序号，默认最近一次补查")
    queue.add_argument("--compare", type=int, help="对账起始轮询序号")
    queue.add_argument("--pending-only", action="store_true", help="明细仅列待补查项，汇总保留全量")
    sub.add_parser("history", help="编号变更与人工结论").add_argument("id")
    sub.add_parser("backup", help="新建 SQLite 一致性备份").add_argument("destination", type=Path)
    sub.add_parser("review", help="追加一条经授权的人工复核记录").add_argument("file", type=Path)
    draft = sub.add_parser("template", help="预填一组分支与仓库的复核模板")
    draft.add_argument("id")
    draft.add_argument("--branch")
    draft.add_argument("--repo")
    draft.add_argument("-o", "--output", type=Path)
    sub.add_parser("reviews", help="按编号、分支与仓库查询最新复核").add_argument(
        "--stale-only", action="store_true"
    )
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
                db.execute("BEGIN")
                if args.cmd == "template":
                    output = template(db, args.id, args.branch, args.repo)
                    if args.output:
                        with args.output.open("x", encoding="utf8") as file:
                            json.dump(output, file, ensure_ascii=False, indent=2)
                        return
                elif args.cmd == "reviews":
                    output = reviews(db, args.stale_only)
                elif args.cmd == "sources":
                    output = source_history(db, args.key, args.limit)
                elif args.cmd == "queue":
                    output = queue_audit.report(db, args.at, args.compare, args.pending_only)
                else:
                    output = timeline(db, args.id) if args.cmd == "history" else snapshot(db)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.error(str(exc))
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
