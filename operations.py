"""Local operator commands. Never enables deliveries or changes the scheduler."""

import argparse
import json
import sqlite3
from collections import Counter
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
    latest_full = upstream = None
    if "source_runs" in tables:
        upstream = storage.latest_upstream(db)
        # The last full sync can fall outside the latest 12 short polls.
        for seq, start, finish, mode, status, details, partial in db.execute("""
            SELECT a.seq,a.started_at,a.finished_at,a.mode,a.status,a.details,
            EXISTS(SELECT 1 FROM source_runs b WHERE b.started_at=a.started_at AND b.status='degraded')
            FROM source_runs a WHERE a.seq IN (
                SELECT seq FROM source_runs WHERE source='overall' ORDER BY seq DESC LIMIT 12
            ) OR a.seq = (
                SELECT MAX(seq) FROM source_runs WHERE source='overall' AND mode='full'
            ) ORDER BY a.seq DESC"""):
            runs.append(
                {
                    "seq": seq,
                    "time": datetime.fromtimestamp(finish, UTC).isoformat(timespec="seconds"),
                    "mode": mode,
                    "state": "degraded" if partial else status,
                    "seconds": round(finish - start, 2),
                    "warnings": len(json.loads(details).get("warnings", [])),
                }
            )
        latest_full = next((item for item in runs if item["mode"] == "full"), None)
    builds = []
    if "builds" in tables:
        for seq, when, mode, total, delta in db.execute(
            "SELECT seq,finished,mode,total,delta FROM builds ORDER BY seq DESC LIMIT 12"
        ):
            builds.append(dict(seq=seq, time=when, mode=mode, total=total, **json.loads(delta)))
    return {"counts": counts, "runs": runs[:12], "builds": builds, "latest_full": latest_full,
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
    return {"id": key, "changes": entries, "reviews": ledger.public_decisions(db).get(key, [])}


def template(db, key, branch=None, repo=None):
    latest = db.execute(
        "SELECT payload FROM revisions WHERE id=? ORDER BY build DESC LIMIT 1", (key,)
    ).fetchone()
    if not latest or not latest[0]:
        raise ValueError("当前情报中不存在该编号")
    record = json.loads(latest[0])
    pairs = {}
    links = []
    for b, r, version, url in db.execute(
        """SELECT DISTINCT branch,repo,version,url FROM evidence
           WHERE id=? AND result='命中' ORDER BY branch,repo,version,url""",
        (key,),
    ):
        if b in record["possible"] + record["branches"] and r in record["repos"]:
            pairs.setdefault((b, r), []).append((version, url))
    inventory = db.execute(
        "SELECT snapshot FROM inventory_snapshots ORDER BY fetched_at DESC LIMIT 1"
    ).fetchone()
    matched = set(pairs)
    for item in json.loads(inventory[0]) if inventory else []:
        b, r = item["branch"], item["repo"]
        if b in record["branches"] and r in record["repos"] and (b, r) not in pairs:
            pairs[(b, r)] = []
        if (b, r) in pairs and (b, r) not in matched:
            pairs[(b, r)].append((item.get("version"), item.get("source")))
    for (b, r), hits in pairs.items():
        if (branch is None or branch == b) and (repo is None or repo == r):
            break
    else:
        raise ValueError("未找到关联分支与仓库的命中证据或官方声明")
    links.extend(record.get("links", []))
    links.extend(url for _, url in hits)
    refs = list(dict.fromkeys(x for x in links if isinstance(x, str) and x.startswith("https://")))
    versions = list(dict.fromkeys(v for v, _ in hits if v))
    return dict(
        id=key,
        branch=b,
        repo=r,
        version=" / ".join(versions)[:2000] or "待确认",
        author="请填写复核人",
        decision="待确认",
        backport="待确认",
        adopted="待确认",
        configuration="待确认",
        environment="待确认",
        official="待确认",
        reference=" ".join(refs[:4])[:2000] or "待确认",
        reason="待确认",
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
                if args.cmd == "template":
                    output = template(db, args.id, args.branch, args.repo)
                    if args.output:
                        with args.output.open("x", encoding="utf8") as file:
                            json.dump(output, file, ensure_ascii=False, indent=2)
                        return
                elif args.cmd == "reviews":
                    output = reviews(db, args.stale_only)
                else:
                    output = timeline(db, args.id) if args.cmd == "history" else snapshot(db)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.error(str(exc))
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
