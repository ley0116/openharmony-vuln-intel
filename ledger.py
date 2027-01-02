"""Local append-only provenance, separate from delivery checkpoints."""

import hashlib
import json
import time
from datetime import UTC, datetime
from uuid import uuid4

from governance import transitions


def pack(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def schema(db):
    db.executescript("""
    CREATE INDEX IF NOT EXISTS runs_by_start ON source_runs(started_at,status);
    CREATE TABLE IF NOT EXISTS builds(
       seq INTEGER PRIMARY KEY, finished TEXT NOT NULL, mode TEXT NOT NULL,
       total INTEGER NOT NULL, coverage TEXT NOT NULL, source_state TEXT NOT NULL,
       branches TEXT NOT NULL, delta TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS revisions(
       id TEXT NOT NULL, build INTEGER NOT NULL, digest TEXT, payload TEXT,
       PRIMARY KEY(id,build));
    CREATE INDEX IF NOT EXISTS revisions_by_build ON revisions(build);
    CREATE TABLE IF NOT EXISTS publications(
       kind TEXT NOT NULL, ref TEXT NOT NULL, digest TEXT NOT NULL, observed TEXT,
       build INTEGER NOT NULL, content TEXT NOT NULL, PRIMARY KEY(kind,ref,digest));
    CREATE TABLE IF NOT EXISTS assessments(
       seq INTEGER PRIMARY KEY, id TEXT NOT NULL, branch TEXT NOT NULL, repo TEXT NOT NULL,
       version TEXT NOT NULL, decision TEXT NOT NULL, author TEXT NOT NULL,
       recorded TEXT NOT NULL, basis TEXT NOT NULL, revision INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS assessment_key ON assessments(id,branch,repo,seq);
    """)


def archive(db, records, stats, publications=(), mode=None):
    schema(db)
    prior = db.execute("SELECT branches FROM builds ORDER BY seq DESC LIMIT 1").fetchone()
    before = json.loads(prior[0]) if prior else []
    old = dict(
        db.execute("""SELECT r.id,r.digest FROM revisions r JOIN
                    (SELECT id,MAX(build) n FROM revisions GROUP BY id) t
                    ON t.id=r.id AND t.n=r.build WHERE r.digest IS NOT NULL""")
    )
    delta = {
        "batch": uuid4().hex,
        "initial": not prior,
        "added": 0,
        "changed": 0,
        "absent": 0,
        "examples": [],
        "branches": transitions(before, stats["lifecycle"]) if prior else [],
    }
    when = datetime.now(UTC).isoformat(timespec="seconds")
    with db:
        build = db.execute(
            "INSERT INTO builds VALUES(NULL,?,?,?,?,?,?,?)",
            (
                when,
                mode or stats["mode"],
                len(records),
                pack(stats["history"]),
                pack(
                    dict(
                        references=stats["references"],
                        sources=stats["sources"],
                        source_catalog=stats.get("source_catalog", []),
                        warnings=stats["warnings"],
                    )
                ),
                pack(stats["lifecycle"]),
                "{}",
            ),
        ).lastrowid

        def versions():
            for t in records:
                raw = pack({k: v for k, v in t.items() if k != "assessments"})
                key = t["id"]
                fingerprint = digest(raw)
                previous = old.pop(key, None)
                if previous == fingerprint:
                    continue
                action = "changed" if previous else "added"
                delta[action] += 1
                if prior and len(delta["examples"]) < 8:
                    delta["examples"].append({"id": key, "action": action, "group": t["group"]})
                yield key, build, fingerprint, raw
            for key in old:
                delta["absent"] += 1
                yield key, build, None, None

        db.executemany("INSERT INTO revisions VALUES(?,?,?,?)", versions())
        for kind, ref, ts, raw in publications:
            db.execute(
                "INSERT OR IGNORE INTO publications VALUES(?,?,?,?,?,?)",
                (kind, ref, digest(raw), ts, build, raw),
            )
        db.execute("UPDATE builds SET delta=? WHERE seq=?", (pack(delta), build))
    return {"build": build, "finished": when, **delta}


def assess(db, item):
    """Human evidence is private by default. Pin it to one specific observed record."""
    schema(db)
    required = (
        "id",
        "branch",
        "repo",
        "version",
        "author",
        "decision",
        "backport",
        "adopted",
        "configuration",
        "environment",
        "official",
        "reference",
        "reason",
    )
    if not isinstance(item, dict) or any(
        not isinstance(item.get(k), str) or not item[k].strip() or len(item[k]) > 2000 for k in required
    ):
        raise ValueError("复核字段不完整")
    if item["decision"] not in {"待确认", "受影响", "不受影响", "已修复"}:
        raise ValueError("复核结论不在规定集合内")
    if item["decision"] != "待确认" and any(
        item[k].strip() in ("未知", "待核", "待确认", "不详", "-")
        for k in ("backport", "adopted", "configuration", "environment", "reason", "reference")
    ):
        raise ValueError("依据不完整，请先记录为待确认")
    row = db.execute(
        "SELECT build,payload FROM revisions WHERE id=? ORDER BY build DESC LIMIT 1", (item["id"],)
    ).fetchone()
    if not row or not row[1]:
        raise ValueError("当前情报中不存在该编号")
    record = json.loads(row[1])
    b = item["branch"]
    if b not in record["branches"] + record["possible"] or item["repo"] not in record["repos"]:
        raise ValueError("分支或仓库与当前情报不符")
    if (
        b not in record["branches"]
        and not db.execute(
            "SELECT 1 FROM evidence WHERE id=? AND branch=? AND repo=? AND result='命中' LIMIT 1",
            (item["id"], b, item["repo"]),
        ).fetchone()
    ):
        raise ValueError("未找到该分支与仓库的版本命中证据")
    with db:
        return db.execute(
            "INSERT INTO assessments VALUES(NULL,?,?,?,?,?,?,?,?,?)",
            (
                item["id"],
                b,
                item["repo"],
                item["version"],
                item["decision"],
                item["author"],
                datetime.now(UTC).isoformat(timespec="seconds"),
                pack({k: item[k] for k in required}),
                row[0],
            ),
        ).lastrowid


def latest_decisions(db):
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assessments'"
    ).fetchone():
        return
    for key, b, repo, version, decision, recorded, current in db.execute("""
        SELECT a.id,a.branch,a.repo,a.version,a.decision,a.recorded,a.revision=r.n
        FROM assessments a JOIN (SELECT id,branch,repo,MAX(seq) last FROM assessments
        GROUP BY id,branch,repo) s ON s.last=a.seq
        JOIN (SELECT id,MAX(build) n FROM revisions GROUP BY id) r ON r.id=a.id"""):
        yield dict(
            id=key,
            branch=b,
            repo=repo,
            version=version,
            recorded=recorded,
            decision=decision,
            stale=not current,
            status=decision if current else "证据已变化，需复核",
        )


def public_decisions(db):
    data = {}
    for row in latest_decisions(db):
        data.setdefault(row["id"], []).append(
            " · ".join(row[k] for k in ("branch", "repo", "version", "status", "recorded"))
        )
    return data


def publications(pages, policy, notices, rows=()):
    from governance import at

    for kind, docs in (
        ("公告", pages.values()),
        ("政策与发布说明", policy.values()),
        ("分支通知", notices),
    ):
        for doc in docs:
            if doc:
                yield kind, doc["url"], at(doc.get("ts")), doc["body"]
    for r in rows:
        yield "结构化公告", r["url"] + "#" + r["id"], r["month"], pack(r)


def initialize(storage, records, inventory, checks, stats, docs):
    """Stage an independent SQLite file, then install it only if the path is still unused."""
    from contextlib import closing
    from pathlib import Path
    from tempfile import TemporaryDirectory
    import os

    final = storage.DB
    if final.exists():
        raise ValueError("已有运行数据库，拒绝覆盖")
    final.parent.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=final.parent) as td:
        temp = Path(td) / "seed.db"
        now = time.time()
        with closing(storage.connect(temp)) as db:
            storage.observe(db, records, inventory, now, now)
            storage.store_checks(db, checks)
            result = archive(db, records, stats, docs, "seed")
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("初始化数据库校验失败")
            if db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] != sum(
                stats["checks"].values()
            ):
                raise ValueError("证据行数不一致")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("PRAGMA journal_mode=DELETE")
        os.link(temp, final)
    return result
