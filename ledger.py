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
    if stats.get("inventory_digest"):
        delta["inventory_digest"] = stats["inventory_digest"]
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


def current_inventory(db):
    """Use the snapshot referenced by the build, including A -> B -> A returns."""
    row = db.execute("SELECT delta FROM builds ORDER BY seq DESC LIMIT 1").fetchone()
    identity = json.loads(row[0]).get("inventory_digest") if row else None
    if identity:
        snapshots = db.execute(
            "SELECT digest,snapshot FROM inventory_snapshots WHERE digest=?", (identity,)
        ).fetchall()
    else:
        # Older builds did not record which snapshot they used. Multiple distinct
        # snapshots cannot be disambiguated by their first observation times.
        snapshots = db.execute("SELECT digest,snapshot FROM inventory_snapshots LIMIT 2").fetchall()
    if len(snapshots) != 1 or digest(snapshots[0][1]) != snapshots[0][0]:
        return {}
    return declarations(json.loads(snapshots[0][1]))


def declarations(items):
    inventory = {}
    for item in items:
        pair = item["branch"], item["repo"]
        inventory.setdefault(pair, []).append((item.get("version") or "", item.get("source") or ""))
    return inventory


def review_targets(db, key, inventory=None, preview=None):
    """Return only observed branch/repository pairs with their version and rule evidence."""
    row = db.execute(
        "SELECT build,digest,payload FROM revisions WHERE id=? ORDER BY build DESC LIMIT 1", (key,)
    ).fetchone()
    if not row or not row[2]:
        return {}
    revision, fingerprint, raw = row
    if preview is None:
        record = json.loads(raw)
        rows = db.execute(
            """SELECT branch,repo,version,url,component,baseline,method,rule,
                      affected_files,affected_functions,modules,platforms FROM evidence
               WHERE id=? AND result='命中' ORDER BY branch,repo,version,url""",
            (key,),
        )
    else:
        records, evidence_by_id = preview
        record = records.get(key)
        if not record or digest(pack(record)) != fingerprint:
            return {}
        rows = evidence_by_id.get(key, [])
    hits = {}
    for b, repo, *evidence in rows:
        if b in record["possible"] + record["branches"] and repo in record["repos"]:
            hits.setdefault((b, repo), []).append(evidence)
    if inventory is None:
        inventory = current_inventory(db)
    official = record.get("official_targets")
    if official is None:
        # A legacy record with several repositories has lost the row-level pairing.
        repos = record["repos"]
        official = [(b, repos[0]) for b in record["branches"]] if len(repos) == 1 else []
    for b, repo in official:
        # First-party advisories may be outside the third-party inventory.
        declared = (b, repo) in inventory or record.get("kind") == "自身"
        if declared and b in record["branches"] and repo in record["repos"]:
            hits.setdefault((b, repo), [])
    pairs = {}
    for pair, rules in hits.items():
        declared = sorted(set(inventory.get(pair, [])))
        versions = sorted({v for v, *_ in rules if v} or {v for v, _ in declared if v})
        urls = [url for _, url, *_ in rules] + [url for _, url in declared]
        refs = [x for x in [*urls, *record.get("links", [])] if isinstance(x, str) and x.startswith("https://")]
        # Ignore ordering, unrelated repositories and poll timestamps.
        basis = [key, pair, revision, fingerprint, declared, sorted({pack(rule) for rule in rules})]
        pairs[pair] = dict(
            versions=versions,
            version=" / ".join(versions)[:2000] or "待确认",
            reference=" ".join(list(dict.fromkeys(refs))[:4])[:2000] or "待确认",
            token=digest(pack(basis)),
            revision=revision,
        )
    return pairs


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
        for k in ("version", "backport", "adopted", "configuration", "environment", "reason", "reference")
    ):
        raise ValueError("依据不完整，请先记录为待确认")
    b = item["branch"]
    target = review_targets(db, item["id"]).get((b, item["repo"]))
    if target is None:
        raise ValueError("当前情报缺少该分支与仓库的命中证据或公告清单关联")
    if "_basis" in item:
        if item["_basis"] != target["token"]:
            raise ValueError("证据已变化，请重新生成模板并核对版本与规则")
    elif target["versions"] and item["version"] not in [target["version"], *target["versions"]]:
        raise ValueError("旧表单的版本与当前证据不符，请重新生成模板并核对实际版本")
    basis = {k: item[k] for k in required}
    basis["_basis"] = target["token"]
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
                pack(basis),
                target["revision"],
            ),
        ).lastrowid


def latest_decisions(db, key=None, *, offline=None):
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='assessments'"
    ).fetchone():
        return
    entries = db.execute("""
        SELECT a.id,a.branch,a.repo,a.version,a.decision,a.recorded,a.revision,a.basis
        FROM assessments a JOIN (SELECT id,branch,repo,MAX(seq) last FROM assessments
        WHERE ? IS NULL OR id=? GROUP BY id,branch,repo) s ON s.last=a.seq
        ORDER BY a.id,a.branch,a.repo""", (key, key)).fetchall()
    if not entries:
        return
    preview = None
    if offline is None:
        inventory = current_inventory(db)
    else:
        # Compare the fresh read-only export with the private review, without
        # replacing the online evidence table or advancing any checkpoints.
        records, inv, checks = offline
        inventory = declarations(inv)
        reviewed = {row[0] for row in entries}
        evidence_by_id = {}
        for h in checks:
            if h["id"] in reviewed and h["result"] == "命中":
                evidence_by_id.setdefault(h["id"], []).append((
                    h["branch"], h["repo"], h["version"], h["url"], h["component"],
                    h["baseline"], h["method"], h["rule"], pack(h["affected_files"]),
                    pack(h["affected_functions"]), pack(h["modules"]), pack(h["platforms"]),
                ))
        preview = records, evidence_by_id
    previous = None
    targets = {}
    for code, b, repo, version, decision, recorded, revision, raw in entries:
        if code != previous:
            targets = review_targets(db, code, inventory, preview)
            previous = code
        target = targets.get((b, repo))
        token = json.loads(raw).get("_basis")
        current = target is not None and revision == target["revision"] and (
            token == target["token"] if token else version in [target["version"], *target["versions"]]
        )
        yield dict(
            id=code,
            branch=b,
            repo=repo,
            version=version,
            recorded=recorded,
            decision=decision,
            stale=not current,
            status=decision if current else "证据已变化，需复核",
        )


def public_decisions(db, key=None, *, offline=None):
    data = {}
    for row in latest_decisions(db, key, offline=offline):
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
            stats["inventory_digest"] = storage.observe(db, records, inventory, now, now)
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
