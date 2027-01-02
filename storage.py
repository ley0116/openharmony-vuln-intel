"""SQLite history of observations and platform acknowledgements. No webhook credentials."""

import hashlib
import json
import sqlite3
import statistics
from datetime import UTC, datetime

from collect import BASE

DB = BASE / "state" / "monitor.sqlite3"


def connect(path=DB):
    path.parent.mkdir(exist_ok=True, parents=True)
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    db.executescript("""
    PRAGMA journal_mode=WAL;
    PRAGMA busy_timeout=15000;
    CREATE TABLE IF NOT EXISTS vulnerabilities(
      id TEXT PRIMARY KEY, priority TEXT, category TEXT, published_at REAL, first_seen_at REAL NOT NULL,
      screened_at REAL NOT NULL, notified_at REAL, last_seen_at REAL NOT NULL, fingerprint TEXT, record TEXT);
    CREATE TABLE IF NOT EXISTS inventory_snapshots(
      digest TEXT PRIMARY KEY, fetched_at REAL, declarations INTEGER, snapshot TEXT);
    CREATE TABLE IF NOT EXISTS source_runs(
      seq INTEGER PRIMARY KEY, started_at REAL, finished_at REAL, mode TEXT, source TEXT, status TEXT, details TEXT);
    CREATE INDEX IF NOT EXISTS runs_source_seq ON source_runs(source,seq);
    CREATE TABLE IF NOT EXISTS delivery_logs(
      seq INTEGER PRIMARY KEY, channel TEXT, batch TEXT, event_id TEXT, kind TEXT, requested_at REAL, notified_at REAL,
      outcome TEXT, detail TEXT, delta_total REAL, delta_sys REAL, delta_screen REAL);
    CREATE TABLE IF NOT EXISTS evidence(
      id TEXT, branch TEXT, repo TEXT, component TEXT, version TEXT, baseline TEXT, method TEXT, result TEXT, rule TEXT,
      affected_files TEXT, affected_functions TEXT, modules TEXT, platforms TEXT, url TEXT);
    CREATE INDEX IF NOT EXISTS evidence_idx ON evidence(id);
    CREATE INDEX IF NOT EXISTS deliveries_idx ON delivery_logs(channel,notified_at);
    CREATE TABLE IF NOT EXISTS channels(name TEXT PRIMARY KEY, baseline_at REAL, digest_day TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS routing(channel TEXT, id TEXT, fingerprint TEXT,priority TEXT, sent INTEGER,
      PRIMARY KEY(channel,id));
    -- A later digest or downgrade must not erase an acknowledged immediate alert.
    CREATE TABLE IF NOT EXISTS open_alerts(channel TEXT, id TEXT, PRIMARY KEY(channel,id));
    INSERT OR IGNORE INTO open_alerts SELECT channel,id FROM routing
      WHERE sent=1 AND priority IN ('P0','P1');
    CREATE TABLE IF NOT EXISTS digest_queue(channel TEXT,id TEXT, added_at REAL,PRIMARY KEY(channel,id));
    """)
    return db


def pack(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def ts(text):
    if not isinstance(text, str) or "T" not in text:
        return None
    try:
        d = datetime.fromisoformat(text)
        return d.timestamp() if d.tzinfo else None
    except (OverflowError, ValueError):
        return None


def iso(t):
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="milliseconds") if t is not None else ""


def publication(t):
    # Do not invent an exact date from a bulletin month or a date-only advisory.
    values = [*t.get("disclosure_dates", []), *(r.get("date") for r in t.get("related_issues", []))]
    dates = [v for v in map(ts, values) if v is not None]
    return min(dates) if dates else None


def observe(db, items, inv, at, screened):
    raw = pack(inv)
    inventory_digest = hashlib.sha256(raw.encode()).hexdigest()
    with db:
        db.execute(
            "INSERT OR IGNORE INTO inventory_snapshots VALUES (?,?,?,?)",
            (inventory_digest, at, len(inv), raw),
        )

        def rows():
            for t in items:
                s = pack(t)
                yield (
                    t["id"],
                    t["priority"],
                    t["group"],
                    publication(t),
                    at,
                    screened,
                    screened,
                    hashlib.sha256(s.encode()).hexdigest(),
                    s,
                )

        db.executemany(
            """INSERT INTO vulnerabilities
          (id,priority,category,published_at,first_seen_at,screened_at,last_seen_at,fingerprint,record)
          VALUES (?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET
          published_at=CASE WHEN published_at IS NULL OR excluded.published_at < published_at
                            THEN excluded.published_at ELSE published_at END,
          screened_at=CASE WHEN priority!=excluded.priority OR category!=excluded.category
                           THEN excluded.screened_at ELSE screened_at END,
          priority=excluded.priority,category=excluded.category,last_seen_at=excluded.last_seen_at,
          fingerprint=excluded.fingerprint,record=excluded.record""",
            rows(),
        )
    return inventory_digest


def store_checks(db, checks):
    def rows():
        for h in checks:
            yield (
                h["id"],
                h["branch"],
                h["repo"],
                h["component"],
                h["version"],
                h["baseline"],
                h["method"],
                h["result"],
                h["rule"],
                pack(h["affected_files"]),
                pack(h["affected_functions"]),
                pack(h["modules"]),
                pack(h["platforms"]),
                h["url"],
            )

    with db:
        db.execute("DELETE FROM evidence")
        db.executemany("INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows())


def latest_upstream(db, now=None):
    row = db.execute(
        """SELECT finished_at, mode, details FROM source_runs
           WHERE source='CVE-upstream' AND finished_at <= ? ORDER BY seq DESC LIMIT 1""",
        (float('inf') if now is None else now,),
    ).fetchone()
    if not row:
        return None
    finished, mode, details = row
    # Do not export URLs, errors or arbitrary fields from stored telemetry.
    try:
        raw = json.loads(details)
    except (TypeError, ValueError):
        return None
    queue = raw.get("queue") if isinstance(raw, dict) else None
    keys = ("total", "confirmed", "absent", "pending", "budget_wait", "backoff", "failed", "limited")
    if not isinstance(queue, dict) or not all(type(queue.get(k)) is int and queue[k] >= 0 for k in keys):
        return None
    return {
        "time": datetime.fromtimestamp(finished, UTC).isoformat(timespec="seconds"),
        "mode": mode,
        "queue": {k: queue[k] for k in keys},
    }


def details(raw):
    try:
        row = json.loads(raw)
        if isinstance(row, dict):
            return row
    except (TypeError, ValueError):
        pass
    return {}


def polls(db, *, limit=12, full=False, since=None, until=None):
    """A log_run transaction ends with an overall row, even for duplicate timestamps."""
    query = """
        SELECT a.seq,a.started_at,a.finished_at,a.mode,a.status,a.details,
               COALESCE((SELECT MAX(b.seq) FROM source_runs b
                         WHERE b.source='overall' AND b.seq<a.seq),0)
        FROM source_runs a WHERE a.source='overall' AND (?=0 OR a.mode='full')
          AND (? IS NULL OR a.started_at>=?) AND (? IS NULL OR a.started_at<=?)
        ORDER BY a.seq DESC LIMIT ?"""
    for seq, start, end, mode, status, raw, previous in db.execute(
        query, (int(full), since, since, until, until, limit)
    ):
        meta = details(raw)
        counters = {}
        partial = status != "ok" or not meta
        for name, state, data in db.execute(
            """SELECT source,status,details FROM source_runs
               WHERE seq>? AND seq<? AND started_at=? AND finished_at=? AND mode=? ORDER BY seq""",
            (previous, seq, start, end, mode),
        ):
            counters[name] = details(data)
            partial |= state != "ok" or not counters[name]
        state = "failed" if meta.get("failed") is True else "degraded" if partial else "ok"
        yield dict(seq=seq, start=start, end=end, mode=mode, state=state, sources=counters,
                   warnings=len(meta["warnings"]) if isinstance(meta.get("warnings"), list) else None)


def log_run(db, start, end, mode, sources, warnings, *, failed=False):
    overall = {"warnings": warnings, "seconds": round(end - start, 3), "failed": failed}
    with db:
        for name, row in [*sources.items(), ("overall", overall)]:
            state = (
                "degraded" if row.get("failed") or row.get("deferred") or row.get("warnings") else "ok"
            )
            cursor = db.execute(
                "INSERT INTO source_runs(started_at,finished_at,mode,source,status,details) VALUES(?,?,?,?,?,?)",
                (start, end, mode, name, state, pack(row)),
            )
    return cursor.lastrowid  # The overall row identifies this poll, including unchanged fast polls.


def log_send(db, channel, batch, kind, items, start, end, error=""):
    for t in items:
        row = db.execute(
            "SELECT published_at,first_seen_at,screened_at FROM vulnerabilities WHERE id=?", (t["id"],)
        ).fetchone()

        def diff(k, row=row):
            if end and row and row[k] is not None and end >= row[k]:
                return round(end - row[k], 3)
            return None

        db.execute(
            """INSERT INTO delivery_logs(channel,batch,event_id,kind,requested_at,notified_at,
                        outcome,detail,delta_total,delta_sys,delta_screen) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                channel,
                batch,
                t["id"],
                kind,
                start,
                end,
                "ack" if end else "error",
                error,
                diff("published_at"),
                diff("first_seen_at"),
                diff("screened_at"),
            ),
        )
        if end:
            db.execute(
                "UPDATE vulnerabilities SET notified_at=COALESCE(notified_at,?) WHERE id=?",
                (end, t["id"]),
            )


def metrics(db):
    rows = db.execute("SELECT * FROM delivery_logs ORDER BY seq DESC LIMIT 5000").fetchall()
    out = []
    for row in rows:
        out.append(
            {
                **dict(row),
                "requested_at": iso(row["requested_at"]),
                "notified_at": iso(row["notified_at"]),
            }
        )
    metrics = {}
    for ch in ("feishu", "qq"):
        selected = [r for r in rows if r["channel"] == ch]
        sent = {r["batch"] for r in selected if r["outcome"] == "ack"}
        all_ = {r["batch"] for r in selected}
        m = {
            "attempts": len(all_),
            "acks": len(sent),
            "success_pct": round(100 * len(sent) / len(all_), 1) if all_ else None,
        }
        for key in ("delta_sys", "delta_total"):
            times = [
                r[key]
                for r in selected
                if r[key] is not None
                and r["kind"] in ("P0", "P1", "月报", "合并", "Chromium/ArkWeb 上游批次预警")
            ]
            m[key + "_median"] = round(statistics.median(times), 3) if times else None
            m[key + "_max"] = max(times, default=None)
        metrics[ch] = m
    return metrics, out
