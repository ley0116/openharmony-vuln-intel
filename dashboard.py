"""Small first view, lazy category data and an optional loopback-only static server."""

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from functools import partial
from http.client import HTTPConnection, HTTPException
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

from collect import BASE, OUT, dump, load, save

SHARD_SIZE = 500
GROUPS = {
    "维护分支公告": "official",
    "上游初筛": "upstream",
    "内核初筛": "kernel",
    "待复核": "review",
    "历史公告": "history",
    "已拒绝": "rejected",
    "组件": "inventory",
}


def js(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")


def export(stats, records, inv, queue=None):
    digests = {}

    def parts(key, rows):
        names = []
        for i in range(0, len(rows), SHARD_SIZE):
            stem = f"data/{key}-{i // SHARD_SIZE}"
            raw = js(rows[i : i + SHARD_SIZE])
            encoded = raw.encode()
            digests[stem] = hashlib.sha256(encoded).hexdigest()
            save(OUT / (stem + ".json"), encoded)
            script = f"window.ohReceive({js(stem)},{raw},{js(digests[stem])});"
            save(OUT / (stem + ".js"), script.encode())
            names.append(stem)
        return names

    shards = {}
    for group, key in GROUPS.items():
        rows = inv if key == "inventory" else [x for x in records if x["group"] == group]
        shards[group] = parts(key, rows)
    if queue is not None:
        stats["queue_parts"] = parts("queue", queue)
    stats["shards"] = shards
    stats["shard_sha256"] = digests
    data_dir = OUT / "data"
    if data_dir.is_dir():
        for p in data_dir.iterdir():
            if p.is_file() and p.suffix in {".json", ".js"} and f"data/{p.stem}" not in digests:
                p.unlink(missing_ok=True)
    stats["kinds"] = sorted({x["kind"] for x in records})
    stats["channels"] = sorted({p["channel"] for p in inv})
    render(stats, records)


def render(stats, records):
    stats["view_id"] = uuid4().hex
    sample = [r for r in records if r["group"] == "维护分支公告"][:25]
    text = (BASE / "dashboard.html").read_text(encoding="utf8")
    payload = js([stats, sample])
    summary_size = len(json.dumps(stats, ensure_ascii=False, indent=2).encode())
    if len(text.encode()) + len(payload.encode()) + summary_size >= 300000:
        payload = js([stats, []])
    save(OUT / "index.html", text.replace("/*DATA*/", payload).encode())


def begin(output):
    """Invalidate the previous publication before mutating the database or exports."""
    dump(output / "publication.json", {"writing": True})


def finish(output, stats, run=None):
    """Publish last. An interrupted writer leaves an explicitly incomplete view."""
    dump(output / "publication.json", {"view": stats["view_id"], "run": run})


def embedded(html):
    data = html.split("const [s,initial]=", 1)[1].split(";\nconst cache=", 1)[0]
    return json.loads(data)[0]


def publication(output, snapshot):
    """Check one read-only database snapshot against the small static files, never the raw ledger."""
    invalid = {"state": "mismatch"}
    marker = output / "publication.json"
    try:
        stamp = load(marker)
        if stamp is None:
            return {"state": "unverified"}
        if stamp.get("failed"):
            return {"state": "failed"}
        if stamp.get("writing"):
            return {"state": "updating"}
        view = stamp["view"]
        summary = load(output / "summary.json")
        if not re.fullmatch("[0-9a-f]{32}", view) or summary["view_id"] != view:
            return invalid
        if embedded((output / "index.html").read_text(encoding="utf8")) != summary:
            return invalid
        if summary["offline"] and not summary["seeded"]:
            return {"state": "offline", "view": view} if load(marker) == stamp else invalid
        build = snapshot["builds"][0]
        delta = summary["delta"]
        if (
            not build["batch"] or build["batch"] != delta["batch"]
            or build["seq"] != delta["build"] or build["time"] != delta["finished"]
            or build["total"] != summary["records"]
            or build["mode"] != ("seed" if summary["seeded"] else summary["mode"])
        ):
            return invalid
        if summary["seeded"]:
            if snapshot["runs"] or stamp["run"] is not None:
                return invalid
        else:
            poll = load(output / "last_poll.json")
            if poll.get("failed"):
                return {"state": "failed"}
            latest = snapshot["runs"][0]
            if (
                poll["view"] != view or poll["mode"] != latest["mode"]
                or stamp["run"] != latest["seq"] or poll["run"] != latest["seq"]
            ):
                return invalid
        if load(marker) != stamp:
            return {"state": "updating"}
        return {"state": "aligned", "view": view, "build": build["seq"]}
    except (OSError, ValueError, TypeError, LookupError, AttributeError):
        return invalid


def closed_checkpoint(path):
    """An immutable read is only valid if no writer or recovery journal can be missed."""
    for suffix in ("-wal", "-journal"):
        try:
            if Path(str(path) + suffix).stat().st_size:
                raise sqlite3.OperationalError("pending journal")
        except FileNotFoundError:
            pass
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def query(path, read):
    import operations

    try:
        with closing(operations.read_only(path)) as db:
            db.execute("BEGIN")
            return read(db)
    except sqlite3.OperationalError as exc:
        # Once the last writer checkpoints and removes -wal/-shm, mode=ro can
        # fail to create the sidecars on a read-only mount. Never ignore a WAL.
        if getattr(exc, "sqlite_errorcode", 0) & 255 not in (
            sqlite3.SQLITE_READONLY,
            sqlite3.SQLITE_CANTOPEN,
        ):
            raise
    before = closed_checkpoint(path)
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        result = read(db)
    if before != closed_checkpoint(path):
        raise sqlite3.OperationalError("checkpoint changed while reading")
    return result


class Reader(SimpleHTTPRequestHandler):
    """Read-only views. No database, raw error or review attachments are served."""

    def end_headers(self):
        # HTTP dates have second resolution. Two exports can finish in the same second.
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in ("/api/status", "/api/history", "/api/sources"):
            del self.headers["If-Modified-Since"]
            return super().do_GET()
        import operations
        import storage

        body = {"available": False}
        if storage.DB.is_file():
            try:
                read = operations.snapshot
                if url.path == "/api/sources":
                    read = operations.source_history
                elif url.path == "/api/history":
                    key = parse_qs(url.query).get("id", [""])[0]
                    if not key or len(key) > 200:
                        self.send_error(400)
                        return

                    read = partial(operations.timeline, key=key)

                body.update(query(storage.DB, read), available=True)
                if url.path == "/api/status":
                    body["publication"] = publication(Path(self.directory), body)
            except (sqlite3.Error, OSError, ValueError):
                pass
        data = js(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(port=8765):
    handler = partial(Reader, directory=str(OUT))
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
        print("http://127.0.0.1:" + str(server.server_port) + "/", flush=True)
        server.serve_forever()


def ready(port=8765, *, consistent=False):
    """Check both the exported view and the live database over loopback only."""
    def fetch(path):
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as conn:
            conn.request("GET", path)
            with conn.getresponse() as res:
                if res.status != 200:
                    raise ValueError("dashboard unavailable")
                return res.read(1024 * 1024)

    try:
        html = fetch("/index.html").decode()
        if 'id="dbStatus"' not in html:
            return False
        data = json.loads(fetch("/api/status"))
        readable = (
            isinstance(data, dict)
            and data.get("available") is True
            and isinstance(data.get("builds"), list)
            and bool(data["builds"])
        )
        if not readable or not consistent:
            return readable
        status = data["publication"]
        summary = embedded(html)
        return (
            status["state"] == "aligned" and status["view"] == summary["view_id"]
            and status["build"] == summary["delta"]["build"]
            and json.loads(fetch("/summary.json")) == summary
        )
    except (HTTPException, OSError, ValueError, TypeError, LookupError):
        return False


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="检查回环看板首页与数据库是否就绪")
    parser.add_argument("--check", required=True, action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--consistent", action="store_true", help="额外核对写库、首页、摘要及轮询批次")
    parser.add_argument("--wait", type=int, default=0, help="失败时最多重试的秒数，默认只检查一次")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("端口范围为 1 至 65535")
    if not 0 <= args.wait <= 300:
        parser.error("等待时间范围为 0 至 300 秒")
    deadline = time.monotonic() + args.wait
    while not ready(args.port, consistent=args.consistent):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if args.consistent:
                raise SystemExit("未确认批次一致。请检查服务、初始化及导出进度。离线复算不会写库。")
            raise SystemExit("看板未就绪，请检查端口、首页、数据库读权限和首次初始化")
        time.sleep(min(1, remaining))
    print("看板已就绪，写库与页面批次一致" if args.consistent else "看板已就绪，首页与数据库可读")
