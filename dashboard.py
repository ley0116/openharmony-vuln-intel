"""Small first view, lazy category data and an optional loopback-only static server."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from functools import partial
from http.client import HTTPConnection, HTTPException
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from collect import BASE, OUT, save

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


def export(stats, records, inv):
    shards = {}
    for group, key in GROUPS.items():
        rows = inv if key == "inventory" else [x for x in records if x["group"] == group]
        names = []
        for i in range(0, len(rows), SHARD_SIZE):
            stem = f"data/{key}-{i // SHARD_SIZE}"
            raw = js(rows[i : i + SHARD_SIZE])
            save(OUT / (stem + ".json"), raw.encode())
            save(OUT / (stem + ".js"), ("window.ohReceive(" + js(stem) + "," + raw + ");").encode())
            names.append(stem)
        shards[group] = names
    stats["shards"] = shards
    stats["kinds"] = sorted({x["kind"] for x in records})
    stats["channels"] = sorted({p["channel"] for p in inv})
    render(stats, records)


def render(stats, records):
    sample = [r for r in records if r["group"] == "维护分支公告"][:25]
    text = (BASE / "dashboard.html").read_text(encoding="utf8")
    payload = js([stats, sample])
    if len(payload.encode()) > 240000:
        payload = js([stats, []])
    save(OUT / "index.html", text.replace("/*DATA*/", payload).encode())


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
    """Two read-only views. No database, raw error or review attachments are served."""

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in ("/api/status", "/api/history"):
            return super().do_GET()
        import operations
        import storage

        body = {"available": False}
        if storage.DB.is_file():
            try:
                read = operations.snapshot
                if url.path == "/api/history":
                    key = parse_qs(url.query).get("id", [""])[0]
                    if not key or len(key) > 200:
                        self.send_error(400)
                        return

                    read = partial(operations.timeline, key=key)

                body.update(query(storage.DB, read), available=True)
            except (sqlite3.Error, OSError, ValueError):
                pass
        data = js(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(port=8765):
    handler = partial(Reader, directory=str(OUT))
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
        print("http://127.0.0.1:" + str(server.server_port) + "/", flush=True)
        server.serve_forever()


def ready(port=8765):
    """Check both the exported view and the live database over loopback only."""
    def fetch(path):
        with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as conn:
            conn.request("GET", path)
            with conn.getresponse() as res:
                if res.status != 200:
                    raise ValueError("dashboard unavailable")
                return res.read(1024 * 1024)

    try:
        if b'id="dbStatus"' not in fetch("/index.html"):
            return False
        data = json.loads(fetch("/api/status"))
        return (
            isinstance(data, dict)
            and data.get("available") is True
            and isinstance(data.get("builds"), list)
            and bool(data["builds"])
        )
    except (HTTPException, OSError, ValueError):
        return False


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="检查回环看板首页与数据库是否就绪")
    parser.add_argument("--check", required=True, action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    port = parser.parse_args().port
    if not 1 <= port <= 65535:
        parser.error("端口范围为 1 至 65535")
    if not ready(port):
        raise SystemExit("看板未就绪，请检查端口、首页、数据库读权限和首次初始化")
    print("看板已就绪，首页与数据库可读")
