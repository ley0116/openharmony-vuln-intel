"""Small first view, lazy category data and an optional loopback-only static server."""

import json
import sqlite3
from contextlib import closing
from urllib.parse import parse_qs, urlsplit
from functools import partial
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
                with closing(operations.read_only(storage.DB)) as db:
                    if url.path == "/api/status":
                        result = operations.snapshot(db)
                    else:
                        key = parse_qs(url.query).get("id", [""])[0]
                        if not key or len(key) > 200:
                            self.send_error(400)
                            return
                        result = operations.timeline(db, key)
                    body.update(result, available=True)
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
