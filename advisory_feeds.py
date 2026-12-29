"""Public advisory inputs only. A topic mention never establishes an affected release."""

import hashlib
import hmac
import html
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import requests

from collect import BASE, CACHE, dump, load
from feeds import CVE
from gitcode_watch import codes
from sources import resource, track

GH = "https://api.github.com/advisories?per_page=100&sort=updated&direction=desc"
CHROME = "https://chromereleases.googleblog.com/feeds/posts/default?alt=json&max-results=20"
OSCS = "https://www.oscs1024.com/oscs/v1/intelligence/list"
TOPIC = re.compile(
    r"\b(?:openharmony|arkcompiler|arkui|arkweb|arkts|liteos(?:-[am])?|hdf|harmonyos)\b|开源鸿蒙",
    re.IGNORECASE,
)
OWN = re.compile(r"(?<![a-z])openharmony(?![a-z])|开源鸿蒙", re.IGNORECASE)
QUEUE = BASE / "state" / "inbox"
QUEUE_LOCK = threading.Lock()


def clean(value):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", str(value or ""))).split())


def event(source, key, title, url, when="", other=(), severity="", summary=""):
    if not isinstance(url, str) or not url.startswith("https://") or not urlsplit(url).hostname:
        return None
    title = clean(title)[:360]
    refs = list(dict.fromkeys(codes(str(key) + " " + title) + list(other)))
    explicit = sorted({x for x in refs if CVE.fullmatch(x)})
    unique = (explicit or [key])[0]
    if not isinstance(unique, str) or not re.fullmatch(r"[\w.-]{3,120}", unique):
        return None
    return {
        "id": unique,
        "ids": explicit or [key],
        "key": key,
        "title": title,
        "url": url,
        "date": str(when or ""),
        "source": source,
        "own": bool(OWN.search(title + " " + summary)),
        "topic": bool(TOPIC.search(title + " " + summary)),
        "severity": severity,
    }


def watch_event(obj):
    if not isinstance(obj, dict) or obj.get("type") != "watchvuln-vulninfo":
        return None
    c = obj.get("content") or {}
    if not isinstance(c, dict):
        return None
    key = str(c.get("unique_key", ""))
    if not re.fullmatch(r"[\w.-]{3,110}", key):
        return None
    links = [c.get("from")] + list(c.get("references", []) or [])
    url = next((x for x in links if isinstance(x, str) and x.startswith("https://")), None)
    if not url:
        return None
    return event(
        "watchvuln",
        key,
        c.get("title"),
        url,
        c.get("disclosure"),
        codes(str(c.get("cve") or "")),
        c.get("severity"),
        str(c.get("description") or "")[:600],
    )


def webhook(port=8787, bind="127.0.0.1"):
    secret = os.environ.get("OH_INGEST_KEY", "")
    if len(secret) < 24 or not re.fullmatch(r"[A-Za-z0-9_-]+", secret):
        raise ValueError("OH_INGEST_KEY 需至少 24 位字母、数字、下划线或连字符")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if not hmac.compare_digest(self.path.encode(), ("/watch/" + secret).encode()):
                self.send_error(403)
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 1 <= n <= 131072:
                    raise ValueError()
                self.connection.settimeout(6)
                raw = json.loads(self.rfile.read(n))
                evt = watch_event(raw)
                if evt:
                    path = QUEUE / (
                        hashlib.sha256((evt["key"] + evt["url"]).encode()).hexdigest() + ".json"
                    )
                    with QUEUE_LOCK:
                        dump(path, evt)
                elif not isinstance(raw, dict) or raw.get("type") not in (
                    "watchvuln-text",
                    "watchvuln-initial",
                ):
                    raise ValueError()
                self.send_response(204)
                self.end_headers()
            except (ValueError, TypeError, KeyError, OSError):
                self.send_error(400)

    return ThreadingHTTPServer((bind, port), Handler)


def domestic(offline):
    cache = CACHE / "oscs.json"
    data = load(cache, {})
    if not offline and time.time() - data.get("ts", 0) > 1800:
        track("OSCS", "requests")
        try:
            ans = requests.post(OSCS, json={"page": 1, "per_page": 10}, timeout=12)
            ans.raise_for_status()
            rows = ans.json()["data"]["data"]
            if not isinstance(rows, list):
                raise TypeError()
            data = {"ts": time.time(), "rows": rows}
            dump(cache, data)
            track("OSCS", "success")
        except (ValueError, TypeError, KeyError, requests.RequestException):
            track("OSCS", "failed", OSCS)
    else:
        track("OSCS", "cached" if data else "absent")
    for x in data.get("rows", []):
        yield event(
            "OSCS", x.get("mps"), x["title"], x.get("url"), x.get("public_time"), severity=x.get("level")
        )
    # AVD is supplied only by the optional watchvuln bridge or a local JSON export.


def search_page(text):
    """Public GitHub Advisory Database results. Retain metadata only, never page cookies."""
    pattern = r'href="/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})"[^>]*>(.*?)</a>'
    matches = list(re.finditer(pattern, text, re.DOTALL))
    if not matches and not re.search(
        r"no (?:matching )?(?:results|advisories)|0 advisories", text, re.IGNORECASE
    ):
        raise ValueError("GHSA results unavailable")
    rows = []
    for i, m in enumerate(matches):
        tail = text[
            m.end() : min(m.end() + 1650, matches[i + 1].start() if i + 1 < len(matches) else len(text))
        ]
        if "withdrawn" in clean(tail).lower():
            continue
        title = clean(m[2])
        when = re.search(r'<relative-time[^>]*datetime="([^"]+)"', tail)
        severity = re.search(r'title="Severity: ([a-z]+)"', tail, re.IGNORECASE)
        row = event(
            "GHSA",
            m[1],
            title,
            "https://github.com/advisories/" + m[1],
            when[1] if when else "",
            codes(clean(tail)),
            severity[1] if severity else "",
        )
        if row:
            rows.append(row)
    return rows


def keyword_advisories(offline):
    result = {}
    for name in ("OpenHarmony", "LiteOS"):
        url = "https://github.com/advisories?query=" + name
        for row in resource("GHSA-search", url, offline, 86400, transform=search_page) or []:
            result[row["key"]] = row
    return list(result.values())


def github_details(packages, offline):
    """Cross-check already public aliases from OSV under a bounded request budget."""
    from collect import parallel

    pairs = sorted(
        {
            (str(v.get("published", "")), a)
            for _, _, _, aliases, v in packages
            for a in aliases
            if re.fullmatch("GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", a)
        },
        reverse=True,
    )
    ids = list(dict.fromkeys(a for _, a in pairs))[:12]

    def detail(i):
        d = resource("GHSA-detail", "https://api.github.com/advisories/" + i, offline, 86400, "json")
        if not isinstance(d, dict) or d.get("ghsa_id") != i or d.get("withdrawn_at"):
            return None
        return event(
            "GHSA",
            i,
            d.get("summary"),
            d["html_url"],
            d.get("published_at"),
            codes(d.get("cve_id")),
            d.get("severity"),
        )

    return [x for x in parallel(detail, ids) if x]


def gather(offline, quick=False):
    events = []
    docs = resource("GHSA", GH, offline, 1800, "json") or []
    if isinstance(docs, list):
        for d in docs:
            if d.get("withdrawn_at"):
                continue
            events.append(
                event(
                    "GHSA",
                    d["ghsa_id"],
                    d.get("summary"),
                    d["html_url"],
                    d.get("published_at"),
                    codes(d.get("cve_id")),
                    d.get("severity"),
                    str(d.get("description") or "")[:1200],
                )
            )
    chrome = resource("Chrome", CHROME, offline or quick, 21600, "json") or {}
    for post in chrome.get("feed", {}).get("entry", []):
        name = post["title"]["$t"]
        link = next((x["href"] for x in post.get("link", []) if x["rel"] == "alternate"), "")
        ids = codes(clean(post.get("content", {}).get("$t")))
        for i in ids:
            if CVE.fullmatch(i):
                events.append(event("Chrome Releases", i, name, link, post["published"]["$t"]))
    events.extend(domestic(offline or quick))
    events.extend(keyword_advisories(offline or quick))
    for path in sorted(QUEUE.glob("*.json")):
        events.append(load(path))
    # Optional exported watchvuln payloads. No remote URL is evaluated from input.
    for path in sorted((BASE / "inbox").glob("*.json")):
        try:
            obj = load(path)
            events.extend(watch_event(x) for x in (obj if isinstance(obj, list) else [obj]))
        except (TypeError, ValueError, KeyError):
            track("watchvuln", "failed", path.name)
    return [x for x in events if x]


def relevant(events, known, offline):
    path = CACHE / "relevant.json"
    archive = load(path, {})
    for e in events:
        for key in e["ids"]:
            if not (e["topic"] or key in known or e["key"] in known):
                continue
            ident = e["source"] + "/" + e["key"] + "/" + key
            archive[ident] = dict(e, id=key)
    if not offline:
        dump(path, archive)
    return sorted(archive.values(), key=lambda x: (x["date"], x["key"]), reverse=True)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--container", action="store_true")
    opt = parser.parse_args()
    with webhook(opt.port, "0.0.0.0" if opt.container else "127.0.0.1") as server:
        server.serve_forever()
