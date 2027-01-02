"""Small public resources, optional misses, source telemetry and per-host cooldown."""

import hashlib
import threading
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

import requests

from collect import CACHE, dump, get, load

stats = {}
cooldown = {}
last_request = {}
guard = threading.Lock()
COUNTS = ("success", "cached", "failed", "deferred", "absent")


def telemetry():
    """Freeze only this poll's counters. Never include raw request errors in public files."""
    from collect import observations

    result = {}
    for name, item in {**stats, **observations}.items():
        row = {field: item.get(field, 0) for field in COUNTS}
        for field in ("requests", "last_success", "queue"):
            if field in item:
                row[field] = item[field]
        if any(row.values()):
            result[name] = row
    return result


def counters(name):
    return stats.setdefault(
        name,
        {"requests": 0, "success": 0, "cached": 0, "absent": 0,
         "failed": 0, "deferred": 0, "errors": []},
    )


def track(name, mode, url="", *, fetched=None):
    with guard:
        item = counters(name)
        item[mode] += 1
        if fetched:
            item["last_success"] = max(item.get("last_success", ""), iso(fetched))
        if mode == "failed" and url not in item["errors"] and len(item["errors"]) < 5:
            item["errors"].append(url)


def cachepath(name, url):
    return CACHE / "public" / name / (hashlib.sha256(url.encode()).hexdigest() + ".json")


def cached_response(name, url):
    """Do not reuse an unrelated or partial CVE response as evidence for this ID."""
    if name != "CVE-upstream":
        return load(cachepath(name, url), {})
    try:
        row = load(cachepath(name, url), {})
    except ValueError:
        return {}
    if not isinstance(row, dict) or row.get("url") != url:
        return {}
    ts = row.get("ts")
    if type(ts) not in (int, float) or not 0 < ts <= time.time():
        return {}
    if row.get("ok") is False and row.get("value") is None:
        return row
    if row.get("ok") is True and row.get("value") in ("PUBLISHED", "RESERVED", "REJECTED"):
        return row
    return {}


def stamp(name, url):
    return cached_response(name, url).get("ts", 0)


def resource(
    name, url, offline=False, ttl=86400, kind="text", timeout=10, *, outcome=None, transform=None
):
    path = cachepath(name, url)
    old = cached_response(name, url)
    domain = urlsplit(url).hostname
    now = time.time()

    def mark(mode):
        stamp = now if mode == "success" else old.get("ts") if old.get("ok") else None
        track(name, mode, url, fetched=stamp)
        if outcome is not None:
            outcome.append(mode)

    if offline or old and now - old.get("ts", 0) < ttl:
        mark("cached" if old.get("ok") else "absent")
        return old.get("value")
    if now >= cooldown.get(domain, 0):
        if domain == "api.gitcode.com":
            with guard:
                wait = max(0, last_request.get(domain, 0) + 0.82 - time.monotonic())
                last_request[domain] = time.monotonic() + wait
            if wait:
                time.sleep(wait)
        if time.time() < cooldown.get(domain, 0):
            mark("deferred")
            return old.get("value")
        track(name, "requests")
        try:
            r = get(url, timeout)
            if r.status_code in (404, 410) and not old.get("ok"):
                dump(path, {"ok": False, "ts": now, "url": url})
                mark("absent")
                return None
            if r.status_code == 429 or (
                r.status_code == 403 and r.headers.get("X-RateLimit-Remaining") == "0"
            ):
                retry = str(r.headers.get("Retry-After", ""))
                cooldown[domain] = time.time() + (
                    max(90, min(3600, int(retry))) if retry.isdigit() else 90
                )
            r.raise_for_status()
            if not 200 <= r.status_code < 300:
                raise ValueError("unexpected redirect")
            value = r.json() if kind == "json" else r.content.decode("utf-8-sig", "replace")
            if kind != "json" and not value.strip():
                raise ValueError
            if transform:
                value = transform(value)
            dump(path, {"ok": True, "ts": now, "url": url, "value": value})
            mark("success")
            return value
        except (requests.RequestException, ValueError, OSError, KeyError, TypeError):
            pass
        mark("failed")
    else:
        mark("deferred")
    return old.get("value")


def iso(ts=None):
    return datetime.fromtimestamp(ts or time.time(), UTC).isoformat(timespec="seconds")
