"""Short polling pass. On source changes, refresh the full evidence model from cached slow sources."""

import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date

import advisory_feeds
import bulletins
import collect
import cvelist
import gitcode_watch
import routing
import sources
import storage
from collect import CACHE, OUT, dump, issues, load, save

CHECK = CACHE / "poll.json"


def incomplete_sources():
    return sorted(k for k, v in sources.stats.items() if v.get("failed") or v.get("deferred"))


def change_summary(message):
    missing = incomplete_sources()
    if missing:
        return "采集不完整，以下来源有请求失败或延后：" + "、".join(missing) + "\n" + message
    return message


def degraded_inputs():
    # Cached optional metadata must not indefinitely suspend daily digests.
    optional = {
        "AVD",
        "embedded",
        "recursive",
        "commits",
        "gitcode",
        "CVE-upstream",
        "GHSA-detail",
        "GHSA-search",
        "OSCS",
        "GHSA",
        "Chrome",
        "watchvuln",
    }
    return bool(issues) or any(v["failed"] for k, v in sources.stats.items() if k not in optional)


@contextmanager
def single_writer():
    CACHE.mkdir(exist_ok=True)
    with (CACHE / "writer.lock").open("a+b") as f:
        f.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def signature(pages, english, mail, community, events, tag):
    obj = [
        date.today().isoformat(),
        tag,
        [(m, p["body"]) for m, p in sorted(pages.items())],
        sorted((x["id"], x["state"], x["title"], x["ref"], x["ids"], x["declared"]) for x in community),
        [(x["link"], x["ids"]) for x in mail],
        [(x["month"], x["status"], x["only_en"]) for x in english],
        [
            (x["source"], x["key"], x["date"], x["title"], x["ids"], x["url"], x["own"], x["topic"])
            for x in events
            if x
        ],
    ]
    return hashlib.sha256(storage.pack(obj).encode()).hexdigest()


def fast(channels, report):
    start = time.time()
    prev = load(CHECK, {})
    if not prev or not storage.DB.exists() or not (OUT / "records.json").exists():
        return report(False, channels)
    sources.stats.clear()
    issues.clear()
    roots = [p for b in prev["branches"] for p in collect.projects(b, True, True)]
    # A missing baseline cannot apply a release tag. Compare the same empty
    # tag stored by the full pass until the index has actually been installed.
    missing_index = not cvelist.INDEX.is_file()
    with ThreadPoolExecutor(5) as pool:
        a = pool.submit(collect.notices, False, True)
        b = pool.submit(bulletins.archive, False, True)
        c = pool.submit(gitcode_watch.collect, roots, False, 2)
        d = pool.submit(advisory_feeds.gather, False, True)
        e = None if missing_index else pool.submit(cvelist.metadata)
        pages = a.result()
        english = bulletins.bilingual(pages, False, True)
        mail, months = b.result()
        community = c.result()
        events = d.result()
        tag = e.result().get("tag_name", "") if e else ""
    sig = signature(pages, english, mail, community, events, tag)
    summary = load(OUT / "summary.json", {})
    if prev["signature"] != sig or summary.get("offline"):
        print("快流发现输入变动，复用慢流缓存重算", flush=True)
        return report(False, channels, True, (pages, english, mail, months, community, events, start))
    if missing_index:
        issues.append("未安装 CVE List 基线，可运行 python cvelist.py --bootstrap")
    db = storage.connect()
    try:
        if channels:
            records = load(OUT / "records.json")
            # A quick poll does not revalidate the slow sources behind records.json.
            degraded = degraded_inputs() or prev.get("degraded", bool(summary.get("warnings")))
            pending = prev.get("corrections", [])
            last = db.execute("SELECT MAX(seq) FROM delivery_logs").fetchone()[0]
            for ch in dict.fromkeys(channels):
                print(ch, routing.deliver(db, records + pending, ch, degraded=degraded), flush=True)
            if last != db.execute("SELECT MAX(seq) FROM delivery_logs").fetchone()[0]:
                import dashboard
                import reporting
                from monitor import table

                metrics, deliveries = storage.metrics(db)
                reporting.export_delivery(table, deliveries)
                summary["latency"] = metrics
                dashboard.render(summary, records)
                dump(OUT / "summary.json", summary)
        info = {
            "mode": "fast",
            "time": sources.iso(),
            "seconds": round(time.time() - start, 3),
            "changed": False,
            "tag": tag,
            "sources": sources.stats,
            "warnings": issues,
        }
        storage.log_run(db, start, time.time(), "fast", sources.stats, issues)
        dump(OUT / "last_poll.json", info)
        message = change_summary("本轮快流已获取的数据无变化，沿用上次完整筛选。")
        save(OUT / "changes.txt", message.encode("utf-8-sig"))
        print(message, info["seconds"], "秒", issues, flush=True)
        return info
    finally:
        db.close()


def loop(args, report):
    full_due = 0
    while True:
        started = time.monotonic()
        try:
            with single_writer():
                full = not args.fast and (not args.watch or started >= full_due)
                if full:
                    info = report(args.offline, args.send)
                    full_due = started + 6 * 3600
                else:
                    info = fast(args.send, report)
                if not args.watch:
                    return int(bool(info["warnings"]))
        except Exception as exc:
            if not args.watch:
                raise
            print(sources.iso(), type(exc).__name__, "本轮异常，下轮重试", flush=True)
        time.sleep(max(1, args.watch * 60 - (time.monotonic() - started)))
