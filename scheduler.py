"""Short polling pass. On source changes, refresh the full evidence model from cached slow sources."""

import hashlib
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import date

import advisory_feeds
import bulletins
import collect
import cvelist
import dashboard
import gitcode_watch
import routing
import sources
import storage
from collect import CACHE, OUT, dump, issues, load, save
from dashboard import GROUPS, SHARD_SIZE

CHECK = CACHE / "poll.json"


def incomplete_sources():
    return sorted(k for k, v in sources.telemetry().items() if v["failed"] or v["deferred"])


def change_summary(message):
    missing = incomplete_sources()
    if missing:
        return "采集不完整，以下来源有请求失败或延后：" + "、".join(missing) + "\n" + message
    return message


def degraded_inputs(*, ignore_month=False):
    # Cached optional metadata must not indefinitely suspend daily digests.
    optional = {
        # Only failure of both Release SIG endpoints raises a global warning.
        "Release-SIG",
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
    unresolved = any(not ignore_month or issue != collect.MONTH_WARNING for issue in issues)
    return unresolved or any(v["failed"] for k, v in sources.stats.items() if k not in optional)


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
        [(x["link"], x["ids"], x.get("title"), x.get("date")) for x in mail],
        [(x["month"], x["status"], x["only_en"]) for x in english],
        [
            (x["source"], x["key"], x["date"], x["title"], x["ids"], x["url"], x["own"], x["topic"])
            for x in events
            if x
        ],
    ]
    return hashlib.sha256(storage.pack(obj).encode()).hexdigest()


def valid_months(summary):
    return isinstance(summary, dict) and type(summary.get("months")) is int and summary["months"] > 0


def save_baseline(summary):
    """Save only after the report has been exported, independently of poll.json."""
    data = {key: summary[key] for key in ("months", "as_of", "latest", "latency")}
    if "bulletin_months" in summary:
        data["bulletin_months"] = summary["bulletin_months"]
    digest = hashlib.sha256(storage.pack(data).encode()).hexdigest()
    dump(CHECK.with_name("report-baseline.json"), {"data": data, "sha256": digest})


def verified_baseline():
    try:
        saved = load(CHECK.with_name("report-baseline.json"), {})
    except ValueError:
        return {}
    data = saved.get("data") if isinstance(saved, dict) else None
    if valid_months(data) and saved.get("sha256") == hashlib.sha256(storage.pack(data).encode()).hexdigest():
        return data
    return {}


def previous_poll():
    """Reuse an export only if both local and HTTP dashboard views still exist."""
    if not storage.DB.is_file() or not (OUT / "records.json").is_file():
        return None
    try:
        prev = load(CHECK, {})
        last = load(OUT / "last_poll.json", {})
        summary = load(OUT / "summary.json", {})
    except ValueError:
        return None
    if not isinstance(prev, dict) or not prev.get("signature") or not isinstance(prev.get("branches"), list):
        return None
    if not valid_months(summary) or not isinstance(last, dict) or not last or last.get("failed"):
        return None
    if summary["months"] < verified_baseline().get("months", 0):
        return None
    # A process kill can bypass record_failure even if every old filename is still present.
    import operations

    try:
        latest = dashboard.query(storage.DB, operations.snapshot)
        if dashboard.publication(OUT, latest)["state"] != "aligned":
            return None
    except (OSError, sqlite3.Error, ValueError):
        return None
    shards = summary.get("shards")
    queue = summary.get("sources", {}).get("CVE-upstream", {}).get("queue")
    if queue is not None:
        count = queue.get("total") if isinstance(queue, dict) else None
        parts = summary.get("queue_parts")
        if (type(count) is not int or count < 0 or not isinstance(parts, list)
                or len(parts) != (count + SHARD_SIZE - 1) // SHARD_SIZE
                or not (OUT / "upstream_queue.csv").is_file()):
            return None
        for i, name in enumerate(parts):
            if name != f"data/queue-{i}" or not all(
                    (OUT / (name + ext)).is_file() for ext in (".js", ".json")):
                return None
    if not (OUT / "index.html").is_file() or not isinstance(shards, dict) or shards.keys() != GROUPS.keys():
        return None
    groups = summary.get("groups")
    inventory = summary.get("inventory")
    if not isinstance(groups, dict) or not isinstance(inventory, dict):
        return None
    for group, key in GROUPS.items():
        names = shards[group]
        count = inventory.get("entries") if key == "inventory" else groups.get(group, 0)
        if type(count) is not int or count < 0 or not isinstance(names, list):
            return None
        if len(names) != (count + SHARD_SIZE - 1) // SHARD_SIZE:
            return None
        for i, stem in enumerate(names):
            if stem != f"data/{key}-{i}":
                return None
            if not all((OUT / (stem + ext)).is_file() for ext in (".json", ".js")):
                return None
    return prev


def upstream_due(summary):
    """A previous export may predate the per-reason queue counters."""
    counter = summary.get("sources", {}).get("CVE-upstream", {})
    queue = counter.get("queue")
    if not isinstance(queue, dict):
        return bool(counter.get("deferred") or counter.get("failed"))
    due = queue.get("next_due")
    return bool(queue.get("pending") and type(due) in (float, int) and due <= time.time())


def fast(channels, report):
    start = time.time()
    prev = previous_poll()
    if not prev:
        return report(False, channels)
    sources.stats.clear()
    collect.observations.clear()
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
    changed = prev["signature"] != sig or summary.get("offline")
    window = summary.get("bulletin_window")
    if window and not changed:
        index = load(collect.CACHE / "security/master/zh/security-disclosure/README.md.json", {})
        current = collect.bulletin_window(pages, index, date.today(), start)
        changed = current != window
    if changed or upstream_due(summary):
        print("快流发现输入变动" if changed else "上游编号补查到期", "复用慢流缓存重算", flush=True)
        return report(False, channels, True, (pages, english, mail, months, community, events, start))
    if window and collect.needs_month_warning(window):
        issues.append(collect.MONTH_WARNING)
    if missing_index:
        issues.append("未安装 CVE List 基线，可运行 python cvelist.py --bootstrap")
    dashboard.begin(OUT)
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
            "sources": sources.telemetry(),
            "warnings": issues,
        }
        info["view"] = summary["view_id"]
        info["run"] = storage.log_run(db, start, time.time(), "fast", info["sources"], issues)
        dump(OUT / "last_poll.json", info)
        message = change_summary("本轮快流已获取的数据无变化，沿用上次完整筛选。")
        save(OUT / "changes.txt", message.encode("utf-8-sig"))
        dashboard.finish(OUT, summary, info["run"])
        print(message, info["seconds"], "秒", issues, flush=True)
        return info
    finally:
        db.close()


def record_failure(start, mode, exc):
    # Never write exception text, request arguments or destination URLs to public files.
    notice = f"本轮采集失败（{type(exc).__name__}），结果可能不完整，下轮将重新采集"
    end = time.time()
    info = {
        "mode": mode, "time": sources.iso(end), "seconds": round(end - start, 3),
        "failed": True, "warnings": [notice],
    }
    try:
        dump(OUT / "last_poll.json", info)
        dump(OUT / "publication.json", {"failed": True})
        save(OUT / "changes.txt", notice.encode("utf-8-sig"))
    except OSError as err:
        print(sources.iso(), type(err).__name__, "未能更新采集失败提示", flush=True)
    try:
        with closing(storage.connect()) as db:
            storage.log_run(db, start, end, mode, sources.telemetry(), [notice], failed=True)
    except (OSError, sqlite3.Error) as err:
        print(sources.iso(), type(err).__name__, "未能记录采集失败轮次", flush=True)


def run_once(args, report, full):
    start = time.time()
    # Even an exception during fast-pass preflight must not inherit earlier observations.
    sources.stats.clear()
    collect.observations.clear()
    try:
        return report(args.offline, args.send) if full else fast(args.send, report)
    except Exception as exc:
        if not args.offline:
            record_failure(start, "full" if full else "fast", exc)
        raise


def loop(args, report):
    full_due = 0
    while True:
        started = time.monotonic()
        try:
            with single_writer():
                full = not args.fast and (not args.watch or started >= full_due)
                info = run_once(args, report, full)
                if full:
                    full_due = started + 6 * 3600
                if not args.watch:
                    return int(bool(info["warnings"]))
        except Exception as exc:
            if not args.watch:
                raise
            full_due = 0
            print(sources.iso(), type(exc).__name__, "本轮异常，下轮重试", flush=True)
        time.sleep(max(1, args.watch * 60 - (time.monotonic() - started)))
