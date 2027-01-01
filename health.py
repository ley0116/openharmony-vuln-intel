"""Report only observed collection intervals and real platform receipts. Never send data."""

import argparse
import json
import sqlite3
import time
from contextlib import closing
from itertools import pairwise
from statistics import median

import storage


def summarize(db, now, interval=15):
    start = now - 7 * 86400
    rows = db.execute(
        # Older overall rows only reflect warnings. Include individual source failures
        # and deferrals, counting each run once even when multiple sources failed.
        """SELECT started_at, finished_at, MAX(status != 'ok')
           FROM source_runs WHERE started_at BETWEEN ? AND ?
           GROUP BY started_at, finished_at, mode
           HAVING MAX(source = 'overall') ORDER BY started_at""",
        (start, now),
    ).fetchall()
    times = [r[0] for r in rows]
    points = [start, *times, now]
    gaps = [round(b - a, 2) for a, b in pairwise(points)]
    count_bad = sum(t > interval * 60 * 1.5 for t in gaps)
    snapshot = {
        "as_of_utc": storage.iso(now),
        "collection_7d": {
            "observed_runs": len(rows),
            "degraded_runs": sum(x[2] for x in rows),
            "first_observed_utc": storage.iso(times[0]) if times else None,
            "last_completed_utc": storage.iso(max(r[1] for r in rows)) if rows else None,
            "expected_interval_min": interval,
            "max_gap_including_window_edges_sec": max(gaps),
            "gaps_over_1.5_intervals": count_bad,
            "regular_observations": bool(times and not count_bad),
        },
        "failed_source_calls_7d": {},
        "deferred_source_calls_7d": {},
        "upstream": storage.latest_upstream(db, now),
        "receipts_72h": {},
        "note": (
            "时间窗含两端。七天延后次数可重复计入同一编号，最近待补查数见 upstream.queue.pending。"
            "轮次间距只能检查缺报，零崩溃需要另查宿主日志。无批次时送达率和时延留空。"
        ),
    }
    for source, details in db.execute(
        "SELECT source,details FROM source_runs WHERE source!='overall' AND status='degraded' AND started_at BETWEEN ? AND ?",
        (start, now),
    ):
        for mode in ("failed", "deferred"):
            counts = snapshot[mode + "_source_calls_7d"]
            n = json.loads(details).get(mode, 0)
            if n:
                counts[source] = counts.get(source, 0) + n
    for ch in ("feishu", "qq"):
        rows = db.execute(
            """SELECT batch,kind,outcome,delta_sys FROM delivery_logs
                        WHERE channel=? AND requested_at BETWEEN ? AND ?""",
            (ch, now - 72 * 3600, now),
        ).fetchall()
        batches = {x[0] for x in rows}
        ack = {x[0] for x in rows if x[2] == "ack"}
        latency = [
            x[3]
            for x in rows
            if x[2] == "ack"
            and x[3] is not None
            and x[1] in ("P0", "P1", "月报", "合并", "Chromium/ArkWeb 上游批次预警")
        ]
        baseline = db.execute("SELECT baseline_at FROM channels WHERE name=?", (ch,)).fetchone()
        snapshot["receipts_72h"][ch] = {
            "baseline_utc": storage.iso(baseline[0]) if baseline else None,
            "batches": len(batches),
            "ack_batches": len(ack),
            "success_pct": round(100 * len(ack) / len(batches), 2) if batches else None,
            "ack_types": sorted({x[1] for x in rows if x[2] == "ack"}),
            "immediate_event_samples": len(latency),
            "median_sys_s": median(latency) if latency else None,
            "max_sys_s": max(latency, default=None),
            "sys_lt_30_pct": round(100 * sum(s < 30 for s in latency) / len(latency), 2)
            if latency
            else None,
        }
    return snapshot


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval", type=int, default=15)
    args = parser.parse_args()
    if not storage.DB.is_file():
        parser.error("尚无本机在线记录，需先完成一次在线采集")
    if args.interval < 15:
        parser.error("轮询间隔至少 15 分钟")
    with closing(sqlite3.connect(storage.DB.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        print(json.dumps(summarize(db, time.time(), args.interval), ensure_ascii=False, indent=2))
