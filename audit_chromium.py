"""Compare v2 records with current priorities on shared IDs, independently from source additions."""

import json
from collections import Counter
from pathlib import Path

import routing
from collect import load

ROOT = Path(__file__).resolve().parent


def profile(rows):
    upstream = [x for x in rows if x["group"] == "上游初筛"]
    chromium = [x for x in upstream if "third_party_chromium" in x["repos"]]
    return {
        "records": len(rows),
        "upstream": len(upstream),
        "chromium_including_mixed": len(chromium),
        "p1_all": sum(x["priority"] == "P1" for x in rows),
        "p1_chromium": sum(x["priority"] == "P1" for x in chromium),
        "p1_other_upstream": sum(
            x["priority"] == "P1" for x in upstream if "third_party_chromium" not in x["repos"]
        ),
        "review_chromium": sum(
            x["group"] == "待复核" and "third_party_chromium" in x["repos"] for x in rows
        ),
        "kernel": dict(Counter(x["priority"] for x in rows if x["group"] == "内核初筛")),
    }


def compare(old, new):
    prev = {x["id"]: x for x in old}
    curr = {x["id"]: x for x in new}
    cohort = {
        i for i, x in prev.items() if x["priority"] == "P1" and "third_party_chromium" in x["repos"]
    }
    common = cohort.intersection(curr)
    channels = {}
    now = [("P1", x) for x in new if x["priority"] == "P1" and x["chromium_only"]]
    for ch in ("feishu", "qq"):
        batches = routing.plan(now, ch)
        assert sum(len(g) for _, g in batches) == len(now)
        assert len(now) <= 3 or (len(batches) == 1 and batches[0][0] == routing.CHROME_BATCH)
        channels[ch] = len(batches)
    return {
        "v2": profile(old),
        "current": profile(new),
        "v2_p1_chromium_cohort": len(cohort),
        "cohort_current": dict(Counter(curr[i]["priority"] for i in sorted(common))),
        "cohort_missing": len(cohort - common),
        "changed_inputs": sum(
            any(
                prev[i].get(k) != curr[i].get(k)
                for k in ("score", "level", "desc", "possible", "branches", "repos")
            )
            for i in common
        ),
        "ids_added": len(curr.keys() - prev.keys()),
        "ids_removed": len(prev.keys() - curr.keys()),
        "batch_replay": {
            "input": len(now),
            "offline_batches": channels,
            "note": "全部历史浏览器 P1 假设在同轮新增，仅测试分组，不发消息",
        },
    }


if __name__ == "__main__":
    before = load(ROOT / "snapshot/2026-12-29-v2/records.json")
    after = load(ROOT / "output/records.json")
    print(json.dumps(compare(before, after), ensure_ascii=False, indent=2))
