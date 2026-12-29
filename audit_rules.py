"""Compare like-for-like branch rules against the frozen v1 audit cohort."""

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT / "verification"


def bound(r):
    return (
        r[1]
        + " "
        + " ".join(k + "=" + str(v) for k, v in r[3].items() if k.startswith("version") or k == "exact")
    )


def key(row):
    text = re.split(r"（含额外约束|（适用平台|（libcoap| \| ", row["匹配依据"], maxsplit=1)[0]
    return tuple(row[k] for k in ("编号", "分支", "仓库", "组件", "本地声明版本")) + (text,)


def evidence(folder):
    with (ROOT / folder / "evidence.csv").open(encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            if r["数据源"] == "CVE List":
                yield r


def main():
    cohort = json.loads((AUDIT / "v1-manual.json").read_text(encoding="utf-8"))
    base = {i: {bound(x) for x in rules} for i, rules in cohort.items()}
    previous = Counter()
    pending = 0
    for row in evidence("snapshot/2026-12-29-v1"):
        if row["单条规则结果"] == "待复核":
            pending += 1
            k = key(row)
            if k[-1] in base.get(k[0], ()):
                previous[k] += 1
    matched = defaultdict(Counter)
    for row in evidence("output"):
        k = key(row)
        if k in previous:
            matched[k][row["单条规则结果"]] += 1
    flags = defaultdict(set)
    updated = json.loads((ROOT / "cache/cvelist/focus.json").read_text(encoding="utf-8"))["items"]
    for i, look in base.items():
        for r in updated.get(i, {}).get("rules", []):
            if bound(r) not in look:
                continue
            a = r[3]
            if any(a.get(k) for k in ("affected_files", "affected_functions", "modules")):
                flags[i].add("代码提示")
            if a.get("kind") == "git":
                flags[i].add("Git")
            if a.get("platforms"):
                flags[i].add("平台")
            if a.get("changes"):
                flags[i].add("状态变更")
    groups = defaultdict(Counter)
    for k, n in previous.items():
        counts = matched[k]
        if sum(counts.values()) == n:
            groups[k[0]].update(counts)
        else:
            groups[k[0]]["未唯一对齐"] += n
    total = Counter()
    categories = Counter()
    with (AUDIT / "规则复核.csv").open("w", encoding="utf-8-sig", newline="") as f:
        out = csv.writer(f)
        cols = ["命中", "区间外", "平台不适用", "待复核", "未唯一对齐"]
        out.writerow(["CVE", "新索引公开条件", "旧人工规则数", "旧待复核行数", *cols, "对照结果"])
        for i in sorted(cohort):
            c = groups[i]
            determined = c["命中"] + c["区间外"]
            status = (
                "旧表无可比行"
                if not c
                else "全部明确区间"
                if determined == c.total()
                else "部分明确区间"
                if determined
                else "仅排除平台"
                if c["平台不适用"] == c.total()
                else "仍需核对"
            )
            total.update(c)
            categories[status] += 1
            out.writerow(
                [
                    i,
                    " / ".join(sorted(flags[i])),
                    len(cohort[i]),
                    c.total(),
                    *[c[k] for k in cols],
                    status,
                ]
            )
    assert total.total() == previous.total()
    summary = {
        "cohort": len(cohort),
        "manual_rules": sum(map(len, cohort.values())),
        "all_v1_pending": pending,
        "aligned_cohort_rows": previous.total(),
        "v2": dict(total),
        "by_cve": dict(categories),
        "conditions": dict(Counter(a for tags in flags.values() for a in tags)),
        "condition_sets": dict(Counter(" + ".join(sorted(flags[i])) or "其他" for i in base)),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
