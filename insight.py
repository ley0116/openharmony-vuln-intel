"""Provenance, disjoint presentation counts and bounded coverage reporting."""

import re
from collections import Counter, defaultdict

from governance import at
from screen import severity


def ratings(records, official, cves, nvd):
    by_id = defaultdict(list)
    for r in sorted(official, key=lambda x: x["month"], reverse=True):
        version = re.search(r"CVSS\s*v?(\d(?:\.\d)?)", r.get("score_header", ""), re.I)
        by_id[r["id"]].append(
            dict(
                source="OpenHarmony 公告",
                publisher="OpenHarmony",
                version=version[1] if version else "",
                score=r["score"],
                raw_level=r.get("raw_level", ""),
                level=r["level"],
                date=r["month"],
                url=r["url"],
            )
        )
    for t in records:
        key = t["id"]
        rows = by_id[key]
        for name, data, url in (
            ("CVE List", cves, "https://www.cve.org/CVERecord?id="),
            ("NVD", nvd, "https://nvd.nist.gov/vuln/detail/"),
        ):
            origin = data.get(key, {})
            if origin.get("score") is None:
                continue
            # Old compact indexes have only one scalar. Never infer its CVSS version.
            metrics = origin.get("ratings") or [
                dict(score=origin["score"], version="", publisher=origin.get("cna", ""), raw_level="")
            ]
            for m in metrics:
                rows.append(
                    dict(
                        m,
                        source=name,
                        level=severity(m["score"]),
                        url=url + key,
                        date=origin.get("updated", ""),
                    )
                )

        def valid(value):
            try:
                return 0 <= float(value) <= 10
            except (TypeError, ValueError):
                return False

        primary = next(
            (
                r
                for r in rows
                if (
                    (r["source"] != "OpenHarmony 公告" and valid(r["score"]))
                    or (
                        r["source"] == "OpenHarmony 公告"
                        and r["date"] == rows[0]["date"]
                        and (valid(r["score"]) or r["level"] != "未评级")
                    )
                )
            ),
            None,
        )
        if primary:
            t["level"] = primary["level"]
            t["score"] = primary["score"] if valid(primary["score"]) else ""
        elif rows:
            t.update(level="未评级", score="")
        t["score_source"] = (
            primary["source"] if primary else ("上游规则等级" if t["level"] != "未评级" else "未提供")
        )
        t["cvss"] = (primary or {}).get("version", "")
        t["ratings"] = rows
        t["rating_conflict"] = (
            len({float(r["score"]) for r in rows if valid(r["score"])}) > 1
            or len({r["level"] for r in rows if r["level"] != "未评级"}) > 1
        )
        for r in rows:
            r["selected"] = r is primary


def months_between(first, last):
    def month_id(value):
        y, m = map(int, value.split("-"))
        return y * 12 + m - 1

    return [f"{n // 12:04}-{n % 12 + 1:02}" for n in range(month_id(first), month_id(last) + 1)]


def describe(t):
    if t["group"] == "上游初筛":
        return "Chromium 专项" if t["chromium_only"] else "普通组件"
    return t["group"]


def summarize(stats, records, pages, months, index, letters, rows, policy):
    counts = Counter()
    for t in records:
        t["section"] = describe(t)
        counts[t["section"]] += 1
        if t["group"] == "待复核":
            t["question"] = next(
                iter(t.get("uncertain", [])),
                {
                    "邮件线索": "公开邮件未与已知编号或分支建立充分关联",
                    "社区记录": "社区标题或关联编号需要对照正式公告",
                }.get(t["kind"], "外部线索缺少适用分支或足够的版本证据"),
            )
    stats["sections"] = dict(counts)
    stats["rating_conflicts"] = sum(t["rating_conflict"] for t in records)
    stats["ratings_by_source"] = dict(Counter(t["score_source"] for t in records))
    stats["broad_upstream"] = sum(t["chromium_broad"] and t["group"] == "上游初筛" for t in records)
    stats["broad_review"] = sum(t["chromium_broad"] and t["group"] == "待复核" for t in records)
    ids = set(re.findall(r"/(\d{4}-\d\d)\.md", (index or {}).get("body", "")))
    keys = sorted(pages)
    dates = sorted(m["month"] for m in months)
    stats["history"] = {
        "from": keys[0],
        "to": keys[-1],
        "indexed": len(ids),
        "missing": sorted(ids - set(keys)),
        "cached_only": sorted(set(keys) - ids),
        "unlisted": sorted(set(months_between(keys[0], keys[-1])) - ids) if ids else [],
        "mail_from": dates[0] if dates else "",
        "mail_to": dates[-1] if dates else "",
        "mail_empty": [m["month"] for m in months if m["status"] == "页面明确为空"],
        "mail_unknown": [m["month"] for m in months if m["status"] == "未核实"],
        "nvd": sorted(stats["feeds"]),
        "release_count": len(
            re.findall(
                r"OpenHarmony v?[\d.]+ (?:Release|LTS) \(\d{4}-\d{2}-\d{2}\)",
                (policy.get("notes") or {}).get("body", ""),
            )
        ),
        "latest_rows": sum(r["month"] == keys[-1] for r in rows),
        "mail_threads": len(letters),
        "unique_no_cve": sum(bool(t.get("months")) and not t["id"].startswith("CVE-") for t in records),
    }
    stats["latest_items"] = [
        {
            "id": t["id"],
            "repo": " / ".join(t["repos"])[:80],
            "level": t["level"],
            "group": t["group"],
            "date": t["date"][:10],
        }
        for t in sorted(records, key=lambda r: r["date"], reverse=True)
        if t["date"] and t["group"] != "已拒绝"
    ][:5]


def export(table, records, pages, policy, docs, stats):
    table(
        "ratings",
        (dict(r, id=t["id"], conflict=t["rating_conflict"]) for t in records for r in t["ratings"]),
        dict(
            id="编号",
            source="平台",
            publisher="评级提供方",
            date="公告月或更新时间",
            version="CVSS版本（空为未知）",
            score="分值",
            raw_level="原始等级",
            level="标准化等级",
            vector="向量",
            selected="展示值",
            conflict="多来源差异",
            url="来源",
        ),
    )
    table(
        "bulletin_index",
        [dict(month=k, url=v["url"], fetched=at(v.get("ts"))) for k, v in sorted(pages.items())],
        dict(month="公告月", url="原文", fetched="最近成功获取"),
    )
    refs = [dict(name=k, url=v.get("url"), fetched=at(v.get("ts"))) for k, v in policy.items() if v]
    refs.extend(dict(name="Release SIG", url=d["url"], fetched=at(d["ts"])) for d in docs)
    refs.extend(
        dict(
            name=k,
            fetched=v.get("last_success", ""),
            **{a: v.get(a, 0) for a in ("success", "cached", "failed", "deferred", "absent")},
        )
        for k, v in sorted(stats["sources"].items())
    )
    table(
        "source_status",
        refs,
        dict(
            name="来源",
            url="原始入口",
            fetched="最近可证成功时间（单项或来源内最近一项）",
            success="成功",
            cached="缓存",
            failed="失败",
            deferred="延后",
            absent="无可用数据",
        ),
    )
