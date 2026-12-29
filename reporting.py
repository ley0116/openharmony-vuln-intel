"""Document evidence coverage without confusing configured names with observed data."""

from collections import Counter, defaultdict

from feeds import PAIRS
from screen import repo_key
from supplement import requested


def coverage(inv, checks):
    data = defaultdict(Counter)
    ids = defaultdict(set)
    for h in checks:
        k = (h["branch"], h["repo"], h["component"], h["version"])
        d = data[k]
        d["rules"] += 1
        d["osv"] += int(h["method"] == "OSV")
        d["nvd"] += int(h["method"].startswith("NVD/") or h["method"] == "CVE List")
        d["hits"] += int(h["result"] == "命中")
        d["review"] += int(h["result"] == "待复核")
        ids[k].add(h["id"])
    pairs = defaultdict(list)
    for pair, name in PAIRS.items():
        pairs[name].append(pair)
    entries = []
    for p in inv:
        k = (p["branch"], p["repo"], p["name"], p["version"])
        d = data[k]
        p["rules"] = d["rules"]
        p["matched_rules"] = d["hits"]
        p["osv_queries"] = len(requested(p))
        p["observed"] = (
            "已取得规则" if d["rules"] else "查询无规则" if p["channel"] != "未映射" else "未映射"
        )
        entries.append(
            {
                "branch": k[0],
                "repo": k[1],
                "name": k[2],
                "version": k[3],
                "origin": p.get("origin", "主清单"),
                "configured": pairs[repo_key(p)],
                "queries": p["osv_queries"],
                "observed": p["observed"],
                "nvd": d["nvd"],
                "osv": d["osv"],
                "rules": d["rules"],
                "hits": d["hits"],
                "review": d["review"],
                "unique": len(ids[k]),
                "comparable": p["comparable"],
                "baseline": p["normalized"],
            }
        )

    def metrics(s):
        def cnt(key):
            return len({e["repo"] for e in s if e[key]})

        return {
            "repos": len({e["repo"] for e in s}),
            "entries": len(s),
            "configured": cnt("configured"),
            "actual": cnt("nvd"),
            "any_rules": cnt("rules"),
            "osv_queries": cnt("queries"),
            "osv_evidence": cnt("osv"),
            "no_compare": sum(not x["comparable"] for x in s),
        }

    base = [e for e in entries if e["origin"] == "主清单"]
    return entries, {
        "all": metrics(entries),
        "original": metrics(base),
        "third_party": metrics([x for x in base if x["repo"].startswith("third_party_")]),
    }


def export_extra(table, inv, checks, english, months, scans, community, extra, metrics, deliveries):
    table(
        "coverage",
        metrics,
        {
            "branch": "维护分支",
            "repo": "仓库",
            "name": "组件",
            "version": "声明版本",
            "baseline": "比较基线",
            "origin": "入口",
            "configured": "候选厂商产品对",
            "queries": "OSV 查询数",
            "nvd": "NVD 或 CVE List 规则数",
            "osv": "OSV 证据数",
            "rules": "全部规则数",
            "unique": "涉及编号数",
            "hits": "命中行",
            "review": "待核行",
            "observed": "实际证据",
        },
    )
    table(
        "bilingual",
        english,
        {
            "month": "月份",
            "zh": "中文编号数",
            "en": "英文编号数",
            "only_zh": "仅中文",
            "only_en": "仅英文",
            "status": "结果",
            "url": "英文来源",
        },
    )
    table(
        "mail_months",
        months,
        {"month": "月份", "status": "归档状态", "count": "公开线程数", "url": "来源"},
    )
    table(
        "embedded",
        scans,
        {
            "branch": "分支",
            "repo": "仓库",
            "state": "读取状态",
            "scope": "递归覆盖",
            "recursive_pages": "递归已读页数",
            "recursive_url": "递归入口",
            "directories": "子目录",
            "checked": "已查",
            "paths": "声明路径",
            "found": "识别条目",
            "source": "根目录",
        },
    )
    table(
        "community",
        community,
        {
            "id": "本地编号",
            "repo": "仓库",
            "title": "公开标题",
            "ids": "披露编号",
            "state": "社区状态",
            "ref": "目标引用",
            "category": "依据",
            "date": "创建时间",
            "updated": "更新时间",
            "url": "公开链接",
        },
    )
    table(
        "external",
        extra,
        {
            "id": "关联编号",
            "source": "来源",
            "key": "来源编号",
            "title": "标题",
            "date": "日期",
            "url": "来源网址",
        },
    )
    if deliveries is not None:
        export_delivery(table, deliveries)


def export_delivery(table, deliveries):
    table(
        "delivery",
        deliveries,
        {
            "channel": "渠道",
            "batch": "批次",
            "event_id": "编号",
            "kind": "批次类型",
            "requested_at": "请求时间",
            "notified_at": "成功回执时间",
            "outcome": "结果",
            "detail": "异常类型",
            "delta_total": "公开至回执秒",
            "delta_sys": "首次收录至回执秒",
            "delta_screen": "转入当前等级至回执秒",
        },
    )
