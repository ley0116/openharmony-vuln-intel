"""Provenance, disjoint presentation counts and bounded coverage reporting."""

import re
from collections import Counter, defaultdict

from collect import disclosure_months
from governance import at
from screen import severity


def upstream_ratings(packages, events, upstream):
    rows = defaultdict(list)
    seen = set()
    aliases = {}

    def add(key, source, publisher, raw, date, url, vector="", score=""):
        if not (raw or vector or score != ""):
            return
        match = re.match(r"CVSS:(3\.0|3\.1|4\.0)/", vector)
        level = {
            "CRITICAL": "致命",
            "HIGH": "高危",
            "MEDIUM": "中危",
            "MODERATE": "中危",
            "LOW": "低危",
        }.get(str(raw).upper(), severity(score))
        item = dict(
            source=source,
            publisher=publisher,
            version=match[1] if match else "",
            score=score,
            raw_level=raw or "",
            level=level,
            vector=vector,
            date=date,
            url=url,
        )
        if item not in rows[key]:
            rows[key].append(item)

    for key, _, code, other, doc in packages:
        if (key, code) in seen or doc.get("withdrawn") or doc.get("id", code) != code:
            continue
        seen.add((key, code))
        for alias in other:
            aliases[alias] = key if aliases.get(alias, key) == key else None
        vectors = [
            m["score"]
            for m in doc.get("severity") or []
            if isinstance(m, dict)
            and isinstance(m.get("score"), str)
            and m["score"].startswith("CVSS:")
        ]
        for vector in vectors or [""]:
            add(
                key,
                "OSV",
                code.split("-")[0],
                (doc.get("database_specific") or {}).get("severity"),
                doc.get("modified") or doc.get("published", ""),
                "https://osv.dev/vulnerability/" + code,
                vector,
            )
    for event in events:
        if event.get("source") != "GHSA":
            continue
        key = aliases.get(event["id"], event["id"])
        if key:
            add(
                key,
                "GHSA",
                "GitHub",
                event.get("severity"),
                event.get("date", ""),
                event["url"],
                event.get("vector", ""),
                event.get("score", ""),
            )
    for doc in upstream:
        if not doc.get("withdrawn"):
            key = doc["id"].removeprefix("CURL-")
            add(
                key,
                "curl",
                "curl",
                (doc.get("database_specific") or {}).get("severity"),
                doc.get("modified") or doc.get("published", ""),
                "https://curl.se/docs/" + key + ".html",
            )
    return rows


def ratings(records, official, cves, nvd, packages=(), events=(), upstream=()):
    other = upstream_ratings(packages, events, upstream)
    by_id = defaultdict(list)
    for r in sorted(official, key=lambda x: x["month"], reverse=True):
        version = re.search(r"CVSS\s*v?(\d(?:\.\d)?)", r.get("score_header", ""), re.I)
        by_id[r["id"]].append(
            dict(
                source="OpenHarmony 公告",
                publisher="OpenHarmony",
                vector="",
                header=r.get("score_header", ""),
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

        rows.extend(other.get(key, []))
        for r in rows:
            r.setdefault("vector", "")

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
                    (
                        r["source"] != "OpenHarmony 公告"
                        and (valid(r["score"]) or r["level"] != "未评级")
                    )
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
        else:
            t.update(level="未评级", score="")
        t["score_source"] = primary["source"] if primary else "未提供"
        t["cvss"] = (primary or {}).get("version", "")
        t["ratings"] = rows
        t["rating_conflict"] = (
            len({float(r["score"]) for r in rows if valid(r["score"])}) > 1
            or len({r["level"] for r in rows if r["level"] != "未评级"}) > 1
        )
        for r in rows:
            r["selected"] = r is primary


DIRECT = "自研直连解析"
GC = "https://gitcode.com/openharmony/"
MAIL = "https://lists.openatom.io/hyperkitty/list/security@openharmony.io/"
GHSA = "https://github.com/advisories"
SERVICES = "https://cveawg.mitre.org/api/"
SOURCES = {
    "notices": (
        "中文安全公告",
        GC + "security/tree/master/zh/security-disclosure",
        DIRECT,
        "索引每轮，近三期完整轮刷新，历史 7 天",
    ),
    "inventory": ("分支 Manifest 与主仓声明", GC + "manifest", DIRECT, "完整轮，24 小时"),
    "policy": ("生命周期、安全流程与发行说明", GC + "release-management", DIRECT, "完整轮，24 小时"),
    "roadmap": (
        "社区版本发布计划",
        GC + "release-management/blob/master/OpenHarmony-RoadMap.md",
        DIRECT,
        "完整轮，24 小时",
    ),
    "cvelist": (
        "CVE List V5 基线与小时增量",
        "https://github.com/CVEProject/cvelistV5/releases",
        "官方发布包增量",
        "标签 15 分钟，按小时增量补齐",
    ),
    "cve_services": (
        "CVE Services 公告编号状态",
        SERVICES,
        DIRECT,
        "待公开 1 小时，公开或拒绝 48 小时",
    ),
    "nvd": (
        "FKIE 年度 NVD 镜像",
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases",
        "公开镜像索引",
        "清单 1 小时，按摘要更新",
    ),
    "osv": ("OSV 组件版本批查", "https://api.osv.dev/v1/querybatch", DIRECT, "清单变化或 1 小时"),
    "osv_detail": ("OSV 公告详情", "https://osv.dev/", DIRECT, "按批查结果，24 小时"),
    "curl": ("curl 官方漏洞公告", "https://curl.se/docs/vuln.json", DIRECT, "完整轮，1 小时"),
    "Release-SIG": (
        "发布工作组专项通知",
        GC + "release-management",
        "自研直连解析，GitHub 备用",
        "目录与正文 6 小时",
    ),
    "tpc": ("三方组件社区声明", "https://gitcode.com/openharmony-tpc", DIRECT, "分支与声明 24 小时"),
    "kernel": ("内核组件清单", GC, DIRECT, "完整轮，24 小时"),
    "recursive": ("嵌套仓库递归目录", GC, DIRECT, "轮转，6 小时"),
    "embedded": ("内嵌组件声明与目录", GC, DIRECT, "完整轮，24 小时"),
    "commits": ("上游提交与标签核对", "https://api.github.com/repos/", DIRECT, "完整轮，7 天"),
    "english": (
        "英文安全公告比对",
        GC + "security/tree/master/en/security-disclosure",
        DIRECT,
        "近期 15 分钟，历史 7 天",
    ),
    "rss": ("安全邮件订阅", MAIL + "feed/", DIRECT, "15 分钟"),
    "hyperkitty": ("安全邮件归档与线程", MAIL, DIRECT, "近期 15 分钟，历史 7 天"),
    "mailtext": ("公开邮件正文", MAIL, DIRECT, "完整轮，7 天"),
    "gitcode": ("社区 Issue 与合并请求", GC, DIRECT, "仓库轮转，列表 10 分钟，详情 24 小时"),
    "CVE-upstream": ("上游 CVE 编号复查", SERVICES, DIRECT, "全量或增量每轮至多 12 条，缓存 48 小时，失败退避 12 小时"),
    "OSCS": ("开源安全情报社区", "https://www.oscs1024.com/", DIRECT, "30 分钟，最新 10 条"),
    "GHSA": ("GitHub 全球安全公告", GHSA, DIRECT, "30 分钟，最近更新 100 条"),
    "GHSA-search": ("GitHub 公告关键词检索", GHSA, DIRECT, "完整轮，24 小时"),
    "GHSA-detail": ("GitHub 关联公告详情", GHSA, DIRECT, "24 小时，最多 12 个别名"),
    "Chrome": (
        "Chrome 发布日志",
        "https://chromereleases.googleblog.com/",
        DIRECT,
        "6 小时，最近 20 篇",
    ),
    "watchvuln": (
        "本地情报队列与导入",
        "https://github.com/zema1/watchvuln",
        "可选本地桥接",
        "每轮读取本地文件",
    ),
}


def source_catalog(stats, policy):
    h = stats["history"]
    years = h["nvd"]
    release = stats["release_notices"]
    windows = {
        "notices": f"{h['from']} 至 {h['to']}（{stats['months']} 期）",
        "inventory": f"{len(stats['branches'])} 个跟踪分支，{stats['manifest_projects']} 个项目条目",
        "policy": f"{sum(bool(policy.get(k)) for k in ('lifecycle', 'notes', 'process'))}/3 份，{h['release_count']} 条发行记录",
        "roadmap": "已归档发布计划" if policy.get("roadmap") else "快照无发布计划",
        "cvelist": stats["cve_list"].get("tag") or stats["cve_list"].get("day") or "无基线",
        "cve_services": "近期两期、待公开及补查编号",
        "nvd": f"{years[0]} 至 {years[-1]}（{len(years)} 个年度包）" if years else "无年度包",
        "osv": f"{stats['osv']} 个查询条件",
        "curl": f"{stats['curl']} 条源记录",
        "Release-SIG": f"{release['read']}/{release['listed']} 份通知",
        "hyperkitty": f"{h['mail_from']} 至 {h['mail_to']}（{h['mail_threads']} 条）"
        if h["mail_from"]
        else "未获取",
        "english": f"对照 {stats['months']} 期中文公告",
        "gitcode": f"历史关联 {stats['community']} 条",
    }
    queue = stats["sources"].get("CVE-upstream", {}).get("queue")
    if queue:
        windows["CVE-upstream"] = (
            f"补查范围 {queue['total']} 个，已核实 {queue['confirmed']}，"
            f"无公开结果 {queue['absent']}，待补查 {queue['pending']}"
        )
    for key in dict.fromkeys([*SOURCES, *stats["sources"]]):
        label, url, method, cadence = SOURCES.get(key, ("其他公开来源", "", DIRECT, "按轮询配置"))
        counter = stats["sources"].get(key, {})
        values = {k: counter.get(k, 0) for k in ("success", "cached", "failed", "deferred", "absent")}
        status = (
            "有延后或异常"
            if values["failed"] or values["deferred"]
            else "正常"
            if values["success"] or (key == "CVE-upstream" and queue and counter.get("requests"))
            else "仅缓存"
            if values["cached"] or (key == "CVE-upstream" and queue and queue["absent"])
            else "无数据"
            if values["absent"]
            else "未观测"
        )
        window = windows.get(key, f"本轮可用 {values['success'] + values['cached']} 项")
        yield dict(
            key=key,
            label=label,
            url=url,
            method=method,
            cadence=cadence,
            window=window,
            last_success=counter.get("last_success", ""),
            status=status,
            **values,
        )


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
    ids = disclosure_months((index or {}).get("body", ""))
    keys = sorted(pages)
    direct = [keys[-1]] if getattr(pages, "probe", None) == "found" else []
    dates = sorted(m["month"] for m in months)
    stats["history"] = {
        "from": keys[0],
        "to": keys[-1],
        "indexed": len(ids),
        "missing": sorted(ids - set(keys)),
        "cached_only": sorted(set(keys) - ids - set(direct)),
        "direct": direct,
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
    stats["source_catalog"] = list(source_catalog(stats, policy))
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
    table(
        "source_status",
        stats["source_catalog"],
        dict(
            key="标识",
            label="来源",
            url="原始入口",
            method="采集方式",
            cadence="刷新频率与缓存",
            window="覆盖窗口",
            last_success="最近可证成功时间（单项或来源内最近一项）",
            success="成功",
            cached="缓存",
            failed="失败",
            deferred="延后",
            absent="无可用数据",
            status="状态",
        ),
    )
