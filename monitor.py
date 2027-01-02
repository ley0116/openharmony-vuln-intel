"""OpenHarmony public intelligence collector. Run python monitor.py --help."""

import argparse
import collections
import csv
import io
import os
import sys
import time
from contextlib import closing
from datetime import date, datetime

import advisory_feeds
import assets
import bulletins
import cvelist
import dashboard
import gitcode_watch
import governance
import insight
import ledger
import operations
import queue_audit
import collect
import reporting
import routing
import sbom
import scheduler
import sources
import storage
from collect import (
    BASE,
    BRANCHES,
    OUT,
    dump,
    inventory,
    issues,
    load,
    notices,
    public_policy,
    save,
)
from feeds import CVE, nvd
from notify import dispatch, message
from screen import (
    evidence,
    maintenance,
    match_branches,
    merge,
    official,
    prioritize,
)
from supplement import curlfeed, osv, states, upstream_states


def table(name, items, fields):
    buf = io.StringIO(newline="")
    w = csv.writer(buf)
    w.writerow(fields.values())

    def safe(x):
        if isinstance(x, list):
            x = " | ".join(map(str, x))
        if isinstance(x, str) and x.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + x
        return x

    for row in items:
        w.writerow(safe(row.get(k, "")) for k in fields)
    save(OUT / (name + ".csv"), buf.getvalue().encode("utf-8-sig"))


def count(rows, key):
    return dict(collections.Counter(x[key] for x in rows))


def gaps(rows, inventory):
    known = {(p["branch"], p["repo"]) for p in inventory}
    for row in rows:
        if row["kind"] != "第三方":
            continue
        for b in match_branches(row["versions"]):
            for repo in row["repo"].split(" / "):
                if (b, repo) not in known:
                    yield {
                        "id": row["id"],
                        "month": row["month"],
                        "branch": b,
                        "repo": repo,
                        "url": row["url"],
                    }


def resolve_states(pages, ids, cves, meta, offline):
    direct = states(pages, offline, ids - set(cves) if cves else ())
    data = {}
    for i in sorted(ids):
        c = cves.get(i, {})
        v = direct.get(i, {})
        if c and (
            not v
            or v.get("state") in ("RESERVED", "未查到公开记录")
            or (
                c["state"] == "REJECTED"
                and c.get("updated")
                and datetime.fromisoformat(c["updated"]).timestamp() > v.get("ts", 0)
            )
        ):
            data[i] = {
                "state": c["state"],
                "cna": c["cna"],
                "reserved": c["reserved"],
                "published": c["published"],
                "source": "CVE List",
                "checked": meta["indexed"],
                "url": "https://www.cve.org/CVERecord?id=" + i,
            }
        elif v:
            data[i] = dict(
                **v,
                source="CVE Services",
                checked=datetime.fromtimestamp(v["ts"]).astimezone().isoformat(),
            )
            if c:
                data[i]["reserved"] = c["reserved"]
        else:
            data[i] = {"state": "未核查", "source": "", "url": "https://www.cve.org/CVERecord?id=" + i}
    return data


def previous_summary():
    path = OUT / "summary.json"
    try:
        summary = load(path, {})
    except ValueError:
        summary = {}
    baseline = scheduler.verified_baseline()
    if baseline and (not scheduler.valid_months(summary) or summary["months"] < baseline["months"]):
        return baseline
    if scheduler.valid_months(summary):
        return summary
    backup = scheduler.CHECK.with_name("report-baseline.json")
    if any(p.exists() for p in (path, backup, scheduler.CHECK, OUT / "records.json", OUT / "index.html")):
        raise RuntimeError(
            "缺少可信公告月数基线，请从同一快照恢复 output/summary.json 或 cache/report-baseline.json"
        )
    return {}


def known_bulletins(previous):
    """Prefer the verified month set. Older installations only have the CSV index."""
    known = set(previous.get("bulletin_months", []))
    known.update(scheduler.verified_baseline().get("bulletin_months", []))
    if not known and (OUT / "bulletin_index.csv").is_file():
        with (OUT / "bulletin_index.csv").open(encoding="utf-8-sig", newline="") as f:
            exported = {row.get("公告月") for row in csv.DictReader(f)}
        if len(exported) == previous["months"] and previous.get("latest") in exported:
            known.update(m for m in exported if m)
    if previous.get("latest"):
        known.add(previous["latest"])
    return known


def report(offline, channels, quick=False, inputs=None, *, initialize=False):
    started = inputs[-1] if inputs else time.time()
    if not inputs:
        sources.stats.clear()
        collect.observations.clear()
        issues.clear()
    previous = previous_summary()
    pages = inputs[0] if inputs else notices(offline)
    if previous and len(pages) < previous["months"]:
        raise RuntimeError("公告数量下降，保留上次结果并检查来源")
    if previous:
        lost = known_bulletins(previous).difference(pages)
        if lost:
            raise RuntimeError("历史公告缺失 " + ",".join(sorted(lost)) + "，保留上次结果并检查来源")
    # Freeze lifecycle cutoffs and month windows for offline classroom replays.
    as_of = date.today()
    if offline:
        day = previous.get("as_of") or previous.get("time", "")[:10]
        if day:
            as_of = date.fromisoformat(day)
    policy = public_policy(offline or quick)
    notifications, directory = governance.fetch_notices(offline or quick)
    phases = governance.assess(pages, policy, as_of, notifications, previous.get("branches", {}))
    if not offline and not quick and (not directory["available"] or directory["listed"]!=directory["read"]):
        issues.append("Release SIG 通知目录未取得或部分通知未读取，维护状态需复核")
    if not maintenance(pages):
        raise RuntimeError("不可读取当前补丁表，保留上次结果")
    active = [p["branch"] for p in phases if p["tracked"]]
    missing = [p["branch"] for p in phases if p["branch"] in previous.get("branches", {})
               and p["stage"] == "待确认"]
    if missing:
        issues.append("分支来源缺失或状态待确认 " + ",".join(missing))
    if not active:
        raise RuntimeError("无法确认维护分支，保留上次结果")
    BRANCHES[:] = active
    rows = official(pages)
    if not rows or not all(any(r["month"] == m for r in rows) for m in pages):
        raise RuntimeError("公告解析异常，保留上次结果")
    month = max(pages)
    if quick and set(active) != set(previous.get("branches", {})):
        quick = False
    checkpoint = load(scheduler.CHECK, {}) if quick else {}
    if quick and checkpoint.get("requires_full", checkpoint.get("degraded")):
        issues.append("本轮沿用降级数据，待完整采集后重新确认")
    cached = offline or quick
    print("SA", len(pages), month, active, flush=True)
    inv, scans, roots = assets.augment(inventory(cached), active, cached)
    print("Inventory", len(inv), flush=True)
    if inputs:
        _, english, letters, months, community, events, _ = inputs
    else:
        letters, months = bulletins.archive(offline, quick, as_of)
        english = bulletins.bilingual(pages, offline, quick)
        community = gitcode_watch.collect(roots, offline, limit=3 if quick else 6)
        events = advisory_feeds.gather(offline, quick)
    # Compare the same raw inputs as the fast poll, before reconciling mail IDs.
    raw_letters = letters
    letters = bulletins.align_mail(raw_letters, rows)
    initial_events = events.copy()
    for row in english:
        for code in row["only_en"]:
            events.append(
                advisory_feeds.event(
                    "英文公告差异", code, "OpenHarmony " + row["month"], row["url"], row["month"]
                )
            )
    ids = {i for p in pages.values() for i in CVE.findall(p["body"])}
    missing = ids - {r["id"] for r in rows}
    if missing:
        issues.append("仅见于正文或链接的编号 " + ",".join(sorted(missing)))
    cves, meta = cvelist.update(offline, ids)
    packages, queries = osv(inv, cached)
    events.extend(advisory_feeds.github_details(packages, cached))
    upstream = curlfeed(cached)
    enrichment = (
        ids | set(cves) | {x[0] for x in packages} | {a["id"].removeprefix("CURL-") for a in upstream}
    )
    public, feeds = nvd(enrichment, cached)
    state = resolve_states(pages, ids, cves, meta, cached)
    fetched = time.time()
    known = (
        ids
        | set(public)
        | set(cves)
        | {row[0] for row in packages}
        | {i for x in community for i in x["ids"]}
    )
    extra = advisory_feeds.relevant([x for x in events if x], known, offline)
    checks = list(evidence(inv, public, packages, upstream, cves))
    print("Evidence", len(checks), flush=True)
    result = merge(rows, checks, public, state, letters, cves, community, extra)
    # Small bounded ID lookups may advance on fast polls even when the
    # expensive version feeds are read exclusively from cache.
    queue_items = upstream_states(result, offline)
    if not offline:
        queue_audit.validate(queue_items, sources.stats["CVE-upstream"]["queue"])
    insight.ratings(result, rows, cves, public, packages, extra, upstream)
    stages = {x["branch"]: x["stage"] for x in phases}
    index = {t["id"]: t for t in result}
    for t in result:
        t.update(fixes=[], versions=[], version_hits=[], months=[], ranges=[], uncertain=[])
    for r in rows:
        t = index[r["id"]]
        if r["month"] not in t["months"]:
            t["months"].append(r["month"])
        t["fixes"].extend(x for x in r["fixes"] if x not in t["fixes"])
        if r["versions"] not in t["versions"]:
            t["versions"].append(r["versions"])
    for h in checks:
        if h["result"] in ("命中", "待复核"):
            for key in ("affected_files", "affected_functions", "modules"):
                if h.get(key):
                    hints = index[h["id"]].setdefault("hints", {}).setdefault(key, [])
                    for value in h[key]:
                        if len(hints) < 8 and value not in hints:
                            hints.append(value)
        if h["result"] == "待复核":
            target = index[h["id"]]["uncertain"]
            note = h["method"] + " · " + h["version"] + " · " + h["rule"]
            if note not in target and len(target) < 8:
                target.append(note)
        if h["result"] == "命中":
            index[h["id"]].setdefault("version_source", h["source"])
            values = index[h["id"]]["version_hits"]
            txt = h["branch"] + " / " + h["component"] + " " + h["version"] + " / " + h["method"]
            if txt not in values:
                values.append(txt)
            rules = index[h["id"]]["ranges"]
            detail = h["method"] + " · " + h["rule"]
            if detail not in rules:
                rules.append(detail)
    for t in result:
        t["version_hits"].sort()
        t["priority"], t["reason"] = prioritize(t, stages)
        listed = match_branches(" ".join(t["versions"]), stages)
        t["phases"] = sorted({stages[b] for b in t["branches"] + t["possible"] + listed})
        t["fix_prs"] = sorted(
            set(t["fix_prs"]) | {u for u in t["fixes"] if "/pull/" in u or "/merge_requests/" in u}
        )
    screened = time.time()
    metrics, coverage = reporting.coverage(inv, checks)
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    stats = {
        "time": now,
        "as_of": as_of.isoformat(),
        "offline": offline,
        "latest": month,
        "months": len(pages),
        "bulletin_months": sorted(pages),
        "rows": len(rows),
        "unique": len({x["id"] for x in rows}),
        "no_cve": sum(not x["id"].startswith("CVE-") for x in rows),
        "latest_stats": count([r for r in rows if r["month"] == month], "kind"),
        "records": len(result),
        "groups": count(result, "group"),
        "priority": count(result, "priority"),
        "chromium": {
            "broad": sum(t["chromium_broad"] for t in result),
            "upstream": count(
                [t for t in result if t["chromium_only"] and t["group"] == "上游初筛"], "priority"
            ),
            "review": sum(t["chromium_only"] and t["group"] == "待复核" for t in result),
        },
        "stage": stages,
        "coverage": coverage,
        "sources": sources.telemetry(),
        "mode": "offline" if offline else "fast" if quick else "full",
        "community": len(community),
        "community_unassigned": sum(not x["ids"] for x in community),
        "archive_months": count(months, "status"),
        "english": count(english, "status"),
        "external_fetched": count([x for x in events if x], "source"),
        "external_linked": count(extra, "source"),
        "asset_scans": count(scans, "state"),
        "manifest_projects": len(roots),
        "feeds": feeds,
        "cve_list": meta,
        "osv": queries,
        "curl": len(upstream),
        "mail": len(letters),
        "latest_mail": letters[0]["title"] if letters else "",
        "cve": count(list(state.values()), "state"),
        "branches": {},
        "warnings": issues,
    }
    for branch in active:
        items = [p for p in inv if p["branch"] == branch]
        stats["branches"][branch] = {
            "repos": len({p["repo"] for p in items}),
            "stage": stages[branch],
            "third_party": len({p["repo"] for p in items if p["repo"].startswith("third_party_")}),
            "entries": len(items),
            "versioned": sum(bool(p["version"]) for p in items),
            "mapped": len({p["repo"] for p in items if p["channel"] != "未映射"}),
            "sa": sum(branch in t["branches"] and t["group"] != "已拒绝" for t in result),
            "possible": sum(branch in t["possible"] and t["group"] != "已拒绝" for t in result),
        }
    stats["checks"] = count(checks, "result")
    stats["references"] = {
        k: {"url": v["url"], "fetched": datetime.fromtimestamp(v["ts"]).astimezone().isoformat()}
        for k, v in policy.items()
        if v
    }
    stats["references"]["branch_source"] = {
        "url": pages[month]["url"],
        "fetched": datetime.fromtimestamp(pages[month]["ts"]).astimezone().isoformat(),
    }
    stats["lifecycle"] = phases
    stats["maintained_count"] = sum(p["maintained"] for p in phases)
    stats["release_notices"] = directory
    stats["delta"] = {}
    stats["last_online"] = previous.get("last_online", "") if offline else now
    stats["seeded"] = initialize
    disclosure_index = load(collect.CACHE / "security/master/zh/security-disclosure/README.md.json", {})
    insight.summarize(stats, result, pages, months, disclosure_index, letters, rows, policy)
    insight.export(table, result, pages, policy, notifications, stats)
    docs = ledger.publications(pages, policy, notifications, rows)
    uncovered = list(gaps(rows, inv))
    stats["gaps"] = count(uncovered, "repo")
    stats["inventory"] = {
        "entries": len(inv),
        "repos": len({p["repo"] for p in inv}),
        "branch_repos": len({(p["branch"], p["repo"]) for p in inv}),
        "mapped": sum(a["mapped"] for a in stats["branches"].values()),
    }
    if not all(a["repos"] for a in stats["branches"].values()):
        raise RuntimeError("分支清单为空，保留上次结果并检查来源")
    if not offline:
        window = collect.bulletin_window(pages, disclosure_index, as_of, started)
        stats["bulletin_window"] = window
        if collect.needs_month_warning(window):
            issues.append(collect.MONTH_WARNING)
    if any(p["version"] == "" for p in inv):
        issues.append("存在缺失版本，请查看组件清单")
    degraded = scheduler.degraded_inputs()
    stats["optional_unavailable"] = scheduler.incomplete_sources()
    stats["latency"] = {}
    deliveries = None
    decisions = {}
    dashboard.begin(OUT)
    if not offline:
        db = storage.connect()
        try:
            stats["inventory_digest"] = storage.observe(db, result, inv, fetched, screened)
            corrections = routing.corrections(db, index, checks, cves, public)
            for channel in dict.fromkeys(channels):
                print(
                    channel,
                    routing.deliver(db, result + corrections, channel, degraded=degraded),
                    flush=True,
                )
            stats["latency"], deliveries = storage.metrics(db)
            storage.store_checks(db, checks)
            stats["delta"] = ledger.archive(db, result, stats, docs)
            decisions = ledger.public_decisions(db)
        finally:
            db.close()
    else:
        if not initialize and storage.DB.is_file():
            with closing(operations.read_only(storage.DB)) as db:
                db.execute("BEGIN")
                decisions = ledger.public_decisions(db, offline=(index, inv, checks))
        stats["latency"] = previous.get("latency", {})
        if not (OUT / "delivery.csv").exists():
            deliveries = []
    for item in result:
        if item["id"] in decisions:
            item["assessments"] = decisions[item["id"]]
    reporting.export_extra(
        table, inv, checks, english, months, scans, community, extra, metrics, deliveries
    )
    stats["sbom"] = sbom.export(OUT, active, inv)
    table(
        "lifecycle",
        phases,
        {
            "branch": "发行分支",
            "stage": "维护阶段",
            "month": "公告月份",
            "status": "当期维护依据",
            "date": "发布说明或发布公告日期",
            "policy": "默认策略（以社区调整为准）",
            "tag": "安全补丁版本标识",
            "patch": "标签参考链接",
            "release": "发布来源",
            "source": "安全公告",
            "policy_source": "生命周期政策",
            "version": "发行版本", "start": "维护起点", "start_basis": "起点依据",
            "active_end": "主动期结束边界（推算）", "default_end": "默认维护结束边界（推算）",
            "certification": "认证截止（不等于停维）", "official_end": "通知明确维护截止",
            "end_kind": "调整类型", "notice_date": "通知日期", "notice": "调整通知", "excerpt": "通知条目",
            "bulletin_date": "安全公告发布日期", "last_tag": "最近标签月份",
            "fetched": "该公告最近成功获取", "policy_fetched": "生命周期表最近成功获取",
            "maintained": "计入维护分支数", "tracked": "本轮采集清单",
        },
    )
    table(
        "manifest_gaps",
        uncovered,
        {
            "id": "编号",
            "month": "公告月",
            "branch": "公告列明的维护分支",
            "repo": "清单未列同名仓库",
            "url": "公告",
        },
    )
    table(
        "inventory",
        inv,
        {
            "branch": "维护分支",
            "repo": "仓库",
            "name": "组件",
            "version": "声明版本",
            "normalized": "上游比较基线",
            "note": "证据边界",
            "version_ref": "标签证据",
            "commit_date": "提交时间",
            "origin": "清单来源类型",
            "classification": "用途标记",
            "observed": "实际证据",
            "rules": "规则数",
            "channel": "上游映射",
            "osv_key": "OSV 查询对象",
            "multiple": "多条元数据",
            "path": "路径",
            "ref": "引用",
            "source": "版本来源",
            "fetched": "获取时间 UTC",
            "manifest": "清单",
        },
    )
    table(
        "advisories",
        rows,
        {
            "month": "月份",
            "id": "编号",
            "sa": "SA",
            "kind": "公告类别",
            "repo": "仓库",
            "desc": "描述",
            "impact": "影响",
            "raw_level": "公告原始评级",
            "score_header": "评分表头",
            "level": "原始评级",
            "score": "原始分值",
            "versions": "原始分支",
            "fixes": "修复链接",
            "url": "公告",
        },
    )
    table(
        "evidence",
        checks,
        {
            "id": "编号",
            "branch": "分支",
            "repo": "仓库",
            "component": "组件",
            "version": "本地声明版本",
            "baseline": "比较基线",
            "note": "版本说明",
            "affected_files": "公开文件提示",
            "affected_functions": "公开函数提示",
            "modules": "模块",
            "platforms": "平台",
            "method": "数据源",
            "result": "单条规则结果",
            "rule": "匹配依据",
            "url": "来源",
        },
    )
    table("mail", letters, {"date": "发布日期", "title": "标题", "ids": "提取编号", "link": "归档"})
    table(
        "cve_status",
        [dict(id=i, **v) for i, v in sorted(state.items())],
        {
            "id": "编号",
            "state": "CVE 状态",
            "cna": "CNA",
            "reserved": "预留时间（如已公开）",
            "published": "发布日期",
            "checked": "核查时间",
            "source": "数据源",
            "url": "来源",
        },
    )
    fields = {
        "id": "编号",
        "priority": "优先级",
        "reason": "分级原因",
        "chromium_broad": "Chromium 宽泛候选",
        "matched_repos": "版本命中仓库",
        "phases": "维护阶段",
        "fix_prs": "关联修复链接",
        "group": "归类",
        "section": "看板分组", "score_source": "评级展示来源", "cvss": "CVSS 版本",
        "rating_conflict": "多源评级差异", "question": "待核疑点", "assessments": "分支人工复核（独立）",
        "kind": "来源类别",
        "level": "严重程度",
        "score": "分值",
        "date": "公告月或上游日期",
        "repos": "涉及仓库",
        "branches": "公告列明的维护分支",
        "possible": "上游版本命中分支",
        "version_hits": "版本证据",
        "ranges": "命中规则",
        "desc": "描述",
        "sources": "来源",
        "status": "CVE 状态",
        "nvd": "NVD 状态",
        "aliases": "别名",
        "links": "参考链接",
        "fixes": "修复链接",
        "versions": "原始版本",
        "months": "全部公告月",
    }
    table("all", result, fields)
    table("ordinary", [t for t in result if t["section"]=="普通组件"], fields)
    table("chromium", [t for t in result if t["section"]=="Chromium 专项"], fields)
    table("review", [t for t in result if t["group"]=="待复核"], fields)
    candidates = [t for t in result if t["group"] in ("上游初筛", "内核初筛", "维护分支公告")]
    table("shortlist", candidates, fields)
    table("kernel", [t for t in candidates if t["group"] == "内核初筛"], fields)
    table("upstream", [t for t in candidates if t["group"] == "上游初筛"], fields)
    table("maintained", [t for t in candidates if t["group"] == "维护分支公告"], fields)
    dump(OUT / "records.json", result)
    samples = [
        t
        for group in ("维护分支公告", "上游初筛", "内核初筛")
        for t in [r for r in candidates if r["group"] == group][:2]
    ]
    save(OUT / "preview.txt", "\n\n".join(message(t, "预览") for t in samples).encode("utf-8-sig"))
    table("reserved", [t for t in result if t["id"] in state and t["status"] == "RESERVED"], fields)
    table(
        "unmapped",
        [p for p in inv if p["channel"] == "未映射"],
        {
            "branch": "维护分支",
            "repo": "仓库",
            "name": "组件",
            "version": "版本",
            "mapping_note": "待核对原因",
            "source": "版本来源",
        },
    )
    if not offline:
        outside = {h["id"]: h for h in checks if h["result"] == "区间外" and h["id"] not in index}
        changes, first = dispatch(result, degraded=degraded, outside=outside)
        change_text = "\n\n".join(changes) or ("已建立基线" if first else "本轮未发现需通知或本地记录的变化")
        save(OUT / "changes.txt", scheduler.change_summary(change_text).encode("utf-8-sig"))
        if changes:
            save(
                BASE / "state" / "history" / (datetime.now().strftime("%Y%m%d-%H%M%S") + ".txt"),
                "\n\n".join(changes).encode("utf-8-sig"),
            )
    elif not (OUT / "changes.txt").exists():
        save(OUT / "changes.txt", "离线复算未推进通知检查点。".encode("utf-8-sig"))
    stats["seconds_to_screen"] = round(screened - started, 3)
    stats["seconds_to_export"] = round(time.time() - started, 3)
    if initialize:
        stats["delta"] = ledger.initialize(storage, result, inv, checks, stats, docs)
    queue_rows = list(queue_audit.rows(queue_items))
    table("upstream_queue", queue_rows, queue_audit.FIELDS)
    dashboard.export(stats, result, inv, None if offline else queue_rows)
    dump(OUT / "summary.json", stats)
    run = None
    if not offline:
        db = storage.connect()
        try:
            telemetry = stats["sources"].copy()
            telemetry["CVE-upstream"] = dict(telemetry["CVE-upstream"], items=queue_items)
            run = storage.log_run(db, started, time.time(), stats["mode"], telemetry, issues)
        finally:
            db.close()
        sig = scheduler.signature(
            pages, english, raw_letters, community, initial_events, meta.get("tag", "")
        )
        dump(
            scheduler.CHECK,
            {
                "branches": active,
                "signature": sig,
                "degraded": degraded,
                "requires_full": scheduler.degraded_inputs(ignore_month=True),
                "corrections": corrections,
            },
        )
        dump(
            OUT / "last_poll.json",
            {
                "time": sources.iso(),
                "seconds": round(time.time() - started, 3),
                "mode": stats["mode"],
                "run": run,
                "view": stats["view_id"],
                "recomputed": True,
                "warnings": issues,
            },
        )
        scheduler.save_baseline(stats)
    dashboard.finish(OUT, stats, run)
    print(stats["groups"], stats["priority"], issues, flush=True)
    return stats


def main():
    parser = argparse.ArgumentParser(description="OpenHarmony 公开漏洞情报")
    parser.add_argument("--initialize", action="store_true", help="用公开快照建立空白实例的历史数据库，不联网、不建通知基线")
    parser.add_argument("--offline", action="store_true", help="仅使用本地缓存复算")
    parser.add_argument(
        "--send", nargs="+", choices=["feishu", "qq"], default=[], help="显式启用推送，首次只建基线"
    )
    parser.add_argument("--watch", type=int, metavar="MIN", help="持续轮询，间隔分钟数，至少 15")
    parser.add_argument("--serve", action="store_true", help="仅在 127.0.0.1 提供看板")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--fast", action="store_true", help="单次增量检查，缺首轮时自动执行完整采集")
    args = parser.parse_args()
    if args.initialize:
        if args.send or args.watch is not None or args.fast or args.offline or args.serve:
            parser.error("初始化须单独执行")
        with scheduler.single_writer():
            if storage.DB.exists():
                parser.error("已有数据库，不覆盖。请改用 --fast 或在独立目录初始化")
            try:
                report(True, [], initialize=True)
            except (RuntimeError, ValueError, OSError) as exc:
                parser.error(f"初始化未能完成，{exc}。请确认当前实例已导入公开快照")
        return 0
    if args.serve:
        if args.watch is not None or args.send or args.offline or args.fast:
            parser.error("看板服务需单独启动")
        if not (OUT / "index.html").is_file():
            parser.error("缺少 output/index.html。请先运行 python -X utf8 monitor.py 或解压完整发布包")
        return dashboard.serve(args.port)
    if args.fast and (args.watch is not None or args.offline):
        parser.error("快流单次命令不可与轮询或离线模式同时使用")
    if args.offline and (args.send or args.watch):
        parser.error("离线复算不可推送或轮询")
    if args.watch is not None and args.watch < 15:
        parser.error("间隔至少 15 分钟")
    for ch in args.send:
        required = ["OH_FEISHU_URL"] if ch == "feishu" else ["OH_ONEBOT_URL", "OH_QQ_GROUP"]
        if not all(os.getenv(k) for k in required):
            parser.error("缺少环境变量 " + ",".join(required))
    try:
        return scheduler.loop(args, report)
    except RuntimeError as exc:
        if not args.offline:
            raise
        parser.error(f"离线复算失败，{exc}。请检查发布包的 cache 目录，或先运行 python -X utf8 monitor.py")


if __name__ == "__main__":
    sys.exit(main())
