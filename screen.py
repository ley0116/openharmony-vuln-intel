"""Conservative, evidence-level classification. An upstream hit never implies exploitation."""

import re
from collections import defaultdict
from datetime import date
from hashlib import sha256

from collect import BRANCHES, issues
from feeds import CVE, PAIRS
from supplement import osv_pkg, tag
from versions import check, maintenance_stage, number
from versions import order_key as order_key  # noqa: PLC0414 - public version API


def patch_table(body):
    data = {}
    for n, lts, cell in re.findall(
        r"^\|\s*(\d+\.\d+(?:\.\d+)?)\.x(-LTS)?\s*\|([^|\r\n]*)", body, re.MULTILINE | re.IGNORECASE
    ):
        branch = "OpenHarmony-" + n + ("-LTS" if lts else "-Release")
        ref = re.search(r"https://[^\s)<>|]+", cell)
        data[branch] = (n + ".x" + lts.upper(), ref[0] if ref else "")
    return data


def discontinued(body):
    return set(re.findall(r"(OpenHarmony-[0-9.]+-(?:Release|LTS))分支(?:当前)?已停止维护", body))


def maintenance(pages):
    latest = pages[max(pages)]["body"]
    current = [b for b in patch_table(latest) if b not in discontinued(latest)]
    if not current:
        issues.append("最新公告无可读的安全补丁标签，维护集合需复核")
    return current


def lifecycle(pages, policy, as_of=None):
    month = max(pages)
    src = pages[month]
    tags = patch_table(src["body"])
    stopped = discontinued(src["body"])
    notes = policy.get("notes", {})
    dates = {
        f"OpenHarmony-{v}-{kind}": (day, notes.get("url", ""))
        for v, kind, day in re.findall(
            r"OpenHarmony v?([\d.]+) (Release|LTS) \((\d{4}-\d{2}-\d{2})\)", notes.get("body", "")
        )
    }
    # LTS announcement, distinct from 6.1 Release in the release notes.
    dates.setdefault(
        "OpenHarmony-6.1-LTS", ("2026-07-31", "https://gitcode.com/org/openharmony/discussions/14")
    )
    for branch in dict.fromkeys([*tags, *sorted(stopped)]):
        day, link = dates.get(branch, ("待核", notes.get("url", "")))
        tag, patch = tags.get(branch, ("", ""))
        yield {
            "branch": branch,
            "stage": maintenance_stage(branch, day, as_of or date.today(), branch in stopped),
            "month": month,
            "status": "公告明示停止维护" if branch in stopped else "当期安全补丁标签列明",
            "date": day,
            "release": link,
            "policy": "主动 2 年，随后被动 1.5 年"
            if branch.endswith("-LTS")
            else "主动 1 年，随后被动 1 年",
            "tag": tag,
            "patch": patch,
            "source": src.get("url", ""),
            "policy_source": policy.get("lifecycle", {}).get("url", ""),
        }


def severity(score):
    try:
        n = float(score)
    except (ValueError, TypeError):
        return "未评级"
    return (
        "致命" if n >= 9 else "高危" if n >= 7 else "中危" if n >= 4 else "低危" if n > 0 else "未评级"
    )


def clean(s):
    return re.sub(r"\s+", " ", re.sub(r"<br\s*/?>", " / ", s, flags=re.IGNORECASE)).strip()


def official(pages):
    rows = []
    for month, src in pages.items():
        headers = []
        url = (
            "https://gitcode.com/openharmony/security/blob/master/zh/security-disclosure/"
            + month[:4]
            + "/"
            + month
            + ".md"
        )
        for line in src["body"].splitlines():
            if not line.lstrip().startswith("|"):
                continue
            cells = [clean(s) for s in line.strip().strip("|").split("|")]
            rename = {
                "SA编号": "漏洞编号",
                "SA": "漏洞编号",
                "安全公告编号": "漏洞编号",
                "公告编号": "漏洞编号",
                "CVE编号": "CVE",
                "CVE ID": "CVE",
                "CVE-ID": "CVE",
                "关联漏洞": "相关漏洞",
            }
            normalized = [rename.get(k, k) for k in cells]
            if ("CVE" in normalized or "漏洞编号" in normalized or "漏洞描述" in normalized) and any(
                k in normalized for k in ("修复链接", "受影响的版本", "受影响的OpenHarmony版本")
            ):
                headers = normalized
                continue
            if "对应维护版本" in cells:
                headers = []
            if not headers or not cells or re.fullmatch("[- :]+", cells[0]):
                continue
            cols = dict(zip(headers, cells))
            code = cols.get("CVE", cols.get("相关漏洞", ""))
            ids = list(dict.fromkeys(CVE.findall((code + " " + cols.get("漏洞编号", "")).upper())))
            sa = cols.get("漏洞编号", "")
            repo = cols.get("受影响的仓库", "")
            fixes = re.findall(r"https?://[^\s)<>]+", cols.get("修复链接", ""))
            if not repo:
                repo = " / ".join(
                    sorted({x for f in fixes for x in re.findall(r"/openharmony/([^/]+)/", f)})
                )
            versions = cols.get("受影响的版本", cols.get("受影响的OpenHarmony版本", ""))
            desc = cols.get("漏洞描述", "")
            if not any([ids, sa, versions, desc]):
                continue
            if not ids:
                ids = [
                    sa or "OH-LOCAL-" + sha256((month + repo + desc + code).encode()).hexdigest()[:14]
                ]
            score = next((v for k, v in cols.items() if k.startswith("CVSS")), "")
            level = cols.get("严重程度", "").strip()
            if level in ("高", "中", "低"):
                level += "危"
            if level not in ("高危", "中危", "低危", "致命"):
                level = severity(score)
            for i in ids:
                rows.append(
                    {
                        "id": i,
                        "sa": sa,
                        "month": month,
                        "kind": "自身" if "漏洞描述" in headers else "第三方",
                        "desc": desc,
                        "impact": cols.get("漏洞影响", ""),
                        "repo": repo,
                        "score": score,
                        "score_header": next((k for k in cols if k.startswith("CVSS")), ""),
                        "raw_level": cols.get("严重程度", ""),
                        "level": level,
                        "versions": versions,
                        "fixes": fixes,
                        "url": url,
                    }
                )
    return rows


def match_branches(text, branches=None):
    text = re.sub(r"OpenHarmony-v", "OpenHarmony-", text, flags=re.IGNORECASE)
    # CVE-2026-42957: source has "6.0-Releas", accompanied by a 6.0.x fix link.
    text = re.sub(r"OpenHarmony-6\.0-Releas(?=\s|$)", "OpenHarmony-6.0-Release", text)
    return [
        b
        for b in (BRANCHES if branches is None else branches)
        if re.search(re.escape(b) + r"(?![a-z0-9_.-])", text, re.IGNORECASE)
    ]


def repo_key(p):
    if p.get("origin") == "本地公开清单":
        return p["repo"] + "@" + p["name"]
    if not p["repo"].startswith("third_party_"):
        return p["repo"] + ("@" + p["name"] if p.get("origin") == "嵌入声明" else "")
    suffix = p["repo"][12:]
    if p["multiple"]:
        if suffix == "musl" and p["name"].lower() == "musl":
            return "musl"
        if suffix == "wpa_supplicant":
            if p["name"].lower() == "hostapd":
                return suffix + "@hostapd"
            if "supplicant" in p["name"].lower():
                return suffix
        return suffix + "@" + p["name"]
    return suffix


def mapping_note(p):
    if not p["version"]:
        return "未取得版本，需查版本文件或发布标签"
    if p["channel"] != "未映射":
        return ""
    if p.get("origin") == "内核组件声明":
        return "项目自身内核，保留公告及社区披露入口，不能套用 Linux 规则"
    if p.get("origin") == "TPC":
        return "仅有 TPC 引用或主版本，需独立子组件上游依据"
    if p["repo"] == "third_party_skia":
        return "同一分支出现两份里程碑声明，需要构建清单确认实际引用"
    if p["repo"] == "third_party_musl":
        return "仓库同时包含其他来源的代码，不能把 OpenBSD 条目当作整个操作系统"
    if p["repo"] == "third_party_FreeBSD":
        return "未确认引入子集，不将完整 FreeBSD 发行版的 CVE 套用到此仓库"
    if p["repo"] == "third_party_lzma":
        return "LZMA SDK 与 7-Zip 整包范围有别，需要 SDK 级证据"
    if p["repo"] == "third_party_mindspore":
        return "MindSpore Lite 需独立于完整 MindSpore 产品核对"
    if p["repo"] == "third_party_mksh":
        return "版本使用发布代号，需要上游标签与公告版本的对应表"
    return "现有规则未确认匹配的厂商和产品名或可查询的上游仓库标签"


def evidence(inv, nvd, osv, curl, cves=None):
    cves = cves or {}
    index = defaultdict(list)
    for p in inv:
        key = repo_key(p)
        pkg = osv_pkg(p)
        p["osv_key"] = " / ".join(pkg) if pkg else ""
        p["channel"] = (
            " / ".join(
                x
                for x in [
                    "NVD + CVE List" if key in PAIRS.values() else "",
                    "OSV" if pkg else "",
                    "curl" if key == "curl" else "",
                    "Linux CNA" if key in ("kernel_linux_6.6", "kernel_linux_5.10") else "",
                ]
                if x
            )
            or "未映射"
        )
        p["mapping_note"] = mapping_note(p)
        index[key].append(p)

    def hit(i, p, method, result, rule, url, desc="", day="", level="", aliases=None, hints=None):
        hints = hints or {}
        return {
            "id": i,
            "branch": p["branch"],
            "repo": p["repo"],
            "component": p["name"],
            "version": p["version"],
            "baseline": p.get("normalized", p["version"]),
            "note": p.get("note", ""),
            "source": p.get("source", ""),
            "affected_files": hints.get("affected_files", []),
            "affected_functions": hints.get("affected_functions", []),
            "modules": hints.get("modules", []),
            "platforms": hints.get("platforms", []),
            "method": method,
            "result": result,
            "rule": rule,
            "url": url,
            "desc": desc,
            "day": day,
            "level": level,
            "aliases": aliases or [],
        }

    for i in sorted(set(nvd) | set(cves)):
        v = nvd.get(i, {})
        c = cves.get(i, {})
        if c.get("state") == "REJECTED" or (v.get("status") == "Rejected" and not c):
            continue
        records = [(r, "NVD/" + r[2]) for r in v.get("rules", []) if r[2] != "CNA" or not c.get("rules")]
        records.extend((r, "CVE List") for r in c.get("rules", []))
        day = c.get("published", "")[:10] or v.get("date", "")
        level = severity(c.get("score") if c.get("score") is not None else v.get("score"))
        desc = c.get("desc") or v.get("desc", "")
        cve_url = "https://www.cve.org/CVERecord?id=" + i
        for (suffix, pair, kind, rule), method in records:
            for p in index[suffix]:
                considered = rule
                if (
                    rule.get("manual")
                    and rule.get("kind") != "git"
                    and rule.get("platforms")
                    and any(
                        re.search(
                            r"\b(linux|posix|arm\d*|aarch64|x86(?:_64)?|openharmony)\b",
                            str(x),
                            re.IGNORECASE,
                        )
                        for x in rule["platforms"]
                    )
                ):
                    considered = dict(rule, manual=False)
                baseline = p.get("normalized", p["version"])
                decision = check(baseline, considered, suffix, cna=kind == "CNA")
                # Never use a partial SDK or engine milestone as a full browser build.
                if not baseline or (suffix == "skia" and p["version"].startswith("m")):
                    decision = None
                detail = " ".join(
                    k + "=" + str(x) for k, x in rule.items() if k.startswith("version") or k == "exact"
                )
                if rule.get("changes"):
                    detail += " | " + " / ".join(
                        str(x.get("at")) + "→" + str(x.get("status")) for x in rule["changes"]
                    )
                if rule.get("platforms"):
                    detail += "（适用平台待核 " + ", ".join(map(str, rule["platforms"])) + "）"
                if considered.get("manual"):
                    detail += "（含额外约束）"
                elif suffix == "libcoap" and re.search(r"4\.3\.5(-rc[123]|a|b)\b", detail):
                    detail += "（libcoap 4.3.5 发布顺序为 rc1、rc2、rc3、正式版、a、b）"
                yield hit(
                    i,
                    p,
                    method,
                    "平台不适用"
                    if rule.get("excluded")
                    else {True: "命中", False: "区间外", None: "待复核"}[decision],
                    pair + " " + detail,
                    cve_url if method == "CVE List" else "https://nvd.nist.gov/vuln/detail/" + i,
                    desc,
                    day,
                    level,
                    hints=rule,
                )
        for line, lo, hi in c.get("kernel", []):
            if number(lo) is None or number(hi) is None or number(lo) >= number(hi):
                continue
            for p in index["kernel_linux_" + line]:
                decision = check(p["version"], {"versionStartIncluding": lo, "versionEndExcluding": hi})
                yield hit(
                    i,
                    p,
                    "Linux CNA",
                    {True: "命中", False: "区间外", None: "待复核"}[decision],
                    f"Linux {line}.x  [{lo}, {hi})，按引入版本与同系列修复边界推算",
                    cve_url,
                    desc,
                    day,
                    level,
                )
    seen = set()
    for i, p, alias, aliases, v in osv:
        info = v.get("database_specific") or {}
        level = {
            "CRITICAL": "致命",
            "HIGH": "高危",
            "MODERATE": "中危",
            "MEDIUM": "中危",
            "LOW": "低危",
        }.get(str(info.get("severity")).upper(), "未评级")
        review = any(
            k in str(v.get("summary", "")).lower()
            for k in (
                "unmaintained",
                "unsound - unmaintained",
                "no longer maintained",
                "is not maintained",
            )
        )
        eco, name = osv_pkg(p)
        key = v.get("_label", tag(p)) if eco == "GIT" else p["version"]
        extra = ""
        if eco == "GIT" and not any(key in a.get("versions", []) for a in v.get("affected", [])):
            review = True
            extra = " 标签仅模糊命中"
        if alias.startswith("OESA-") and len(v.get("upstream", [])) != 1:
            review = True
            extra = " 合并公告待核对 " + ", ".join(v.get("upstream", []))
        if not v or set(v) == {"_label"}:
            review = True
        skey = (i, p["branch"], p["repo"], p["name"], p["version"], alias, review)
        if skey in seen:
            continue
        seen.add(skey)
        # Preserve both the exact OSV label and any fuzzy label above. OSV can
        # confirm the version without expressing the CNA's platform constraint.
        if not review:
            product = repo_key(p)
            rules = [r[3] for r in cves.get(i, {}).get("rules", []) if r[0] == product and r[2] == "CNA"]
            if rules and all(r.get("excluded") and r.get("platforms") for r in rules):
                platforms = sorted({str(x) for r in rules for x in r["platforms"]})
                review = True
                extra = " 版本匹配，但 CVE List 仅列出其他平台，需复核 " + ", ".join(platforms)
        yield hit(
            i,
            p,
            "OSV",
            "待复核" if review else "命中",
            alias + " " + eco + "/" + name + ("" if eco == "commit" else "@" + key) + extra,
            "https://osv.dev/vulnerability/" + alias,
            v.get("summary") or v.get("details", "")[:400],
            v.get("published", "")[:10],
            level,
            aliases,
        )
    for a in curl:
        if a.get("withdrawn"):
            continue
        for p in index["curl"]:
            for affected in a.get("affected", []):
                if p["version"].lstrip("v") in affected.get("versions", []):
                    yield hit(
                        a["id"].removeprefix("CURL-"),
                        p,
                        "curl",
                        "命中",
                        "上游明确列出版本 " + p["version"],
                        "https://curl.se/docs/" + a["id"].removeprefix("CURL-") + ".html",
                        a.get("summary", ""),
                        a.get("published", "")[:10],
                    )


def merge(official_rows, checks, nvd, states, mail, cves=None, community=(), external=()):
    import gitcode_watch

    cves = cves or {}
    records = {}

    def get(i):
        if i not in records:
            v = nvd.get(i, {})
            records[i] = {
                "id": i,
                "kind": "",
                "desc": "",
                "level": "未评级",
                "score": "",
                "date": "",
                "repos": set(),
                "branches": set(),
                "possible": set(),
                "matched_repos": set(),
                "links": [],
                "aliases": set(),
                "status": states.get(i, {}).get("state", ""),
                "nvd": v.get("status", ""),
                "sources": set(),
                "review": False,
            }
        return records[i]

    for a in sorted(official_rows, key=lambda r: r["month"]):
        t = get(a["id"])
        t.update(
            kind=a["kind"],
            level=a["level"],
            score=a["score"],
            desc="。".join(filter(None, [a["desc"], a["impact"]])),
            date=a["month"],
        )
        branches = match_branches(a["versions"])
        repos = [r.strip() for r in a["repo"].split(" / ") if r.strip()]
        t["repos"].update(repos)
        if branches:
            # Keep the pairs from each individual advisory row before aggregating by ID.
            t.setdefault("official_targets", set()).update((b, r) for b in branches for r in repos)
        if a["sa"] and a["sa"] not in ("NA", "-", "N/A"):
            t["aliases"].add(a["sa"])
        t["branches"].update(branches)
        t["links"].insert(0, a["url"])
        t["sources"].add("公告")
    for db in (nvd, cves):
        for i, v in db.items():
            if v["own"] and i not in records:
                t = get(i)
                src = cves.get(i, {})
                explicit = (
                    src.get("cna", "").lower() == "openharmony"
                    or "openharmony"
                    in (src.get("desc", "") + " " + nvd.get(i, {}).get("desc", "")).lower()
                )
                t.update(kind="外部提及" if explicit else "外部待核", review=True)
    for h in checks:
        if h["result"] in ("区间外", "平台不适用"):
            continue
        t = get(h["id"])
        if not t["kind"]:
            t["kind"] = "上游"
        t["repos"].add(h["repo"])
        t["sources"].add(h["method"])
        if h["result"] == "命中":
            t["possible"].add(h["branch"])
            t["matched_repos"].add(h["repo"])
        else:
            t["review"] = True
        if not t["desc"]:
            t["desc"] = h["desc"]
        if not t["date"]:
            t["date"] = h["day"]
        if t["level"] == "未评级" and "公告" not in t["sources"]:
            t["level"] = h["level"] or "未评级"
        t["aliases"].update(h["aliases"])
        t["links"].append(h["url"])
    alias = {a: i for i, t in records.items() for a in t["aliases"]}
    for x in external:
        i = alias.get(x["id"], x["id"])
        t = get(i)
        if not t["kind"]:
            t.update(
                kind="外部提及" if x["own"] else "外部待核",
                review=True,
                desc=x["title"],
                date=x["date"][:10],
            )
        if x["own"] and "公告" not in t["sources"]:
            t["declared_notice"] = True
        t["sources"].add(x["source"])
        t["links"].append(x["url"])
        if len(x["ids"]) == 1 and x["key"] != i and x["key"] not in records:
            alias[x["key"]] = i
            t["aliases"].add(x["key"])
        if x["date"] and "T" in x["date"]:
            t.setdefault("disclosure_dates", []).append(x["date"])
    gitcode_watch.attach(community, official_rows, records, get)
    for m in mail:
        for code in m["ids"] or ["OH-MAIL-" + sha256(m["link"].encode()).hexdigest()[:14]]:
            t = get(alias.get(code, code))
            if not t["kind"]:
                t.update(kind="邮件线索", review=True, desc=m["title"])
            t["links"].append(m["link"])
            t["sources"].add("邮件")
    for i, t in records.items():
        v = nvd.get(i)
        c = cves.get(i)
        if c:
            t["sources"].add("CVE List")
            if c.get("published"):
                t.setdefault("disclosure_dates", []).append(c["published"])
            if not t["desc"]:
                t["desc"] = c["desc"]
            if not t["date"]:
                t["date"] = c["published"][:10]
            if (t["level"] == "未评级" or "公告" not in t["sources"]) and c["score"] is not None:
                t.update(level=severity(c["score"]), score=c["score"])
            if not t["status"]:
                t["status"] = c["state"]
        if v:
            t["sources"].add("NVD")
            if not t["desc"]:
                t["desc"] = v["desc"]
            if not t["date"]:
                t["date"] = v["date"]
            if (t["level"] == "未评级" or ("公告" not in t["sources"] and t["score"] == "")) and v[
                "score"
            ] is not None:
                t.update(level=severity(v["score"]), score=v["score"])
            t["links"].append("https://nvd.nist.gov/vuln/detail/" + i)
        if i.startswith("CVE-"):
            t["links"].append("https://www.cve.org/CVERecord?id=" + i)
        if i in states:
            t["sources"].add(states[i].get("source", "CVE Services"))
            if states[i].get("url"):
                t["links"].append(states[i]["url"])
        if not t["desc"]:
            t["desc"] = "公告未列详细描述，参见原文及上游记录"
        t["links"] = list(dict.fromkeys(t["links"]))
        t["related_issues"] = sorted(t.get("related_issues", []), key=lambda x: x["id"])
        t["fix_prs"] = sorted({x["url"] for x in t["related_issues"] if x["kind"] == "PR"})
        t["patch_verified"] = None
        t["stage"] = "screening"
        t["aliases"].discard(i)
        for k in ("repos", "branches", "possible", "matched_repos", "aliases", "sources"):
            t[k] = sorted(t[k], reverse=True)
        if "official_targets" in t:
            t["official_targets"] = [list(pair) for pair in sorted(t["official_targets"])]
        rejected = t["status"] == "REJECTED" or (not t["status"] and t["nvd"] == "Rejected")
        t["group"] = (
            "已拒绝"
            if rejected
            else "维护分支公告"
            if t["branches"]
            else "内核初筛"
            if t["possible"] and "Linux CNA" in t["sources"]
            else "上游初筛"
            if t["possible"]
            else "待复核"
            if t["review"]
            else "历史公告"
        )
    return sorted(
        records.values(),
        key=lambda t: (t["date"][:7], t["group"] == "维护分支公告", t["date"], t["id"]),
        reverse=True,
    )


ENGINE = re.compile(
    r"(?<![A-Za-z0-9])(?:V8|Blink|Skia|PDFium|WebRTC|ANGLE|Sandbox)(?![A-Za-z0-9])",
    re.IGNORECASE | re.ASCII,
)
SANDBOX_CONTEXT = re.compile(
    r"\b(?:inside|outside|within)\s+(?:(?:the|a)\s+)?sandbox\b", re.IGNORECASE | re.ASCII
)


def chromium_only(t):
    repos = t.get("matched_repos") or t.get("repos", [])
    return bool(repos) and all(
        r == "third_party_chromium" or r.startswith("tpc_chromium_") for r in repos
    )


def prioritize(t, stages):
    """Routing priority, independent of the six mutually exclusive evidence groups."""
    group = t["group"]
    pending = sorted(set(t["possible"]) - set(t["branches"]))
    t["active_branches"] = [b for b in pending if stages.get(b) == "主动"]
    t["passive_branches"] = [b for b in pending if stages.get(b) == "被动"]
    t["unknown_branches"] = [b for b in pending if stages.get(b) not in ("主动", "被动")]
    try:
        value = float(t.get("score"))
    except (ValueError, TypeError):
        value = None
    high = value >= 7 if value is not None else t["level"] in ("致命", "高危")
    t["chromium_only"] = chromium_only(t)
    tpc = any(
        x.get("org") == "openharmony-tpc" and x.get("repo", "").startswith("chromium_")
        for x in t.get("related_issues", [])
    )
    # Scope prose such as "inside the sandbox" does not name the affected module.
    text = " ".join([t.get("desc", ""), t.get("title", ""), *t.get("component_hints", [])])
    core = ENGINE.search(SANDBOX_CONTEXT.sub(" ", text))
    t["chromium_broad"] = False
    if group == "已拒绝" or t.get("excluded_only"):
        return "P3", "编号已拒绝或公开规则明确排除平台"
    if group == "维护分支公告":
        return "P0", "官方公告已列明维护分支"
    if t.get("declared_notice") or t.get("kind") == "外部提及":
        return "P0", "公开安全通告提及项目，需核实范围"
    if group == "内核初筛":
        return ("P2", "内核高危候选只进摘要") if high else ("P3", "内核中低危或未评级，留档")
    if t["chromium_only"] and group in ("上游初筛", "待复核"):
        if (
            group == "上游初筛"
            and (tpc or (core and high))
            and (t["active_branches"] or (t["passive_branches"] and value is not None and value >= 7))
        ):
            return "P1", (
                "Chromium 版本命中并关联 TPC 公开修复记录"
                if tpc
                else "Chromium 核心模块 " + core[0] + " 高危候选"
            )
        if not tpc:
            t["chromium_broad"] = True
        return "P2", (
            "Chromium 上游范围较宽，按日汇总，ArkWeb 实际功能待核"
            if group == "上游初筛"
            else "Chromium 规则待复核，按日汇总"
        )
    if group == "上游初筛":
        if (
            t["active_branches"]
            and t["level"] != "低危"
            and (value is None or value >= 4 or t["level"] == "未评级")
        ):
            return "P1", "主动维护分支命中中危及以上或未评级记录"
        if t["passive_branches"] and value is not None and value >= 7:
            return "P1", "被动维护分支命中 CVSS ≥ 7.0"
        if t["unknown_branches"]:
            return "P2", "维护阶段待核对"
        return "P2", "主动期低危、被动期低于阈值或缺少分值"
    if group == "待复核":
        return "P2", "公开线索或版本条件需核对"
    return "P3", "仅有非当前维护分支的历史证据"
