"""Trace branch evidence without treating certification or missing tags as EOL."""

import re
from datetime import date, datetime
from urllib.parse import quote

import sources
from collect import issues
from screen import lifecycle, patch_table
from versions import month_offset

RELEASE = "https://raw.gitcode.com/openharmony/release-management/raw/master/"
DIRECTORY = "https://api.gitcode.com/api/v5/repos/openharmony/release-management/contents/"
MIRROR = "https://api.github.com/repos/openharmony/release-management/contents/"
RAW_MIRROR = "https://raw.githubusercontent.com/openharmony/release-management/master/"
DATES = r"(?:20\d{2}[年./-])?\d{1,2}[月./-]\d{1,2}日?"
NAME = r"OpenHarmony[- ]+(\d+(?:\.\d+){1,2}(?:\.[xX*])?)[- ](Release|LTS)"
STOP = re.compile(NAME + r"\s*分支(?:从|自)\s*(" + DATES + r")\s*起?停止维护")
EXTEND = re.compile(
    NAME + r"\s*分支(?:的)?(?:维护期|维护时间|维护周期)?(?:延长|延期|延长维护)至\s*(" + DATES + r")"
)


def day(value, year=None):
    parts = [int(x) for x in re.findall(r"\d+", value)]
    if len(parts) == 2 and year:
        parts.insert(0, year)
    if len(parts) == 3:
        try:
            return date(*parts).isoformat()
        except ValueError:
            pass
    return ""


def fetch_notices(cached):
    def index(data):
        if not isinstance(data, list) or not data:
            raise ValueError("missing Release SIG directory")
        names = [x["name"] for x in data if isinstance(x, dict) and x.get("type") == "file"]
        if "OpenHarmony生命周期发布公告.md" not in names:
            raise ValueError("incomplete Release SIG directory")
        return sorted(
            n
            for n in names
            if re.fullmatch(r"OpenHarmony[^/\\?#]*\.md", n)
            and re.search("停止维护|维护策略|延期|延长|调整", n)
        )

    def validate(body):
        if "OpenHarmony" not in body or "维护" not in body or "<!doctype html" in body.lower():
            raise ValueError("unreadable notice")
        return body

    key = "Release-SIG"

    def read(urls, kind, validate):
        candidates = []
        for url in urls:
            outcome = []
            data = sources.resource(key, url, cached, 21600, kind, outcome=outcome, transform=validate)
            if data is None:
                continue
            stamp = sources.stamp(key, url)
            if not cached and outcome in (["success"], ["cached"]):
                return data, url, stamp
            candidates.append((data, url, stamp))
        if not cached:
            reason = "沿用旧缓存" if candidates else "无可用缓存"
            issues.append(f"Release SIG 双源不可用，{reason}，需复核 {urls[0]}")
        return max(candidates, key=lambda x: x[2], default=(None, urls[0], 0))

    files, directory, _ = read((DIRECTORY, MIRROR), "json", index)
    notices = []
    for name in (files or [])[:48]:
        path = quote(name)
        content, url, stamp = read((RELEASE + path, RAW_MIRROR + path), "text", validate)
        if content:
            notices.append({"url": url, "body": content, "ts": stamp})
    return notices, {
        "listed": len(files or []),
        "read": len(notices),
        "available": files is not None,
        "url": directory,
    }


def adjustments(docs, cutoff):
    for doc in docs:
        text = doc["body"]
        signed = re.search(r"Release\s*SIG(?:\s*<br\s*/?>)?\s*(20\d{2}年\d+月\d+日)", text, re.I)
        posted = day(signed[1]) if signed else ""
        if not posted or posted > cutoff.isoformat():
            continue
        # Some signed notices name several Release lines and take effect on issue.
        for m in re.finditer(
            r"OpenHarmony[- ]+([\d.]+(?:\s*&\s*[\d.]+)*)-(Release|LTS)(?:两个)?分支从即日起停止维护",
            text,
        ):
            for version in re.split(r"\s*&\s*", m[1]):
                yield dict(
                    version=version,
                    suffix=m[2],
                    kind="stop",
                    day=posted,
                    issued=posted,
                    excerpt=m[0],
                    url=doc["url"],
                )
        for kind, regex in (("stop", STOP), ("extend", EXTEND)):
            for match in regex.finditer(text):
                version, suffix, when = match.groups()
                value = day(when, int(posted[:4]))
                if value:
                    yield dict(
                        version=version,
                        suffix=suffix,
                        kind=kind,
                        day=value,
                        issued=posted,
                        excerpt=match[0],
                        url=doc["url"],
                    )


def applies(branch, event):
    version = event["version"]
    if version == "5.1" and branch == "OpenHarmony-5.1.0-Release":
        return event["suffix"] == "Release"
    pattern = re.escape(version)
    if version[-1] in "xX*":
        pattern = re.escape(version[:-1]) + r"\d+"
    return bool(re.fullmatch("OpenHarmony-" + pattern + "-" + event["suffix"], branch))


def certification(branch, policy):
    version = branch.split("-")[1]
    for line in policy.splitlines():
        m = re.match(r"^\|\s*OpenHarmony\s+([\d.]+)\s+(?:Release|LTS)", line)
        if not m or version not in (m[1], m[1] + ".0"):
            continue
        if branch.endswith("LTS") != ("LTS" in line):
            continue
        found = re.search(r"认证截[至止]\s*(预计)?(" + DATES + r")", line)
        if found:
            return ("预计 " if found[1] else "") + day(found[2])
    return ""


def at(ts):
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds") if ts else ""


def assess(pages, policy, cutoff, docs, previous=()):
    latest = max(pages)
    current = pages[latest]
    tags = patch_table(current["body"])
    released = re.search(r"发布于\s*(" + DATES + r")", current["body"])
    rules = sorted(adjustments(docs, cutoff), key=lambda r: r["issued"])
    strategy = (policy.get("lifecycle") or {}).get("body", "")
    policy = {k: v or {} for k, v in policy.items()}
    rows = list(lifecycle(pages, policy, cutoff))
    identified = {r["branch"] for r in rows}
    history = {}
    for month, page in sorted(pages.items()):
        for branch in patch_table(page["body"]):
            history[branch] = month
    for b in dict.fromkeys([*history, *previous]):
        if b not in identified:
            rows.append(
                dict(
                    branch=b,
                    stage="待确认",
                    date="",
                    month=latest,
                    status="本期缺少标签",
                    source=current.get("url", ""),
                    tag="",
                    patch="",
                    policy="",
                    policy_source=policy.get("lifecycle", {}).get("url", ""),
                )
            )
    notes = policy.get("notes", {})
    released_branches = {
        f"OpenHarmony-{v}-{kind}": text
        for v, kind, text in re.findall(
            r"OpenHarmony v?([\d.]+) (Release|LTS) \((\d{4}-\d{2}-\d{2})\)", notes.get("body", "")
        )
    }
    for b, text in released_branches.items():
        if (
            b not in identified
            and b not in history
            and b not in previous
            and text <= cutoff.isoformat()
            and day(text)
            and (cutoff - date.fromisoformat(text)).days <= 100
        ):
            rows.append(
                dict(
                    branch=b,
                    stage="待确认",
                    date=text,
                    month=latest,
                    status="新发行待核对标签",
                    source=current.get("url", ""),
                    policy_source=policy.get("lifecycle", {}).get("url", ""),
                )
            )
    for r in rows:
        b = r["branch"]
        if b in released_branches:
            r.update(date=released_branches[b], release=notes.get("url", ""))
        begin = day(r.get("date", ""))
        lts = b.endswith("-LTS")
        r.update(
            version=b.split("-")[1],
            start=begin,
            start_basis="按发布日推算" if begin else "待确认",
            active_end="",
            default_end="",
            official_end="",
            certification=certification(b, strategy),
            bulletin_date=day(released[1]) if released else "",
            fetched=at(current.get("ts")),
            last_tag=history.get(b, ""),
            notice="",
            excerpt="",
            notice_date="",
            end_kind="",
            policy_fetched=at(policy.get("lifecycle", {}).get("ts")),
        )
        if begin:
            start = date.fromisoformat(begin)
            r["active_end"] = month_offset(start, 24 if lts else 12).isoformat()
            r["default_end"] = month_offset(start, 42 if lts else 24).isoformat()
        relevant = [x for x in rules if applies(b, x)]
        if b not in tags and b.endswith("-Release") and b.replace("-Release", "-LTS") in tags:
            r["status"] = "同系列 LTS 已列明，原 Release 的状态待核实"
        stopped = r["stage"] == "已停维"
        if relevant:
            x = relevant[-1]
            r.update(
                notice=x["url"],
                notice_date=x["issued"],
                excerpt=x["excerpt"],
                official_end=x["day"],
                end_kind=x["kind"],
            )
            if x["kind"] == "stop" and x["day"] <= cutoff.isoformat():
                stopped = True
            if x["kind"] == "extend" and not stopped and b in tags:
                if r["active_end"] and r["active_end"] <= cutoff.isoformat() < x["day"]:
                    r["stage"] = "被动"
                    r["status"] = "延期通知，阶段按默认策略推算"
                elif x["day"] <= cutoff.isoformat():
                    r["stage"] = "待确认"
        if stopped:
            r.update(stage="已停维", status="公告明示停止维护")
        elif b not in tags or not strategy or r["stage"] not in ("主动", "被动"):
            r["stage"] = "待确认"
            if b in tags:
                r["status"] = "当期标签可见，生命周期需复核"
        r["tracked"] = b in tags and not stopped
        r["maintained"] = r["tracked"] and r["stage"] in ("主动", "被动")
    return rows


def transitions(previous, current):
    before = {r["branch"]: r for r in previous}
    events = []
    for row in current:
        b = row["branch"]
        prior = before.get(b, {})
        if any(
            row.get(k) != prior.get(k)
            for k in ("stage", "tracked", "official_end", "certification", "date")
        ):
            events.append(
                dict(
                    branch=b,
                    before=prior.get("stage", "未登记"),
                    after=row["stage"],
                    basis=row["status"],
                    source=row.get("notice") or row["source"],
                )
            )
    return events
