"""Read-only public tracking of disclosed identifiers, published fixes and supplied references.
Does not search code, probe products or ingest private reports or issue bodies.
"""

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import quote, urlsplit

from collect import BASE, CACHE, dump, load
from sources import resource, track

ID = re.compile(
    r"(?<![A-Za-z0-9])(?:CVE-\d{4}-\d{4,}|OpenHarmony-SA-\d{4}-\d{4,}"
    r"|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|AVD-\d{4}-[A-Za-z0-9-]+)(?![A-Za-z0-9])",
    re.IGNORECASE | re.ASCII,
)
CORE = re.compile(
    "^(?:kernel_liteos_|drivers_hdf_core|drivers_peripheral|multimedia_|communication_|arkcompiler_|arkui_ace_engine|web_webview|security_|hiviewdfx_|third_party_)"
)


def references():
    for url in load(BASE / "public_references.json", []):
        key = canonical(url)
        if not key:
            continue
        org, repo, kind, number = key.split("/")
        yield org, repo, ("pulls" if kind == "PR" else "issues"), number


API = "https://api.gitcode.com/api/v5/repos/"
ARCHIVE = CACHE / "community.json"


def codes(text):
    out = []
    for match in ID.findall(text or ""):
        code = match.upper().replace("OPENHARMONY-SA-", "OpenHarmony-SA-")
        if code.startswith("GHSA-"):
            code = "GHSA-" + code[5:].lower()
        if code not in out:
            out.append(code)
    return out


def canonical(url):
    u = urlsplit(url)
    if u.hostname not in ("gitcode.com", "gitee.com", "atomgit.com", "github.com"):
        return ""
    m = re.match(
        r"^/(openharmony(?:-tpc)?)/([\w.-]+)/(pulls?|merge_requests?|issues?)/(\d+)(?:/|$)",
        u.path,
        re.IGNORECASE,
    )
    if not m:
        return ""
    kind = "ISSUE" if m[3].lower().startswith("issue") else "PR"
    return f"{m[1].lower()}/{m[2].lower()}/{kind}/{m[4]}"


def public_item(org, repo, kind, row, supplied=False):
    if not isinstance(row, dict) or row.get("private") or row.get("confidential"):
        return None
    n = str(row.get("number", ""))
    if not n.isdigit():
        return None
    ispr = kind == "pulls"
    marker = "PR" if ispr else "ISSUE"
    title = " ".join(str(row.get("title", "")).split())[:300]
    labels = [v["name"] for v in row.get("labels") or [] if isinstance(v, dict) and v.get("name")]
    ids = codes(title)
    declared = any(
        x.lower()
        in ("security", "security-fix", "security advisory", "安全公告", "安全修复", "安全漏洞")
        for x in labels
    )
    disclosed = bool(
        re.search(
            r"\bsecurity (?:fix|advisory)\b|安全公告|安全漏洞修复", title, re.IGNORECASE | re.ASCII
        )
    )
    # Unnumbered public notices and explicitly marked responses can be imported without a seed.
    labelled = declared or any(
        x.lower() in ("security notice", "security report", "安全通告", "安全响应") for x in labels
    )
    declared = labelled or disclosed
    if not (ids or declared or supplied):
        return None
    if declared and not ids:
        ids = codes(str(row.get("body") or "")[:4096])
    url = f"https://gitcode.com/{org}/{repo}/{'pull' if ispr else 'issues'}/{n}"
    if row.get("html_url") and canonical(row["html_url"]) != canonical(url):
        return None
    return {
        "id": f"OH-{marker}-{repo}-{n}",
        "repo": repo,
        "org": org,
        "kind": marker,
        "title": title,
        "ids": ids,
        "url": url,
        "date": row.get("created_at") or "",
        "updated": row.get("updated_at") or "",
        "state": row.get("state") or "",
        "ref": (row.get("base") or {}).get("ref", ""),
        "declared": declared,
        "confirmed_notice": disclosed,
        "category": "公开编号"
        if ids
        else "已标明安全性质的公开记录"
        if declared
        else "方案指定公开线索，待社区确认",
    }


def collect(roots, offline, limit=4):
    data = load(ARCHIVE, {"items": {}, "cursor": 0, "since": {}})
    for item in data["items"].values():
        # Repair historical links even when the upstream is offline or throttling requests.
        item["ids"] = list(dict.fromkeys(item["ids"] + codes(item["title"])))
        if item["ids"]:
            item["category"] = "公开编号"
    if offline:
        track("gitcode", "cached" if data["items"] else "absent")
        return list(data["items"].values())
    repos = sorted(
        {("openharmony", p["repo"]) for p in roots if CORE.search(p["repo"])}
        | {("openharmony-tpc", r) for r in ("chromium_src", "chromium_v8", "chromium_third_party")}
    )
    always = [("openharmony", r) for r in ("hiviewdfx_hilog", "third_party_curl", "third_party_ffmpeg")]
    selected = [repos[(data["cursor"] + i) % len(repos)] for i in range(min(limit, len(repos)))]
    now = datetime.now(UTC)

    def check_seed(key):
        org, repo, kind, n = key
        url = API + f"{org}/{repo}/{kind}/{n}"
        obj = resource("gitcode", url, False, 86400, "json")
        return public_item(org, repo, kind, obj, True)

    incomplete = set()
    deferred = set()

    # A missing entry denotes a new scope or an older one-page checkpoint.
    # A completed scope stores None. In-progress scopes keep the original
    # poll time so updates received during pagination are seen next time.
    paging = data.setdefault("paging", {})
    watermark = (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def recent(key):
        org, repo, kind = key
        scope = "/".join(key)
        since = data["since"].get(scope, "")
        pending = paging.get(scope) or {}
        first_page = pending.get("page", 1)
        through = pending.get("through", watermark)
        backfill = pending.get("backfill", scope not in paging)
        result = []
        for page in range(first_page, first_page + 3):
            url = API + scope + f"?state=all&per_page=30&page={page}&sort=updated&direction=desc"
            if since and kind == "issues" and not backfill:
                url += "&since=" + quote(since)
            status = []
            rows = resource("gitcode", url, False, 600, "json", 8, outcome=status)
            if status and status[0] in ("deferred", "failed"):
                if status[0] == "deferred":
                    deferred.add((org, repo))
                else:
                    incomplete.add((org, repo))
                return result
            if not isinstance(rows, list):
                if status != ["absent"]:
                    incomplete.add((org, repo))
                    track("gitcode", "failed", url)
                return result
            for obj in rows:
                rec = public_item(org, repo, kind, obj)
                if rec:
                    result.append(rec)
            # First run samples up to 90 recent rows. Do the same once on
            # upgrade, then stop at the previous time boundary for PRs.
            if len(rows) < 30 or (not since and page >= 3):
                break
            if since and (not backfill or page >= 3):
                try:
                    oldest = datetime.fromisoformat(rows[-1]["updated_at"])
                    if oldest < datetime.fromisoformat(since):
                        break
                except (KeyError, ValueError, TypeError):
                    pass
        else:
            paging[scope] = {"page": page + 1, "through": through, "backfill": backfill}
            track("gitcode", "deferred")
            return result
        if not status or status[0] in ("success", "cached"):
            data["since"][scope] = through
            paging[scope] = None
        return result

    groups = [
        recent((o, r, k)) for o, r in dict.fromkeys(always + selected) for k in ("issues", "pulls")
    ]
    seeds = [check_seed(key) for key in references()]
    for entry in seeds + [x for group in groups for x in group]:
        if entry:
            data["items"][entry["id"]] = entry
    # Retry a failed repository on the next turn. A persistent error must not
    # pin rotation forever. Only successful scopes advance their own watermark.
    advanced = 0
    for key in selected:
        if key in deferred:  # no attempt during provider cooldown
            break
        if key in incomplete and data.get("retry_repo") != "/".join(key):
            data["retry_repo"] = "/".join(key)
            break
        data.pop("retry_repo", None)
        advanced += 1
    data["cursor"] = (data["cursor"] + advanced) % max(1, len(repos))
    data["repo_count"] = len(repos)
    dump(ARCHIVE, data)
    return list(data["items"].values())


def attach(entries, rows, records, get):
    """Only explicit identifiers and unambiguous official reference links can establish identity."""
    from collections import defaultdict

    bylink = defaultdict(set)
    aliases = {a: i for i, t in records.items() for a in t["aliases"]}
    for row in rows:
        for link in row.get("fixes", []):
            key = canonical(link)
            if key:
                bylink[key].add(row["id"])
    for row in rows:
        t = get(row["id"])
        for url in row.get("fixes", []):
            key = canonical(url)
            if key and len(bylink[key]) == 1:
                _, _repo, kind, n = key.split("/")
                orig = urlsplit(url).path.split("/")[2]
                uid = f"OH-{kind}-{orig}-{n}"
                if uid not in records:
                    t["aliases"].add(uid)
    for obj in entries:
        linked = bylink[canonical(obj["url"])]
        ids = {aliases.get(i, i) for i in obj["ids"]}
        if len(linked) == 1 and not ids:
            ids.update(linked)
        if not ids:
            ids.add(obj["id"])
        for i in sorted(ids):
            t = get(i)
            if not t["kind"]:
                t.update(kind="社区记录", review=True, desc=obj["title"], date=obj["date"][:10])
            t["repos"].add(obj["repo"])
            t["links"].append(obj["url"])
            t["sources"].add("GitCode")
            t.setdefault("related_issues", []).append(obj)
            if (
                obj.get("confirmed_notice")
                and not obj["ids"]
                and not obj["repo"].startswith("third_party_")
                and obj["org"] == "openharmony"
            ):
                t["declared_notice"] = True
            if len(ids) == 1 and len(linked) <= 1 and (not linked or i in linked) and obj["id"] != i:
                t["aliases"].add(obj["id"])
