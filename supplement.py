import hashlib
import json
import re
import time
import xml.etree.ElementTree as ET

import requests

import sources
from collect import CACHE, dump, fetch, get, issues, load, notices, observe, parallel
from feeds import CVE

RSS = "https://lists.openatom.io/hyperkitty/list/security@openharmony.io/feed/"


def mail(offline):
    data = fetch("security/rss.json", [RSS], 900, offline, lambda b: b"<item>" in b)
    if not data:
        return []
    result = []
    for item in ET.fromstring(data["body"]).findall(".//item"):
        text = item.findtext("title", "") + " " + item.findtext("description", "")
        ids = sorted(
            set(re.findall(r"CVE-\d{4}-\d{4,}|OpenHarmony-SA-\d{4}-\d{4,}", text, re.IGNORECASE))
        )
        result.append(
            {
                "title": item.findtext("title"),
                "link": item.findtext("link"),
                "date": item.findtext("pubDate"),
                "ids": ids,
            }
        )
    return result


def lookup(i, offline):
    path = CACHE / "cve" / (i + ".json")
    old = load(path, {})
    ttl = 172800 if old.get("state") in ("PUBLISHED", "REJECTED") else 3600
    if old.get("state") == "未查到公开记录" and not old.get("id_checked"):
        ttl = 0
    if offline or time.time() - old.get("ts", 0) < ttl:
        observe("cve_services", "cached" if old else "absent", old.get("ts"))
        return old
    url = "https://cveawg.mitre.org/api/cve/" + i
    for _ in range(2):
        try:
            r = get(url)
            if r.status_code == 404 and r.json().get("error") == "CVE_RECORD_DNE":
                id_url = "https://cveawg.mitre.org/api/cve-id/" + i
                res = get(id_url)
                obj = {
                    "state": "未查到公开记录",
                    "url": id_url,
                    "record_url": url,
                    "ts": time.time(),
                    "id_checked": True,
                }
                if res.status_code == 200:
                    reply = res.json()
                    if reply.get("cve_id") != i:
                        raise ValueError("unexpected CVE ID")
                    if reply.get("state") in ("RESERVED", "REJECTED", "PUBLISHED"):
                        obj.update(state=reply["state"], id_response=reply)
                elif res.status_code != 404:
                    res.raise_for_status()
            else:
                r.raise_for_status()
                v = r.json()
                meta = v["cveMetadata"]
                if meta["cveId"] != i:
                    raise ValueError("ID mismatch")
                obj = {
                    "state": meta["state"],
                    "url": url,
                    "ts": time.time(),
                    "cna": meta.get("assignerShortName"),
                    "published": meta.get("datePublished"),
                }
            dump(path, obj)
            observe("cve_services", "success", obj["ts"])
            return obj
        except (requests.RequestException, ValueError, KeyError):
            time.sleep(1)
    observe("cve_services", "failed", old.get("ts"))
    issues.append("CVE Services 未更新 " + i)
    return old


def states(pages, offline, extra=()):
    ids = sorted({i for m in sorted(pages)[-2:] for i in CVE.findall(pages[m]["body"])})
    # Revisit previously unresolved IDs after they leave the rolling window.
    ids += sorted(
        p.stem
        for p in (CACHE / "cve").glob("CVE-*.json")
        if p.stem not in ids and load(p).get("state") in ("未查到公开记录", "RESERVED")
    )
    ids += sorted(set(extra) - set(ids))
    parallel(lambda i: lookup(i, offline), ids)
    return {p.stem: load(p) for p in (CACHE / "cve").glob("CVE-*.json")}


UPSTREAM_BUDGET = 12


def upstream_states(records, offline, budget=UPSTREAM_BUDGET):
    """Backfill missing public IDs without changing the official bulletin census."""
    name = "CVE-upstream"
    ttl = 2 * 86400
    now = time.time()
    retry_delay = 12 * 3600
    # A failed response must not advance the successful cache's timestamp.
    checkpoint = sources.CACHE / "public" / "CVE-upstream-retries.json"
    try:
        retries = {} if offline else load(checkpoint, {})
    except ValueError:
        retries = {}
    if not isinstance(retries, dict):
        retries = {}
    pending = {}
    rows = []
    for row in records:
        if row["kind"] != "上游" or row["status"] or not CVE.fullmatch(row["id"]):
            continue
        if row["group"] == "已拒绝":
            continue
        url = "https://cveawg.mitre.org/api/cve-id/" + row["id"]
        stamp = sources.stamp(name, url)
        attempted = retries.get(row["id"])
        if isinstance(attempted, (int, float)) and 0 <= attempted <= now and (not stamp or stamp < attempted):
            pending[row["id"]] = attempted
        last = max(stamp, pending.get(row["id"], 0))
        rows.append((last, not row["possible"], url, row, stamp))
    # These categories are exclusive. A stale fallback may still be displayed,
    # but it does not count as a completed check for this round.
    queue = dict(total=len(rows), confirmed=0, absent=0, budget_wait=0, backoff=0,
                 limited=0, failed=0, pending=0, next_due=0)
    host = "cveawg.mitre.org"
    items = []

    def postpone(reason, until):
        queue[reason] += 1
        queue["pending"] += 1
        queue["next_due"] = min(queue["next_due"] or until, until)
        return reason

    for _, _, url, row, stamp in sorted(rows, key=lambda item: item[:3]):
        code = row["id"]
        cached = True
        waiting = ""
        if not offline and (not stamp or now - stamp >= ttl):
            if code in pending and now - pending[code] < retry_delay:
                waiting = postpone("backoff", pending[code] + retry_delay)
            elif sources.cooldown.get(host, 0) > time.time():
                waiting = postpone("limited", sources.cooldown[host])
            elif budget <= 0:
                waiting = postpone("budget_wait", now)
            if waiting:
                sources.track(name, "deferred")
                if not stamp:
                    items.append((code, waiting, "deferred", "", 0))
                    continue
            else:
                cached = False
                budget -= 1

        def validate(reply, expected=row["id"]):
            if not isinstance(reply, dict) or reply.get("cve_id") != expected:
                raise ValueError("unexpected CVE ID")
            if reply.get("state") not in ("PUBLISHED", "RESERVED", "REJECTED"):
                raise ValueError("unexpected CVE state")
            return reply["state"]

        outcome = []
        state = sources.resource(name, url, cached, ttl, "json", outcome=outcome, transform=validate)
        result = waiting
        if "failed" in outcome:
            pending[code] = time.time()
            result = postpone("failed", pending[code] + retry_delay)
        elif "deferred" in outcome:
            result = postpone("limited", sources.cooldown.get(host, now))
        elif not waiting and not offline:
            result = "absent" if "absent" in outcome else "confirmed"
            queue[result] += 1
            if not cached:
                stamp = sources.stamp(name, url)
                pending.pop(code, None)
        if state in ("PUBLISHED", "RESERVED", "REJECTED"):
            row["status"] = state
            row["sources"].append("CVE Services")
            row["links"].append(url)
            if state == "REJECTED":
                row["group"] = "已拒绝"
        if not offline:
            method = "deferred" if waiting or "deferred" in outcome else "cache" if cached else "request"
            items.append((code, result, method, row["status"], stamp))
    if not offline:
        sources.counters(name)["queue"] = queue
        if pending != retries:
            dump(checkpoint, pending)
    return items


def osv_pkg(p):
    if p.get("origin") == "本地公开清单":
        # Nested declarations may belong to an unrelated library. No automatic external upload.
        return None
    if not p.get("version") or p["version"].startswith("ref:") or p["version"].endswith(".x"):
        return None
    if re.fullmatch(r"[0-9a-fA-F]{40}", p["version"]):
        return "commit", p["version"]
    if p["repo"] == "tpc_chromium_v8":
        return "GIT", "https://chromium.googlesource.com/v8/v8.git"
    if p["repo"] == "third_party_chromium":
        return "GIT", "https://chromium.googlesource.com/chromium/src.git"
    if p["repo"] == "tpc_chromium_third_party_skia":
        return "GIT", "https://skia.googlesource.com/skia.git"
    if not p["repo"].startswith("third_party_"):
        return None
    repo = p["repo"][12:]
    rpm = re.search(r"\.oe(\d\d)(\d\d)sp(\d+)$", p["version"])
    if rpm and p["name"].startswith("openEuler:"):
        package = p["name"].split(":", 1)[1]
        return f"openEuler:{rpm[1]}.{rpm[2]}-LTS-SP{rpm[3]}", {"HarfBuzz": "harfbuzz"}.get(
            package, package
        )
    if repo.startswith("rust_") and repo != "rust_rust":
        name = repo[5:]
        return "crates.io", {
            "rust-openssl": "openssl",
            "rust-cexpr": "cexpr",
            "codespan": "codespan-reporting",
            "lazy-static.rs": "lazy_static",
            "static-assertions-rs": "static_assertions",
            "strsim-rs": "strsim",
            "which-rs": "which",
        }.get(name, name)
    if repo in ("jinja2", "pyyaml", "markupsafe"):
        return "PyPI", repo
    if repo in ("parse5", "css-what", "typescript", "decimal.js", "weex-loader"):
        return "npm", repo
    if p["multiple"]:
        if repo == "wpa_supplicant":
            return "GIT", "https://w1.fi/hostap.git"
        if repo == "musl" and p["name"].lower() == "musl":
            return "GIT", "https://git.musl-libc.org/git/musl"
        if repo == "musl" and "openbsd" in p["name"].lower():
            return None
    url = p.get("upstream", "").strip()
    gh = re.match(r"https?://github\.com/([\w.-]+/[\w.-]+)(?:/|$)", url)
    if gh:
        return "GIT", "https://github.com/" + gh[1].removesuffix(".git") + ".git"
    gl = re.match(r"https?://(gitlab(?:\.freedesktop\.org|\.com)/[\w.-]+/[\w.-]+)(?:/|$)", url)
    if gl:
        return "GIT", "https://" + gl[1].removesuffix(".git") + ".git"
    k = re.match(r"https://git\.kernel\.org/([\w./-]+\.git)(?:/|$)", url)
    if k:
        return "GIT", "https://git.kernel.org/" + k[1]
    if repo == "skia":
        return "GIT", "https://skia.googlesource.com/skia.git"
    if repo == "libdrm" and url.startswith("https://dri.freedesktop.org/libdrm/"):
        return "GIT", "https://gitlab.freedesktop.org/mesa/drm.git"
    mirrors = {
        "ninja": "ninja-build/ninja",
        "opus": "xiph/opus",
        "qrcodegen": "nayuki/QR-Code-generator",
        "cmsis": "ARM-software/CMSIS_6",
        "libffi": "libffi/libffi",
        "openssl": "openssl/openssl",
        "ffmpeg": "ffmpeg/ffmpeg",
        "sqlite": "sqlite/sqlite",
        "python": "python/cpython",
        "node": "nodejs/node",
        "freetype": "freetype/freetype",
        "harfbuzz": "harfbuzz/harfbuzz",
        "curl": "curl/curl",
        "libxml2": "GNOME/libxml2",
        "libpng": "pnggroup/libpng",
        "expat": "libexpat/libexpat",
        "zlib": "madler/zlib",
        "mbedtls": "Mbed-TLS/mbedtls",
        "alsa-lib": "alsa-project/alsa-lib",
        "cups": "OpenPrinting/cups",
        "jsframework": "apache/incubator-weex",
    }
    if repo in mirrors:
        return "GIT", "https://github.com/" + mirrors[repo] + ".git"


def tag(p):
    url = p.get("upstream", "")
    explicit = re.search(r"/(?:releases/tag|archive/refs/tags|tree)/([^/?#]+)", url)
    if explicit and explicit[1] not in ("main", "master", "dev"):
        return explicit[1].removesuffix(".tar.gz").removesuffix(".zip")
    return p["version"]


def requested(p):
    pkg = osv_pkg(p)
    if not pkg:
        return []
    eco, name = pkg
    v = p["version"]
    if eco == "commit":
        return [(eco, name, v)]
    if eco != "GIT":
        key = v.lstrip("v")
        return (
            [(eco, name, key)]
            if eco.startswith("openEuler:") or re.fullmatch(r"\d+(?:\.\d+){1,3}", key)
            else []
        )
    labels = [tag(p), v]
    for s in list(labels):
        if re.fullmatch(r"v?\d+(?:\.\d+){1,4}", s):
            labels.extend([s.removeprefix("v"), "v" + s.removeprefix("v")])
    return [(eco, name, x) for x in dict.fromkeys(labels) if x]


def valid_hits(row):
    return isinstance(row, list) and all(
        isinstance(m, dict)
        and isinstance(m.get("id"), str)
        and re.fullmatch(r"[\w.-]+", m["id"])
        for m in row
    )


def osv(inv, offline):
    groups = {}
    for p in inv:
        for key in requested(p):
            groups.setdefault(key, []).append(p)
    keys = sorted(groups)
    query = [
        {"commit": n} if e == "commit" else {"package": {"ecosystem": e, "name": n}, "version": v}
        for e, n, v in keys
    ]
    sig = hashlib.sha256(json.dumps(query).encode()).hexdigest()
    path = CACHE / "osv" / (sig + ".json")
    try:
        data = load(path, {})
        if data or path.exists():
            rows = data["results"]
            if (
                not isinstance(rows, list)
                or len(rows) != len(keys)
                or not all(valid_hits(row) for row in rows)
                or not isinstance(data.get("ts", 0), (float, int))
            ):
                raise ValueError()
    except (ValueError, KeyError, TypeError):
        issues.append("OSV 批量缓存不完整，已忽略")
        data = {}
    mode = "cached" if data else "absent"
    if query and not offline and time.time() - data.get("ts", 0) > 3600:
        for k in range(3):
            try:
                matched = [[] for _ in keys]
                pending = dict(enumerate(query))
                seen = [set() for _ in keys]
                while pending:
                    batch = dict(list(pending.items())[:100])
                    r = requests.post(
                        "https://api.osv.dev/v1/querybatch",
                        json={"queries": list(batch.values())},
                        timeout=35,
                    )
                    r.raise_for_status()
                    page = r.json()["results"]
                    if not isinstance(page, list) or len(page) != len(batch):
                        raise ValueError()
                    more = {j: q for j, q in pending.items() if j not in batch}
                    for idx, ans in zip(batch, page):
                        if not isinstance(ans, dict) or not valid_hits(ans.get("vulns", [])):
                            raise ValueError()
                        matched[idx].extend(ans.get("vulns", []))
                        token = ans.get("next_page_token")
                        if token:
                            if not isinstance(token, str) or token in seen[idx]:
                                raise ValueError()
                            seen[idx].add(token)
                            more[idx] = dict(query[idx], page_token=token)
                    pending = more
                data = {"ts": time.time(), "results": matched}
                dump(path, data)
                mode = "success"
                break
            except (requests.RequestException, ValueError, KeyError, TypeError):
                if k == 2:
                    mode = "failed"
                    issues.append("OSV 批量查询失败")
                else:
                    time.sleep(2)
    observe("osv", mode, data.get("ts"))
    if not data:
        issues.append("OSV 缺少对应清单的结果")
        return [], 0

    def detail(i):
        cached = fetch(
            f"osv/{i}.json",
            ["https://api.osv.dev/v1/vulns/" + i],
            86400,
            offline,
            lambda b: b'"id"' in b,
        )
        return json.loads(cached.get("body", "{}"))

    ids = sorted({m["id"] for row in data["results"] for m in row})
    info = dict(zip(ids, parallel(detail, ids)))
    result = []
    for key, row in zip(keys, data["results"]):
        for m in row:
            v = info.get(m["id"], {})
            if v.get("withdrawn"):
                continue
            aliases = sorted(set([m["id"]] + v.get("aliases", [])))
            if sum(bool(CVE.fullmatch(code)) for code in aliases) > 1:
                aliases = [m["id"]]
            if (
                m["id"].startswith("OESA-")
                and len(v.get("upstream", [])) == 1
                and CVE.fullmatch(v["upstream"][0])
            ):
                aliases = sorted(set(aliases + [v["upstream"][0]]))
            i = next(
                (a for a in aliases if CVE.fullmatch(a)),
                next((a for a in aliases if a.startswith("GHSA-")), aliases[0]),
            )
            for p in groups[key]:
                result.append((i, p, m["id"], aliases, dict(v, _label=key[2])))
    return result, len(keys)


def curlfeed(offline):
    x = fetch(
        "curl.json", ["https://curl.se/docs/vuln.json"], 3600, offline, lambda b: b"CURL-CVE-" in b
    )
    return json.loads(x.get("body", "[]"))


if __name__ == "__main__":
    print(len(mail(False)), len(curlfeed(False)), len(states(notices(True), False)), issues)
