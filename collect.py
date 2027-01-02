"""Collect public OpenHarmony advisories and declared dependencies. No repository checkout."""

import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

import requests

BASE = Path(__file__).resolve().parent
CACHE = BASE / "cache"
OUT = BASE / "output"
BRANCHES = ["OpenHarmony-" + s for s in ("7.0-Release", "6.1-LTS", "6.0-Release", "5.1.0-Release")]
INDEX = "zh/security-disclosure/"
issues = []
local = threading.local()
# Main fetchers have different failure semantics from optional sources.resource.
# Keep their counters separate from the scheduler's auxiliary health policy.
observations = {}
_observation_lock = threading.Lock()


def observe(key, mode, stamp=None):
    with _observation_lock:
        row = observations.setdefault(key, {})
        row[mode] = row.get(mode, 0) + 1
        if stamp:
            if isinstance(stamp, (int, float)):
                stamp = datetime.fromtimestamp(stamp, UTC).isoformat(timespec="seconds")
            row["last_success"] = max(row.get("last_success", ""), stamp)


def source_key(path):
    if path.startswith("security/master/zh/security-disclosure/"):
        return "notices"
    if path.endswith("OpenHarmony-RoadMap.md.json"):
        return "roadmap"
    if path.startswith(("release-management/", "security/master/zh/security-process/", "docs/")):
        return "policy"
    if path.startswith("osv/"):
        return "osv_detail"
    if path.startswith("cvelist/"):
        return "cvelist"
    if path.startswith("nvd/"):
        return "nvd"
    if path == "security/rss.json":
        return "rss"
    if path == "curl.json":
        return "curl"
    return "inventory"


def save(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def dump(path, obj):
    save(path, json.dumps(obj, ensure_ascii=False, indent=2).encode())


def load(path, default=None):
    return json.loads(path.read_bytes()) if path.exists() else default


def get(url, timeout=18):
    host = urlsplit(url).hostname or ""
    options = {}
    provider = {"api.gitcode.com": "OH_GITCODE_TOKEN", "api.github.com": "GITHUB_TOKEN"}.get(host)
    if provider and url.startswith("https://" + host + "/") and os.getenv(provider):
        options = {
            "headers": {"Authorization": "Bearer " + os.environ[provider]},
            "allow_redirects": False,
        }
    if host == "gitcode.com" or host.endswith(".gitcode.com"):
        if not hasattr(local, "direct"):
            local.direct = requests.Session()
            local.direct.trust_env = False
            local.direct.headers.update({"User-Agent": "OH-Advisory-Monitor/2.0"})
        return local.direct.get(url, timeout=timeout, **options)
    if not hasattr(local, "s"):
        local.s = requests.Session()
        local.s.headers.update({"User-Agent": "OH-Advisory-Monitor/1.0"})
    return local.s.get(url, timeout=timeout, **options)


def fetch(key, urls, ttl, offline=False, valid=lambda b: bool(b), *, repair_cache=False):
    path = CACHE / key
    repairing = False
    try:
        old = load(path, {})
        if repair_cache and not offline and path.is_file() and (
            not isinstance(old, dict)
            or not isinstance(old.get("ts"), (float, int))
            or not isinstance(old.get("body"), str)
            or not valid(old["body"].encode("utf-8"))
        ):
            raise ValueError("invalid cache")
    except ValueError:
        if not repair_cache or offline:
            raise
        # Keep the bad file until a validated response can replace it atomically.
        old = {}
        repairing = True
        issues.append(f"{key} 本地缓存损坏，尝试重新获取")
    if old and (offline or time.time() - old["ts"] < ttl):
        observe(source_key(key), "cached", old.get("ts"))
        return old
    errors = []
    if not offline:
        for url in urls:
            for attempt in range(1 if repairing else 2):
                try:
                    r = get(url)
                    if r.ok and valid(r.content):
                        data = {
                            "ts": time.time(),
                            "url": url,
                            "body": r.content.decode("utf-8-sig", "replace"),
                        }
                        dump(path, data)
                        observe(source_key(key), "success", data["ts"])
                        return data
                    reason = str(r.status_code)
                    if repairing or r.status_code in (404, 403, 200):
                        break
                    if r.status_code == 429:
                        time.sleep(5)
                except (requests.RequestException, ValueError, ET.ParseError) as e:
                    reason = type(e).__name__
                    if repairing:
                        break
                time.sleep(1 + attempt)
            errors.append(reason)
            if repairing:
                observe(source_key(key), "failed")
                issues.append(f"{key} 重取失败，保留原缓存 {reason}")
                return old
    observe(source_key(key), "failed", old.get("ts"))
    issues.append(f"{key} {'旧缓存' if old else '未获取'} {'/'.join(errors)}")
    return old


def raw(repo, ref, file, ttl, offline):
    urls = [
        f"https://raw.gitcode.com/openharmony/{repo}/raw/{ref}/{file}",
        f"https://raw.githubusercontent.com/openharmony/{repo}/{ref}/{file}",
    ]

    def ok(b):
        if repo == "docs" and file == "zh-cn/release-notes/Readme.md":
            return b"OpenHarmony Release Notes" in b and b"-release.md" in b
        if file == "OpenHarmony-RoadMap.md":
            return b"OpenHarmony" in b and b"<!doctype html" not in b.lower() and b"|" in b
        if repo == "release-management":
            return b"Release" in b and b"LTS" in b
        if file == "Makefile":
            return b"SUBLEVEL =" in b and b"PATCHLEVEL =" in b
        if file.endswith(".xml"):
            return ET.fromstring(b).tag == "manifest"
        if file.endswith(".h"):
            return b"#define SK_MILESTONE" in b
        if file.endswith(".md"):
            return (
                "安全".encode() in b and b"|" in b
                if file != "zh/security-disclosure/README.md"
                else b"20" in b and b"security-disclosure/" in b
            )
        if file.endswith("README.OpenSource"):
            return any(name and version for name, version in parse_readme(b.decode("utf-8-sig")))
        return b"Name" in b or b"Version" in b

    return fetch(f"{repo}/{ref}/{file}.json", urls, ttl, offline, ok)


def parallel(fn, seq):
    with ThreadPoolExecutor(5) as pool:
        return list(pool.map(fn, seq))


def public_policy(offline):
    roadmap = "OpenHarmony-RoadMap.md"
    has_roadmap = (CACHE / "release-management/master" / (roadmap + ".json")).is_file()
    return {
        "roadmap": raw("release-management", "master", roadmap, 86400, offline)
        if not offline or has_roadmap else {},
        "lifecycle": raw(
            "release-management", "master", "OpenHarmony生命周期发布公告.md", 86400, offline
        ),
        "process": raw("security", "master", "zh/security-process/README.md", 86400, offline),
        "notes": raw("docs", "master", "zh-cn/release-notes/Readme.md", 86400, offline),
    }


def bulletin_window(pages, index, day, started):
    """Only grant early-month grace on a freshly read, complete primary index."""
    first = day.replace(day=1)
    target = first.isoformat()[:7]
    previous = (first - timedelta(days=1)).isoformat()[:7]
    # Use the earliest Tuesday as a conservative checkpoint, never a publication promise.
    checkpoint = first + timedelta(days=(1 - first.weekday()) % 7)
    listed = set(re.findall(r"/([0-9]{4}-[0-9]{2})\.md", index.get("body", "")))
    primary = "https://raw.gitcode.com/openharmony/security/raw/master/" + INDEX + "README.md"
    stamp = index.get("ts")
    fresh = (index.get("url") == primary and type(stamp) in (float, int)
             and started <= stamp <= time.time())
    if target in pages:
        state = "available"
    elif target in listed:
        state = "unread"
    elif (not fresh or set(pages) != listed or max(pages, default="") != previous
          or target in index.get("body", "")):
        state = "unverified"
    elif day < checkpoint:
        state = "waiting"
    else:
        state = "missing"
    return dict(month=target, checkpoint=checkpoint.isoformat(), state=state)


def notices(offline, quick=False):
    idx = raw("security", "master", INDEX + "README.md", 0, offline)
    months = sorted(set(re.findall(r"/(\d{4}-\d\d)\.md", idx.get("body", ""))), reverse=True)
    # GitHub may be behind GitCode. Do not drop already cached newer months.
    cached = {p.name[:7] for p in (CACHE / "security" / "master" / INDEX).glob("20*/20??-??.md.json")}
    if cached - set(months):
        issues.append("公告索引缺少历史缓存中的月份，沿用 " + ",".join(sorted(cached - set(months))))
        months = sorted(set(months) | cached, reverse=True)
    if not months:
        raise RuntimeError("无法读取公告索引")

    def read(m):
        return raw(
            "security",
            "master",
            INDEX + m[:4] + "/" + m + ".md",
            0 if m in months[:3] else 604800,
            offline or (quick and m not in months[:2]),
        )

    pages = dict(zip(months, parallel(read, months)))
    if not all(pages.values()):
        issues.append("公告缺月 " + ",".join(m for m, p in pages.items() if not p))
    return {m: p for m, p in pages.items() if p}


KERNELS = {"kernel_liteos_a", "kernel_liteos_m", "kernel_uniproton", "tee_tee_os_kernel"}


def projects(branch, offline, all_roots=False):
    seen = set()
    result = {}

    def walk(file):
        if file in seen or ".." in file or not re.fullmatch(r"[\w./-]+\.xml", file):
            return
        seen.add(file)
        src = raw("manifest", branch, file, 86400, offline)
        if not src:
            return
        root = ET.fromstring(src["body"])
        for el in root.findall("include"):
            walk(el.get("name"))
        for el in root.findall("project"):
            repo = el.get("name", "")
            if not re.fullmatch(r"[\w.-]+", repo) or repo in (".", ".."):
                continue
            if (
                not all_roots
                and repo not in KERNELS
                and not re.fullmatch(r"third_party_[\w.-]+|kernel_linux_\d+\.\d+", repo)
            ):
                continue
            ref = el.get("revision", branch)
            if not re.fullmatch(r"[\w.-]+", ref):
                continue
            result[repo] = {
                "branch": branch,
                "repo": repo,
                "ref": ref,
                "path": el.get("path"),
                "manifest": src["url"],
            }

    walk("default.xml")
    if not result:
        issues.append(branch + " 清单为空")
    return list(result.values())


def readme_components(body):
    """Keep each version and upstream URL with the component that declared it."""
    if not isinstance(body, str):
        return []
    try:
        records = json.loads(body, strict=False)
    except ValueError:
        # Some public files contain trailing commas or concatenated objects.
        # Recover intact declarations only. Never zip independent field lists.
        records = []
        for block in re.findall(r"\{[^{}]*\}", body):
            try:
                records.append(json.loads(re.sub(r",\s*}$", "}", block), strict=False))
            except ValueError:
                continue
    if isinstance(records, dict):
        records = [records]
    if not isinstance(records, list):
        return []
    result = []
    for obj in records:
        if not isinstance(obj, dict):
            continue
        fields = {k.lower().replace(" ", ""): v for k, v in obj.items()}
        name = fields.get("name")
        version = fields.get("versionnumber")
        url = fields.get("upstreamurl")
        result.append(
            (
                name.strip() if isinstance(name, str) else "",
                str(version).strip() if type(version) in (str, int, float) else "",
                url.strip() if isinstance(url, str) else "",
            )
        )
    return result


def parse_readme(body):
    return [(name, version) for name, version, _ in readme_components(body)]


def inventory(offline):
    entries = [p for branch in BRANCHES for p in projects(branch, offline)]
    keys = list(dict.fromkeys((p["repo"], p["ref"]) for p in entries))

    def read(key):
        if key[0] in KERNELS and key[0] != "kernel_uniproton":
            from sources import resource, stamp

            url = f"https://raw.gitcode.com/openharmony/{key[0]}/raw/{key[1]}/bundle.json"
            m = resource("kernel", url, offline, kind="json")
            if isinstance(m, dict) and m.get("version"):
                return {
                    "body": json.dumps([{"Name": key[0], "Version Number": m["version"]}]),
                    "url": url,
                    "ts": stamp("kernel", url),
                }
            return {}
        if key[0].startswith("kernel_linux_"):
            return raw(*key, "Makefile", 86400, offline)
        if key == ("third_party_skia", "OpenHarmony-6.0-Release"):
            return [raw(*key, d + "include/core/SkMilestone.h", 86400, offline) for d in ("", "m133/")]
        prefix = "icu4c/" if key == ("third_party_icu", "OpenHarmony-5.1.0-Release") else ""
        return raw(*key, prefix + "README.OpenSource", 86400, offline)

    data = dict(zip(keys, parallel(read, keys)))
    result = []
    for p in entries:
        meta = data[p["repo"], p["ref"]]
        if isinstance(meta, list):
            for header in meta:
                ver = re.search(r"#define SK_MILESTONE\s+(\d+)", header.get("body", ""))
                result.append(
                    dict(
                        **p,
                        name="Skia (里程碑待复核)",
                        version="m" + ver[1] if ver else "",
                        source=header.get("url", ""),
                        multiple=True,
                        fetched=datetime.fromtimestamp(header["ts"], UTC).isoformat(timespec="seconds")
                        if header
                        else "",
                    )
                )
            continue
        if p["repo"].startswith("kernel_linux_"):
            parts = dict(
                re.findall(
                    r"^(VERSION|PATCHLEVEL|SUBLEVEL)\s*=\s*(\d+)\s*$", meta.get("body", ""), re.MULTILINE
                )
            )
            ver = (
                ".".join(parts[k] for k in ("VERSION", "PATCHLEVEL", "SUBLEVEL"))
                if len(parts) == 3
                else ""
            )
            if not ver.startswith(p["repo"][13:] + "."):
                issues.append(p["repo"] + " 版本异常")
                ver = ""
            records = [("Linux", ver, "")]
        else:
            records = readme_components(meta.get("body", ""))
        for name, version, upstream in records or [("", "", "")]:
            result.append(
                dict(
                    **p,
                    name=name,
                    version=version,
                    source=meta.get("url", ""),
                    upstream=upstream,
                    origin="内核组件声明" if p["repo"] in KERNELS else "主清单",
                    note="OpenHarmony bundle 版本，不用于通用上游内核比对"
                    if p["repo"] in KERNELS - {"kernel_uniproton"}
                    else "",
                    fetched=datetime.fromtimestamp(meta["ts"], UTC).isoformat(timespec="seconds")
                    if meta
                    else "",
                    multiple=len(records) > 1,
                )
            )
    return result
