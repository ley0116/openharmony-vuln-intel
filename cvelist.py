"""Compact official CVE List V5 snapshot and apply the publisher's daily/hourly deltas.

The public data archive can be large. No file from it is executed or extracted by name.
The filtered index can be shared and incrementally refreshed without the full download.
"""

import hashlib
import io
import json
import re
import shutil
import tempfile
import time
import zipfile
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import requests

from collect import CACHE, dump, fetch, get, issues, load, notices, observe
from feeds import CVE, MAP, PAIRS, rules

API = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
WHERE = CACHE / "cvelist"
INDEX = WHERE / "focus.json"
SCHEMA = "4"


def now_utc():
    return datetime.now(UTC).isoformat(timespec="seconds")


def signature():
    return SCHEMA + ":" + hashlib.sha256(MAP.read_bytes()).hexdigest()


def project(v, tracked):
    """Keep only public metadata relevant to this project. No link-based inference of status."""
    meta = v["cveMetadata"]
    i = meta["cveId"]
    cna = v["containers"]["cna"]
    issuer = meta.get("assignerShortName", "")
    products = cna.get("affected", [])
    desc = next(
        (d["value"] for d in cna.get("descriptions", []) if d["lang"].lower().startswith("en")),
        cna.get("title", ""),
    )
    own = (
        issuer.lower() == "openharmony"
        or "openharmony" in desc.lower()
        or any("openharmony" in str(p.get("product", "")).lower() for p in products)
        or any("/openharmony/security/" in r.get("url", "").lower() for r in cna.get("references", []))
    )
    selected = []
    kernel = []
    for p in products:
        pair = (str(p.get("vendor", "")) + ":" + str(p.get("product", ""))).lower().replace(" ", "_")
        if pair in PAIRS:
            selected.append(p)
        if pair == "linux:linux" and issuer.lower() == "linux" and p.get("defaultStatus") == "affected":
            # Linux CNA publishes an unaffected interval before introduction and another
            # from each backport to the end of its stable line. Require BOTH endpoints.
            versions = p.get("versions", [])
            floors = {
                str(x["lessThan"])
                for x in versions
                if x.get("status") == "unaffected"
                and x.get("version") == "0"
                and x.get("versionType") == "semver"
                and "lessThan" in x
                and not x.get("changes")
            }
            if len(floors) != 1:
                continue
            intro = next(iter(floors))
            if not any(x.get("status") == "affected" and x.get("version") == intro for x in versions):
                continue
            for x in versions:
                if (
                    x.get("versionType") != "semver"
                    or x.get("status") != "unaffected"
                    or x.get("changes")
                ):
                    continue
                m = re.fullmatch(r"(\d+\.\d+)\.\*", str(x.get("lessThanOrEqual", "")))
                if not m or not str(x["version"]).startswith(m[1] + "."):
                    continue
                if m[1] in ("5.10", "6.6"):
                    kernel.append((m[1], intro, x["version"]))
    if not (own or selected or kernel or i in tracked):
        return None
    ranges = list(rules({"affected": [{"affectedData": selected}]}))
    for p in selected:
        key = (str(p.get("vendor", "")) + ":" + str(p.get("product", ""))).lower().replace(" ", "_")
        if not any(r[1] == key for r in ranges):
            ranges.append((PAIRS[key], key, "CNA", {"exact": "*", "manual": True}))
    ratings = [
        {"score": met[m]["baseScore"], "version": version,
         "publisher": cna.get("providerMetadata", {}).get("shortName") or issuer,
         "vector": met[m].get("vectorString", ""), "raw_level": met[m].get("baseSeverity", "")}
        for m, version in (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0"))
        for met in cna.get("metrics", [])
        if (met.get(m) or {}).get("baseScore") is not None
    ]
    score = ratings[0]["score"] if ratings else None
    return {
        "state": meta["state"],
        "cna": issuer,
        "reserved": meta.get("dateReserved", ""),
        "published": meta.get("datePublished", ""),
        "updated": meta.get("dateUpdated", ""),
        "desc": (cna.get("title") or desc)[:480],
        "score": score,
        "ratings": ratings,
        "own": own,
        "rules": ranges,
        "kernel": kernel,
    }


def apply_archive(z, items, tracked):
    count = 0
    for file in z.infolist():
        name = file.filename.rsplit("/", 1)[-1]
        if not name.endswith(".json") or not CVE.fullmatch(name[:-5]):
            continue
        v = json.loads(z.read(file))
        i = name[:-5]
        if i != v["cveMetadata"]["cveId"]:
            raise ValueError("CVE filename mismatch")
        # Keep rejections for previously relevant IDs to retire existing alerts.
        result = project(v, tracked if i not in items else {i})
        if result:
            items[i] = result
        count += 1
    return count


def metadata(offline=False):
    recent = fetch(
        "cvelist/latest.json",
        [API + "/latest"],
        900,
        offline,
        lambda b: b'"assets"' in b and b'"tag_name"' in b,
    )
    return json.loads(recent.get("body", "{}"))


def verify(asset, digest):
    expected = asset.get("digest")
    if not expected or expected != "sha256:" + digest:
        raise ValueError("GitHub asset SHA-256 mismatch")


def bootstrap(source=None):
    WHERE.mkdir(exist_ok=True, parents=True)
    release = metadata()
    asset = next(a for a in release["assets"] if "all_CVEs_at_midnight" in a["name"])
    ids = {i for page in notices(False).values() for i in CVE.findall(page["body"])}
    for path in (CACHE / "nvd").glob("20??.json"):
        ids.update(load(path)["items"])
    for path in (CACHE / "osv").glob("*.json"):
        ids.update(CVE.findall(path.read_text(encoding="utf8")))
    ids.update(CVE.findall(load(CACHE / "curl.json", {}).get("body", "")))
    with tempfile.TemporaryDirectory(dir=WHERE) as tmp:
        outer = Path(source) if source else Path(tmp) / "original.zip"
        if not source:
            with (
                requests.get(asset["browser_download_url"], stream=True, timeout=(30, 120)) as res,
                outer.open("wb") as f,
            ):
                res.raise_for_status()
                for chunk in res.iter_content(1024 * 1024):
                    f.write(chunk)
        with outer.open("rb") as f:
            verify(asset, hashlib.file_digest(f, "sha256").hexdigest())
        inner = Path(tmp) / "list.zip"
        with zipfile.ZipFile(outer) as top:
            if "cves.zip" in top.namelist():
                with top.open("cves.zip") as src, inner.open("wb") as out:
                    shutil.copyfileobj(src, out, 2**20)
            else:
                inner = outer
        items = {}
        with zipfile.ZipFile(inner) as z:
            count = apply_archive(z, items, ids)
    if count < 100000:
        raise ValueError("incomplete archive")
    info = {
        "schema": signature(),
        "day": asset["name"][:10],
        "tag": "",
        "url": asset["browser_download_url"],
        "digest": asset["digest"],
        "base_count": count,
        "indexed": now_utc(),
        "items": items,
    }
    dump(INDEX, info)
    print("CVE List", count, "relevant", len(items), flush=True)


def update(offline, ids):
    data = load(INDEX, {})
    if not data:
        observe("cvelist", "absent")
        issues.append(
            "未安装 CVE List 基线，使用 NVD 和 CVE Services。可运行 python cvelist.py --bootstrap"
        )
        return {}, {}
    if data.get("schema") != signature():
        issues.append("产品映射已改变，需重建 CVE List 基线")
    observe("cvelist", "cached", data.get("indexed"))
    items = data.pop("items")
    if offline:
        return items, data
    try:
        recent = metadata()
        tag = recent["tag_name"]
        today = date.fromisoformat(tag[4:14])
        cursor = date.fromisoformat(data["day"])
        if cursor > today:
            raise ValueError("older release")
        if (today - cursor).days > 31:
            issues.append("CVE List 增量积压超过 31 天，建议重建基线")
        # Each hourly archive is cumulative since 00:00 UTC. On date transitions
        # apply the previous final archive before moving to the next date.
        while cursor <= today and tag != data["tag"]:
            wanted = tag if cursor == today else f"cve_{cursor.isoformat()}_at_end_of_day"
            if cursor == today:
                release = recent
            else:
                r = get(API + "/tags/" + wanted)
                r.raise_for_status()
                release = r.json()
            asset = next(a for a in release["assets"] if "_delta_CVEs_" in a["name"])
            for attempt in range(3):
                try:
                    res = get(asset["browser_download_url"], 60)
                    res.raise_for_status()
                    verify(asset, hashlib.sha256(res.content).hexdigest())
                    break
                except (ValueError, requests.RequestException):
                    if attempt == 2:
                        raise
                    time.sleep(2)
            updated = items.copy()
            with zipfile.ZipFile(io.BytesIO(res.content)) as z:
                apply_archive(z, updated, ids)
            items = updated
            if cursor < today:
                cursor += timedelta(days=1)
            data.update(
                day=cursor.isoformat(),
                tag=wanted,
                indexed=now_utc(),
                delta=asset["browser_download_url"],
            )
            dump(INDEX, dict(data, items=items))
            observe("cvelist", "success", data["indexed"])
    except (
        OSError,
        ValueError,
        KeyError,
        StopIteration,
        requests.RequestException,
        zipfile.BadZipFile,
    ) as exc:
        observe("cvelist", "failed")
        issues.append("CVE List 增量未完成，沿用已校验快照 " + type(exc).__name__)
    return items, data


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="重建 CVE List 关注范围，需下载约 700 MB")
    parser.add_argument("--bootstrap", action="store_true", required=True)
    parser.add_argument("--archive", help="当日已下载的 CVE List 压缩包")
    args = parser.parse_args()
    bootstrap(args.archive)
    print(update(False, {i for p in notices(True).values() for i in CVE.findall(p["body"])})[1], issues)
