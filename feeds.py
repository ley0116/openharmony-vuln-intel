"""Index NVD community snapshots without loading the entire database into RAM."""

import hashlib
import json
import lzma
import re
import time
from datetime import date

import requests

from collect import BASE, CACHE, dump, fetch, get, issues, load, save

API = "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest"
MAP = BASE / "products.txt"
PAIRS = {
    x: row.split()[0]
    for row in MAP.read_text(encoding="utf8").splitlines()
    if row and not row.startswith("#")
    for x in row.split()[1:]
}
CVE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![A-Za-z0-9])", re.IGNORECASE | re.ASCII)


def records(path):
    # The annual mirror is pretty printed. Read the header separately so even
    # a single-record file validates its declared count before the index changes.
    with lzma.open(path) as f:
        head = f.read(2**20)
        header, sep, buf = head.partition(b'"cve_items": [\n    {\n')
        size = re.search(rb'"cve_count": (\d+)', header)
        if not sep or not size:
            raise ValueError("invalid NVD header")
        expected = int(size[1])
        count = 0
        while True:
            parts = buf.split(b"\n    },\n    {\n")
            buf = parts.pop()
            for part in parts:
                yield json.loads(b"{" + part + b"}")
                count += 1
            chunk = f.read(2**20)
            if not chunk:
                break
            buf += chunk
        last, sep, tail = buf.rpartition(b"\n    }")
        if not sep or not tail.lstrip().startswith(b"]") or count + 1 != expected:
            raise ValueError("incomplete NVD archive")
        # Also validate the outer object, without decoding all rows at once.
        json.loads(header + b'"cve_items": [' + tail)
        yield json.loads(b"{" + last + b"}")


def platform_scope(values):
    names = [str(x).strip().lower() for x in values if str(x).strip()]
    if not names or all(
        x in {"all", "any", "*", "all platforms", "all systems", "n/a", "unknown"} for x in names
    ):
        return "all"
    if all(
        re.fullmatch(
            r"(?:(?:microsoft )?windows(?: (?:7|8|10|11|server(?: \d+)?))?|(?:apple )?mac ?os(?: x)?|darwin)(?: only)?",
            x,
        )
        for x in names
    ):
        return "excluded"
    return "conditional"


def rules(v):
    for cfg in v.get("configurations", []):
        for n in cfg.get("nodes", []):
            for c in n.get("cpeMatch", []):
                if not c.get("vulnerable"):
                    continue
                parts = c["criteria"].lower().split(":")
                pair = ":".join(parts[3:5])
                if pair not in PAIRS:
                    continue
                complex_rule = (
                    cfg.get("negate")
                    or n.get("negate")
                    or cfg.get("operator") == "AND"
                    or n.get("operator") == "AND"
                    or parts[5] == "-"
                    or any(s not in ("*", "-") for s in parts[6:])
                )
                yield PAIRS[pair], pair, "CPE", dict(c, exact=parts[5], manual=bool(complex_rule))
    for a in v.get("affected", []):
        for item in a.get("affectedData", []):
            pair = (str(item.get("vendor")) + ":" + str(item.get("product"))).lower().replace(" ", "_")
            if pair not in PAIRS:
                continue
            platforms = item.get("platforms", [])
            scope = platform_scope(platforms)
            hints = {
                "affected_files": item.get("programFiles", []),
                "affected_functions": [
                    x.get("name", "") if isinstance(x, dict) else str(x)
                    for x in item.get("programRoutines", [])
                ],
                "modules": item.get("modules", []),
                "platforms": platforms,
            }
            for ver in item.get("versions", []):
                changes = ver.get("changes", [])
                if ver.get("status") != "affected" and not any(
                    c.get("status") == "affected" for c in changes
                ):
                    continue
                start = ver.get("version", "")
                rule = {
                    "exact": start,
                    "manual": ver.get("versionType") == "git" or scope == "conditional",
                    **{k: v for k, v in hints.items() if v},
                }
                if scope == "excluded":
                    rule["excluded"] = True
                if changes:
                    rule.update(changes=changes, initial=ver.get("status", "unknown"))
                if ver.get("versionType") == "git":
                    rule["kind"] = "git"
                for key, end in [
                    ("lessThan", "versionEndExcluding"),
                    ("lessThanOrEqual", "versionEndIncluding"),
                ]:
                    if key in ver:
                        rule.update(exact="*", versionStartIncluding=start)
                        rule[end] = ver[key]
                yield PAIRS[pair], pair, "CNA", rule


def compact(v):
    desc = next((x["value"] for x in v.get("descriptions", []) if x["lang"] == "en"), "")
    score = next(
        (
            m["cvssData"].get("baseScore")
            for kind in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
            for m in v.get("metrics", {}).get(kind, [])
            if "cvssData" in m
        ),
        None,
    )
    own = "openharmony" in (desc + str(v.get("sourceIdentifier")) + str(v.get("affected", ""))).lower()
    return {
        "desc": desc[:850],
        "score": score,
        "own": own,
        "status": v.get("vulnStatus"),
        "date": v.get("published", "")[:10],
        "updated": v.get("lastModified", ""),
        "rules": list(rules(v)),
    }


def annual_files(body):
    obj = json.loads(body)
    if not isinstance(obj, dict) or not isinstance(obj.get("assets"), list):
        return []
    return [
        a
        for a in obj["assets"]
        if isinstance(a, dict) and re.fullmatch(r"CVE-\d{4}\.json\.xz", str(a.get("name")))
    ]


def nvd(ids, offline):
    release = fetch("nvd/release.json", [API], 3600, offline, lambda b: bool(annual_files(b)))
    try:
        assets = annual_files(release["body"])
    except (ValueError, KeyError, TypeError):
        assets = []
    if not assets:
        issues.append("NVD 发布清单缺失或异常，沿用本地年度索引")
    out = {}
    versions = {}
    # Offline replays follow the archived release, regardless of the host clock.
    last_year = date.today().year
    if offline:
        years = [int(m[1]) for a in assets if (m := re.fullmatch(r"CVE-(\d{4})\.json\.xz", a["name"]))]
        if not years:
            years = [int(p.stem) for p in (CACHE / "nvd").glob("20??.json") if p.stem.isdigit()]
        if years:
            last_year = max(years)
    for yr in range(2015, last_year + 1):
        name = f"CVE-{yr}.json.xz"
        entry = next((a for a in assets if a["name"] == name), None)
        index = CACHE / "nvd" / f"{yr}.json"
        source = CACHE / "nvd" / name
        try:
            data = load(index, {})
            if not isinstance(data, dict) or (
                data
                and (
                    not isinstance(data.get("items"), dict)
                    or not all(k in data for k in ("count", "url", "stamp"))
                )
            ):
                raise ValueError("invalid NVD index")
        except ValueError:
            data = {}
            issues.append(f"NVD {yr} 年度索引损坏")
        if not entry:
            if assets:
                issues.append(f"NVD {yr} 无年度包")
        elif not re.fullmatch(r"sha256:[0-9a-f]{64}", str(entry.get("digest"))):
            issues.append(f"NVD {yr} 缺少有效摘要，跳过更新")
        else:
            # Refresh enrichment with the next mirrored release. A new hourly CVE
            # cannot change a previously published NVD archive.
            sig = hashlib.sha256(b"v4" + MAP.read_bytes()).hexdigest()
            digest = entry["digest"]
            if data.get("key") != digest + sig:
                try:

                    def valid(b, expected=digest):
                        return "sha256:" + hashlib.sha256(b).hexdigest() == expected

                    if not source.exists() or not valid(source.read_bytes()):
                        if offline:
                            raise ValueError("no snapshot")
                        for attempt in range(4):
                            try:
                                r = get(entry["browser_download_url"], 100)
                                if not valid(r.content):
                                    raise ValueError("digest")
                                save(source, r.content)
                                break
                            except (ValueError, requests.RequestException):
                                if attempt == 3:
                                    raise
                                time.sleep(2)
                    items = {}
                    print("Index", name, flush=True)
                    for count, v in enumerate(records(source), 1):
                        if not isinstance(v, dict) or not CVE.fullmatch(str(v.get("id"))):
                            raise ValueError("invalid NVD record")
                        c = compact(v)
                        if c["own"] or c["rules"] or v["id"] in ids:
                            items[v["id"]] = c
                    updated = {
                        "items": items,
                        "count": count,
                        "key": digest + sig,
                        "url": entry["browser_download_url"],
                        "stamp": entry["updated_at"],
                    }
                    dump(index, updated)
                    data = updated
                except (
                    OSError,
                    EOFError,
                    ValueError,
                    KeyError,
                    AttributeError,
                    TypeError,
                    lzma.LZMAError,
                    requests.RequestException,
                ) as e:
                    issues.append(
                        f"NVD {yr} 更新失败 {type(e).__name__} "
                        + ("沿用旧索引" if data else "无可用索引")
                    )
        if data:
            out.update(data["items"])
            versions[str(yr)] = {k: data[k] for k in ("count", "url", "stamp")}
    return out, versions
