"""Check the generated dataset independently from collection. Does not use the network."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import date
from html.parser import HTMLParser
from pathlib import Path

import queue_audit
from collect import CACHE, OUT, load
from feeds import CVE, new_year_lag, release_day
from screen import check, match_branches


class LinkAudit(HTMLParser):
    def handle_starttag(self, tag, attrs):
        if tag == "a":
            dest = dict(attrs)["href"]
            if not dest.startswith(("https://", "#")):
                assert (OUT / dest).is_file(), dest


def rows(name):
    with (OUT / (name + ".csv")).open(encoding="utf-8-sig", newline="") as f:
        yield from csv.DictReader(f)


def check_nvd_years(summary):
    """Derive the expected coverage independently of the exported feed keys."""
    as_of = date.fromisoformat(summary["as_of"])
    cutoff = as_of.year
    try:
        wrapper = load(CACHE / "nvd" / "release.json", {})
        release = json.loads(wrapper["body"])
    except (KeyError, TypeError, ValueError):
        release = {}
    issued = None
    has_current = False
    if isinstance(release, dict):
        issued = release_day(release.get("tag_name"))
        has_current = any(
            isinstance(a, dict) and a.get("name") == f"CVE-{cutoff}.json.xz"
            for a in release.get("assets") or []
        )
    lag = new_year_lag(as_of, issued, has_current, str(cutoff) in summary["feeds"])
    if issued is not None:
        assert issued <= as_of and (issued.year == cutoff or lag), "NVD 发布年份与快照日期不符"
    last_year = cutoff - 1 if lag else cutoff
    expected = {str(y) for y in range(2015, last_year + 1)}
    actual = set(summary["feeds"])
    assert actual == expected, f"NVD 年份不符，缺失 {sorted(expected - actual)}，多出 {sorted(actual - expected)}"
    print("PASS  NVD snapshot years", len(expected))


def check_queue(summary, records, data):
    exported = list(rows("upstream_queue"))
    assert len(exported) == len(data)
    if summary["offline"]:
        assert not data and "queue_parts" not in summary
        return
    queue = summary["sources"]["CVE-upstream"]["queue"]
    assert len(data) == queue["total"] == len({r["id"] for r in data})
    assert queue["pending"] == sum(queue[k] for k in queue_audit.PENDING)
    assert Counter(r["result"] for r in data) == Counter(
        {title: queue[key] for key, title in queue_audit.RESULTS.items()}
    )
    for item, row in zip(data, exported):
        assert {title: item[k] for k, title in queue_audit.FIELDS.items()} == row
        key = item["id"]
        assert CVE.fullmatch(key) and records[key]["kind"] == "上游"
        assert item["status"] == records[key]["status"]
        assert item["url"] == "https://cveawg.mitre.org/api/cve-id/" + key
        if item["result"] == "已确认":
            assert item["status"] and item["checked"] and item["url"] in records[key]["links"]
        elif item["result"] == "未查到公开记录":
            assert not item["status"]


def audit():
    s = load(OUT / "summary.json")
    check_nvd_years(s)
    recs = load(OUT / "records.json")
    keys = {t["id"]: t for t in recs}
    assert len(keys) == len(recs) == s["records"]
    assert Counter(t["group"] for t in recs) == s["groups"]
    assert len(list(rows("all"))) == len(recs)
    sa = list(rows("advisories"))
    months = sorted({r["月份"] for r in sa})
    assert len(sa) == s["rows"] and len(months) == s["months"]
    assert months == s["bulletin_months"] == [r["公告月"] for r in rows("bulletin_index")]
    assert months[-1] == s["latest"] == s["history"]["to"]
    assert months[0] == s["history"]["from"]
    if not s["offline"]:
        window = s["bulletin_window"]
        assert window["month"] == s["as_of"][:7]
        assert window["state"] in {"waiting", "available", "unverified", "missing", "unread", "direct"}
        if window["state"] in {"available", "direct"}:
            assert window["month"] in months
        if window["state"] == "direct":
            assert window["probe"] == "found" and s["history"]["direct"] == [window["month"]]
            assert window["month"] not in s["history"]["cached_only"]
        if window["state"] == "waiting":
            assert window["month"] not in months and s["as_of"] < window["checkpoint"]
            assert window["probe"] == "absent"
    assert len({r["编号"] for r in sa}) == s["unique"]
    assert all(x["月份"] in keys[x["编号"]]["months"] for x in sa)
    official = defaultdict(set)
    for row in sa:
        for branch in match_branches(row["原始分支"], s["branches"]):
            for repo in row["仓库"].split(" / "):
                if repo.strip():
                    official[row["编号"]].add((branch, repo.strip()))
    for t in recs:
        assert {tuple(pair) for pair in t.get("official_targets", [])} == official[t["id"]]
    codes = {x["编号"] for x in sa if CVE.fullmatch(x["编号"])}
    statuses = list(rows("cve_status"))
    assert {x["编号"] for x in statuses} == codes
    assert Counter(x["CVE 状态"] for x in statuses) == s["cve"]
    assert len(codes) == len(statuses)
    assert {r["编号"] for r in rows("reserved")} == {
        r["编号"] for r in statuses if r["CVE 状态"] == "RESERVED"
    }
    assert all(t["status"] != "REJECTED" or t["group"] == "已拒绝" for t in recs)
    assert all(t["branches"] or t["group"] != "维护分支公告" for t in recs)
    assert all(not set(t["aliases"]).intersection(keys) for t in recs)
    assert all(set(t["branches"] + t["possible"]) <= set(s["branches"]) for t in recs)
    assert all(t["links"] and t["desc"] and t["level"] for t in recs)
    print(
        "PASS  Published bulletin keys, provenance, alias separation and CVE states", len(sa), len(codes)
    )
    targets = set()
    for name, group in [
        ("maintained", "维护分支公告"),
        ("kernel", "内核初筛"),
        ("upstream", "上游初筛"),
    ]:
        listing = list(rows(name))
        ids = {x["编号"] for x in listing}
        assert len(listing) == len(ids)
        assert ids == {t["id"] for t in recs if t["group"] == group}
        assert not targets.intersection(ids)
        targets.update(ids)
    assert targets == {x["编号"] for x in rows("shortlist")}
    assert not {x["编号"] for x in statuses if x["CVE 状态"] == "REJECTED"}.intersection(targets)
    print("PASS  Disjoint watchlists and rejected-ID exclusion", len(targets))
    if "sections" in s:
        ordinary = {x["编号"] for x in rows("ordinary")}
        chromium = {x["编号"] for x in rows("chromium")}
        assert not ordinary & chromium
        assert ordinary | chromium == {x["编号"] for x in rows("upstream")}
        assert s["maintained_count"] == sum(r["maintained"] for r in s["lifecycle"])
        assert s["rating_conflicts"] == sum(r["rating_conflict"] for r in recs)
        assert Counter(r["section"] for r in recs) == s["sections"]
        assert all(sum(a["selected"] for a in r["ratings"]) <= 1 for r in recs)
        assert all(sum(x["selected"] for x in r["ratings"]) == 1 for r in recs if r["level"] != "未评级")
        catalog = s["source_catalog"]
        upstream = s["sources"].get("CVE-upstream", {})
        queue = upstream.get("queue")
        if queue is not None:
            assert not s["offline"]
            assert all(type(queue[k]) is int and queue[k] >= 0 for k in (
                "total", "confirmed", "absent", "pending", "budget_wait", "backoff", "limited", "failed"))
            assert upstream["requests"] <= 12
            assert upstream["deferred"] == queue["budget_wait"] + queue["backoff"] + queue["limited"]
            assert queue["failed"] == upstream["failed"]
            assert queue["pending"] == upstream["deferred"] + upstream["failed"]
            assert queue["total"] == queue["confirmed"] + queue["absent"] + queue["pending"]
            assert bool(queue["pending"]) == bool(queue["next_due"])
        required = {"notices", "inventory", "policy", "roadmap", "cvelist", "cve_services",
                    "nvd", "osv", "osv_detail", "curl", "Release-SIG"}
        assert required.union(s["sources"]) <= {r["key"] for r in catalog}
        exported = list(rows("source_status"))
        assert len(catalog) == len(exported) == len({r["key"] for r in catalog})
        for r, csv_row in zip(catalog, exported):
            assert r["status"] in {"正常", "仅缓存", "无数据", "未观测", "有延后或异常"}
            counters = s["sources"].get(r["key"], {})
            assert "errors" not in counters
            for field in ("success", "cached", "deferred", "failed", "absent"):
                assert type(r[field]) is int and r[field] >= 0 and r[field] == counters.get(field, 0)
            assert r["last_success"] == counters.get("last_success", "")
            assert list(csv_row.values()) == [str(r[k]) for k in (
                "key", "label", "url", "method", "cadence", "window", "last_success",
                "success", "cached", "failed", "deferred", "absent", "status")]
        assert all(r.get("question") for r in recs if r["group"] == "待复核")
        print("PASS  Branch provenance, rating alternatives and disjoint Chromium", len(ordinary), len(chromium))
    inventory = list(rows("inventory"))
    branches = list(rows("lifecycle"))
    assert {r["发行分支"] for r in branches if (r.get("本轮采集清单") == "True" if "本轮采集清单" in r else r["当期维护依据"] == "当期安全补丁标签列明")} == set(
        s["branches"]
    )
    assert all(r["公告月份"] == s["latest"] for r in branches)
    assert all(r["维护分支"] in s["branches"] for r in inventory)
    known = {(x["维护分支"], x["仓库"], x["组件"], x["声明版本"]) for x in inventory}
    assert len(inventory) == s["inventory"]["entries"]
    for b, stats in s["branches"].items():
        subset = [x for x in inventory if x["维护分支"] == b]
        assert stats["repos"] == len({x["仓库"] for x in subset})
        assert stats["mapped"] == len({x["仓库"] for x in subset if x["上游映射"] != "未映射"})
        bom = load(OUT / "sbom" / (b + ".cdx.json"))
        card = s["sbom"][b]
        assert card["timestamp"] == bom["metadata"]["timestamp"]
        assert card["version"] == bom["specVersion"] and card["generator"]
        assert card["missing"] == sum(not r["声明版本"] for r in subset)
        assert card["unmapped"] == sum(r["上游映射"] == "未映射" for r in subset)
        assert card["mapped"] + card["unmapped"] == card["entries"] == len(subset)
        assert bom["specVersion"] == "1.6" and bom["bomFormat"] == "CycloneDX"
        assert len(bom["components"]) == len(subset) == len({x["bom-ref"] for x in bom["components"]})
        assert Counter(p.get("version", "") for p in bom["components"]) == Counter(
            r["声明版本"] for r in subset
        )
    assert {p.name for p in (OUT / "sbom").glob("*.cdx.json")} == {
        f"{b}.cdx.json" for b in s["branches"]
    }
    print("PASS  Inventory and CycloneDX item consistency", len(inventory))
    outcomes = Counter()
    hits = set()
    for e in rows("evidence"):
        key = (e["分支"], e["仓库"], e["组件"], e["本地声明版本"])
        assert key in known, key
        outcomes[e["单条规则结果"]] += 1
        if e["单条规则结果"] == "命中":
            hits.add((e["编号"], e["分支"]))
            if e["数据源"] == "Linux CNA":
                line, lo, hi = re.match(
                    r"Linux (\d+\.\d+)\.x  \[([\d.]+), ([\d.]+)\)", e["匹配依据"]
                ).groups()
                assert e["本地声明版本"].startswith(line + ".")
                assert check(e["本地声明版本"], {"versionStartIncluding": lo, "versionEndExcluding": hi})
    assert outcomes == s["checks"]
    assert hits == {(t["id"], b) for t in recs for b in t["possible"]}
    assert all(r["待核对原因"] for r in rows("unmapped"))
    assert all(
        (r["公告列明的维护分支"], r["清单未列同名仓库"]) not in {(x[0], x[1]) for x in known}
        for r in rows("manifest_gaps")
    )
    print("PASS  Version evidence, branch matches and inventory gaps", sum(outcomes.values()))
    html = (OUT / "index.html").read_text(encoding="utf8")
    audit = LinkAudit()
    audit.feed(html)
    bundle = html.split("const [s,initial]=", 1)[1].split(";\nconst cache=", 1)[0]
    embedded, initial = json.loads(bundle)
    assert embedded == s and len(initial) <= 25
    stamp = load(OUT / "publication.json")
    assert stamp["view"] == s["view_id"] and re.fullmatch("[a-f0-9]{32}", stamp["view"])
    if s["offline"]:
        assert stamp["run"] is None
    else:
        poll = load(OUT / "last_poll.json")
        assert poll["view"] == stamp["view"] and poll["run"] == stamp["run"] and not poll.get("failed")
    assert len(html.encode()) + (OUT / "summary.json").stat().st_size < 300000
    assert Counter(t["priority"] for t in recs) == s["priority"]
    assert sum(t["chromium_broad"] for t in recs) == s["chromium"]["broad"]
    assert all(t["priority"] == "P2" and t["chromium_only"] for t in recs if t["chromium_broad"])
    assert (
        Counter(t["priority"] for t in recs if t["chromium_only"] and t["group"] == "上游初筛")
        == s["chromium"]["upstream"]
    )
    entries = list(rows("community"))
    assert len(entries) == s["community"]
    assert sum(not c["披露编号"] for c in entries) == s["community_unassigned"]
    for c in entries:
        if c["本地编号"] == "OH-PR-chromium_third_party-1221":
            assert "CVE-2025-5068" in c["披露编号"]
            assert c["公开链接"] in keys["CVE-2025-5068"]["fix_prs"]
    print("PASS  Chromium routing, disclosed identifiers and community references", len(entries))
    assert all(t["priority"] in ("P2", "P3") for t in recs if t["group"] == "内核初筛")
    assert all(t["priority"] == "P3" for t in recs if t["group"] == "已拒绝")
    assert all(t["stage"] == "screening" and t["patch_verified"] is None for t in recs)
    assert len(list(rows("coverage"))) == len(inventory)
    assert all(x["比较基线"] or x["声明版本"] for x in rows("coverage"))
    groups = dict(s["shards"], 补查=s.get("queue_parts", []))
    assert set(s["shard_sha256"]) == {p for paths in groups.values() for p in paths}
    data_files = (
        {p.name for p in (OUT / "data").iterdir() if p.is_file() and p.suffix in {".json", ".js"}}
        if (OUT / "data").is_dir()
        else set()
    )
    assert data_files == {
        f"{Path(stem).name}{ext}" for stem in s["shard_sha256"] for ext in (".json", ".js")
    }
    for group, paths in groups.items():
        content = []
        for path in paths:
            blob = (OUT / (path + ".json")).read_bytes()
            data = blob.decode()
            local = (OUT / (path + ".js")).read_text(encoding="utf8")
            digest = hashlib.sha256(blob).hexdigest()
            assert digest == s["shard_sha256"][path]
            assert local == f'window.ohReceive("{path}",{data},"{digest}");'
            content.extend(json.loads(data))
        if group == "补查":
            check_queue(s, keys, content)
        elif group == "组件":
            assert len(content) == len(inventory)
            assert {x["branch"] for x in content} == set(s["branches"])
        else:
            assert content == [t for t in recs if t["group"] == group]
    print("PASS  Priorities, local and HTTP shards, first view size", len(html.encode()))
    if s["warnings"]:
        print("NOTE  Inspect summary.json warnings", len(s["warnings"]))


def check_consistent(output=None, db_path=None):
    import dashboard
    import operations
    import storage

    target_out = OUT if output is None else output
    target_db = storage.DB if db_path is None else db_path
    assert target_db.is_file(), "缺少历史数据库"
    state = dashboard.publication(target_out, dashboard.query(target_db, operations.snapshot))["state"]
    assert state == "aligned", f"数据库与已发布视图未对齐: {state}"
    print("PASS  Database and published view alignment")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check the generated dataset independently from collection.")
    parser.add_argument(
        "--consistent",
        action="store_true",
        help="额外核对历史数据库与已发布页面批次是否一致",
    )
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run without -O to enable assertions")
    if not all((OUT / name).is_file() for name in ("summary.json", "records.json")):
        raise SystemExit("缺少 output/summary.json 或 records.json。请先运行 monitor.py 或解压完整发布包")
    audit()
    if args.consistent:
        check_consistent()
