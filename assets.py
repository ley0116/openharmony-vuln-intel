"""Add documented subcomponents and public version metadata to the release manifests."""

import re
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import chromium_inventory
import local_inventory
from collect import CACHE, dump, load, parse_readme, projects
from sources import iso, resource, stamp
from versions import RPM, SHA, normalize_version, order_key

FOCUS = r"^(?:arkcompiler_|web_webview$|device_soc_|device_board_|commonlibrary_rust_)"
RESOURCE = {
    "third_party_noto-cjk",
    "third_party_notofonts",
    "third_party_tex-hyphen",
    "third_party_opencl-headers",
    "third_party_vulkan-headers",
}
TEST = {"third_party_googletest", "third_party_benchmark", "third_party_ltp", "third_party_unity"}


def recursive_page(data):
    if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
        raise TypeError("无目录树")
    entries = data["tree"]
    paths = []
    for item in entries:
        path = item.get("path")
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in path.split("/"):
            raise ValueError("无效树路径")
        paths.append(path)
    return {
        "n": len(paths),
        "first": paths[0] if paths else "",
        "last": paths[-1] if paths else "",
        "truncated": bool(data.get("truncated")),
        "paths": [p for p in paths if p.split("/")[-1] == "README.OpenSource"],
        "trees": sum(t.get("type") == "tree" for t in entries),
        "deep": any("/" in p for p in paths),
    }


def recurse(base, ref, old, offline):
    now = time.time()
    if offline or (old and now - old["ts"] < (86400 if old["complete"] else 21600)):
        return old
    cursor = {} if old.get("complete") else old
    page = cursor.get("pages", 0) + 1
    url = base + ref + "?recursive=1&per_page=100" + ("&page=" + str(page) if page > 1 else "")
    row = resource("recursive", url, False, 21600, "json", 18, transform=recursive_page)
    if not row or (page == 1 and not row["n"]):
        return old
    if page > 1 and row["n"] and row["first"] == cursor["first"]:
        return dict(old, ts=now, stalled=True)
    deep = cursor.get("deep", False) or row["deep"]
    trees = cursor.get("trees", 0) + row["trees"]
    complete = row["n"] < 100 and not row["truncated"] and (deep or not trees)
    paths = sorted(set(cursor.get("paths", [])) | set(row["paths"]))
    return {
        "ts": now,
        "pages": page,
        "first": cursor.get("first", row["first"]),
        "trees": trees,
        "deep": deep,
        "complete": complete,
        "paths": paths,
        "retained": [] if complete else old.get("retained", []) or old.get("paths", []),
    }


def embedded(roots, offline):
    history_path = CACHE / "recursive_index.json"
    history = load(history_path, {})

    def scan(p):
        base = "https://api.gitcode.com/api/v5/repos/openharmony/" + p["repo"] + "/git/trees/"
        root = base + p["ref"] + "?per_page=100"
        progress = recurse(base, p["ref"], history.get(root, {}), offline)
        if progress:
            history[root] = progress
        status = {
            "branch": p["branch"],
            "repo": p["repo"],
            "source": root,
            "state": "已读取",
            "directories": 0,
            "checked": 0,
            "paths": list(dict.fromkeys(progress.get("paths", []) + progress.get("retained", []))),
            "recursive_pages": progress.get("pages", 0),
            "scope": "递归完整"
            if progress.get("complete")
            else "递归分页待续 + 分层回退"
            if progress
            else "分层回退",
            "recursive_url": base + p["ref"] + "?recursive=1&per_page=100",
        }

        def tree(url):
            entries = resource("embedded", url, offline, kind="json")
            if not entries or not isinstance(entries, dict):
                return None
            whole = list(entries.get("tree", []))
            page = whole
            for n in range(2, 11):
                if len(page) < 100:
                    break
                more = resource("embedded", url + "&page=" + str(n), offline, kind="json")
                if not isinstance(more, dict) or more.get("tree") == page:
                    status["state"] = "分页待核"
                    break
                page = more.get("tree", [])
                whole.extend(page)
            else:
                status["state"] = "分页上限"
            return {"tree": whole}

        entries = None if progress.get("complete") else tree(root)

        def find(entries, prefix):
            if not entries or not isinstance(entries, dict) or "tree" not in entries:
                status["state"] = "存在未读取目录"
                return []
            dirs = []
            for x in entries["tree"]:
                name = x.get("name", "")
                if name == "README.OpenSource":
                    status["paths"].append(prefix + name)
                if (
                    x.get("type") == "tree"
                    and re.fullmatch(r"[\w.-]+", name)
                    and not name.startswith(".")
                    and re.fullmatch("[0-9a-f]{40}", x.get("sha", ""))
                ):
                    dirs.append(x)
            return dirs

        dirs = [] if progress.get("complete") else find(entries, "")
        if progress.get("complete"):
            status["directories"] = status["checked"] = progress["trees"]
        else:
            status["directories"] = len(dirs)
        for sub in dirs:
            child = base + sub["sha"] + "?per_page=100"
            contents = tree(child)
            if not contents:
                # Some mirrors accept a path query but not a tree object ID.
                child = root + "&path=" + quote(sub["name"])
                contents = tree(child)
            if contents and contents != entries:
                status["checked"] += 1
            else:
                contents = None
            find(contents, sub["name"] + "/")
        rows = []
        status["paths"] = sorted(set(status["paths"]))
        self_declaration = False
        for path in status["paths"]:
            url = f"https://raw.gitcode.com/openharmony/{p['repo']}/raw/{p['ref']}/" + quote(path)
            body = resource("embedded", url, offline)
            data = parse_readme(body or "")
            if not data:
                status["state"] = "声明读取或解析待核"
            for name, ver in data:
                if name == p["repo"] and not ver:
                    self_declaration = True
                if name and ver:
                    rows.append(
                        dict(
                            **p,
                            name=name,
                            version=ver,
                            multiple=True,
                            upstream="",
                            source=url,
                            fetched=iso(stamp("embedded", url)),
                            origin="嵌入声明",
                            note=path,
                        )
                    )
        if not rows and self_declaration:
            status["state"] = "仓库自身开源许可证声明（无外部组件版本）"
        status["found"] = len(rows)
        return rows, status

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(scan, [r for r in roots if re.search(FOCUS, r["repo"])]))
    if not offline:
        dump(history_path, history)
    return [a for rows, _ in results for a in rows], [s for _, s in results]


def commit_metadata(p, offline):
    sha = p["version"]
    name = p["repo"]
    repo = re.match(r"https?://github\.com/([\w.-]+/[\w.-]+)", p.get("upstream", ""))
    if name == "third_party_expat":
        owner = "libexpat/libexpat"
    elif repo:
        owner = repo[1].removesuffix(".git")
    else:
        return {"state": "已保留原始提交，未核实标签"}
    api = "https://api.github.com/repos/" + owner
    commit = api + "/git/commits/" + sha
    doc = resource("commits", commit, offline, 604800, "json") or {}
    tags = resource("commits", api + "/tags?per_page=100", offline, 604800, "json") or []
    result = {
        "url": commit,
        "date": doc.get("author", {}).get("date", ""),
        "state": "未找到可验证的发行标签",
    }
    for row in tags:
        if row.get("commit", {}).get("sha") == sha:
            result.update(
                tag=row["name"], state="标签与提交一致", version=normalize_version(row["name"], name)
            )
            return result
    if name != "third_party_expat":
        return result
    # A verified ancestor tag still represents an approximation. No patch inference.
    header = f"https://raw.githubusercontent.com/{owner}/{sha}/expat/lib/expat.h"
    body = resource("commits", header, offline, 604800) or ""
    parts = dict(re.findall(r"#define XML_(MAJOR|MINOR|MICRO)_VERSION\s+(\d+)", body))
    if len(parts) == 3:
        ver = ".".join(parts[k] for k in ("MAJOR", "MINOR", "MICRO"))
        result.update(version=ver, state="该提交的上游头文件声明，未核实发行标签", url=header)
        tag = "R_" + ver.replace(".", "_")
        compare = api + "/compare/" + tag + "..." + sha
        rel = resource("commits", compare, offline, 604800, "json") or {}
        if rel.get("status") in ("ahead", "identical"):
            result.update(
                tag=tag, distance=rel["ahead_by"], url=compare, state="已核实同版祖先标签，近似基线"
            )
    return result


def normalize(inv, offline):
    path = CACHE / "commit_tags.json"
    commits = load(path, {})
    for p in inv:
        v = p["version"]
        repo = p["repo"]
        notes = [p.get("note", "")]
        p["normalized"] = normalize_version(v, repo)
        p["classification"] = "版本声明"
        if SHA.fullmatch(v):
            if not offline and not commits.get(v, {}).get("version"):
                commits[v] = commit_metadata(p, offline)
            info = commits.get(v, {})
            p["normalized"] = info.get("version", "")
            p["version_ref"] = info.get("url", "")
            p["commit_date"] = info.get("date", "")
            notes.append(info.get("state", "仅提交号，使用 OSV 提交查询"))
        if RPM.fullmatch(v):
            notes.append("openEuler 派生包，按上游基线比较，可能含回合补丁")
        if re.fullmatch("m[0-9]+", v):
            notes.append("Skia 里程碑只用于同主版本线索，不代表 Chromium 补丁版本")
        if repo in RESOURCE:
            p["classification"] = "字体、字典或接口头文件"
        if repo in TEST:
            p["classification"] = "测试工具候选，实际用途待核"
        if p.get("origin") == "内核组件声明":
            p["classification"] = "内核声明"
        if v.startswith("ref:") or v.endswith(".x"):
            p["normalized"] = ""
        p["comparable"] = bool(order_key(p["normalized"], repo))
        p["note"] = " / ".join(filter(None, notes))
    if not offline:
        dump(path, commits)
    return inv


def augment(inv, active, offline):
    roots = [p for b in active for p in projects(b, offline, True)]
    inv.extend(chromium_inventory.collect(active, offline))
    additions, audit = embedded(roots, offline)
    inv.extend(additions)
    local_inventory.merge(inv, roots)
    return normalize(inv, offline), audit, roots
