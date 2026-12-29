"""Import public README.OpenSource metadata from an explicitly selected checkout.
Only metadata, never source files, is opened. Results are private to this installation.
"""

import argparse
import os
from pathlib import Path
from urllib.parse import quote

from collect import BASE, OUT, dump, load, parse_readme, projects
from sources import iso

LOCAL = BASE / "state" / "manifests"


def redirect(p):
    return (
        p.is_symlink()
        or getattr(p, "is_junction", lambda: False)()
        or bool(getattr(p.lstat(), "st_file_attributes", 0) & 0x400)
    )


def inspect_tree(root, projects_):
    base = root.resolve(strict=True)
    mapping = {}
    missing = 0
    for r in projects_:
        rel = Path(r.get("path") or r["repo"])
        if rel.is_absolute() or rel.drive or ".." in rel.parts or not rel.parts:
            missing += 1
            continue
        folder = base / rel
        if (
            not folder.is_dir()
            or base not in folder.resolve().parents
            or any(redirect(base / Path(*rel.parts[:i])) for i in range(1, len(rel.parts) + 1))
        ):
            missing += 1
            continue
        mapping[folder] = r
    entries = []
    skipped = []
    checked = 0

    def unreadable(err):
        skipped.append("目录读取失败 " + type(err).__name__)

    for folder, p in mapping.items():
        for name, dirs, files in os.walk(folder, followlinks=False, onerror=unreadable):
            parent = Path(name)
            dirs[:] = sorted(
                d
                for d in dirs
                if d not in (".git", ".repo", ".hg", ".svn")
                and parent / d not in mapping
                and not redirect(parent / d)
            )
            if "README.OpenSource" not in files:
                continue
            file = parent / "README.OpenSource"
            part = file.relative_to(folder).as_posix()
            try:
                if redirect(file) or not file.is_file() or file.stat().st_size > 2_000_000:
                    skipped.append(p["repo"] + "/" + part)
                    continue
                checked += 1
                data = parse_readme(file.read_text(encoding="utf-8-sig"))
                clean = [(n, v) for n, v in data if n and v]
                if not clean or len(clean) != len(data):
                    skipped.append(p["repo"] + "/" + part)
                for n, v in clean:
                    entries.append(
                        dict(
                            p,
                            name=n,
                            version=v,
                            multiple=True,
                            upstream="",
                            source=f"https://raw.gitcode.com/openharmony/{p['repo']}/raw/{p['ref']}/"
                            + quote(part),
                            fetched=iso(file.stat().st_mtime),
                            origin="本地公开清单",
                            note="本地检出，分支由操作者指定，源链接待核 " + part,
                        )
                    )
            except (OSError, UnicodeError, ValueError):
                skipped.append(p["repo"] + "/" + part)
    return {
        "repositories": len(mapping),
        "missing": missing,
        "read": checked,
        "skipped": skipped,
        "entries": entries,
    }


def merge(inv, roots, folder=LOCAL):
    seen = {(p["branch"], p["repo"], p["name"], p["version"]) for p in inv}
    current = {(p["branch"], p["repo"], p["ref"]) for p in roots}
    for branch in sorted({p["branch"] for p in roots}):
        path = folder / (branch + ".json")
        for p in load(path, {}).get("entries", []):
            key = (branch, p["repo"], p["name"], p["version"])
            if p["branch"] == branch and (branch, p["repo"], p["ref"]) in current and key not in seen:
                seen.add(key)
                inv.append(p)


def main():
    parser = argparse.ArgumentParser(description="递归读取指定公开分支检出目录下的 README.OpenSource")
    parser.add_argument("branch", choices=sorted(load(OUT / "summary.json", {}).get("branches", {})))
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    roots = projects(args.branch, True, True)
    result = inspect_tree(args.checkout, roots)
    if not result["repositories"] or not result["read"]:
        parser.error("没有可读清单，原导入记录保持不变")
    dump(LOCAL / (args.branch + ".json"), result)
    print(
        "匹配仓库",
        result["repositories"],
        "缺少仓库",
        result["missing"],
        "读取声明文件",
        result["read"],
        "组件条目",
        len(result["entries"]),
        "需核对",
        len(result["skipped"]),
    )


if __name__ == "__main__":
    main()
