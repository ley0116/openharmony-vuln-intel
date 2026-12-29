"""Public OpenHarmony TPC release references. No binary product assumptions."""

import re

from collect import parallel, parse_readme
from sources import iso, resource, stamp

ORG = "openharmony-tpc"
REPOS = (
    "chromium_src",
    "chromium_v8",
    "chromium_cef",
    "chromium_third_party_skia",
    "chromium_third_party_pdfium",
)


def get_version(body):
    parts = dict(re.findall(r"^(MAJOR|MINOR|BUILD|PATCH)\s*=\s*(\d+)\s*$", body or "", re.MULTILINE))
    return ".".join(parts[k] for k in ("MAJOR", "MINOR", "BUILD", "PATCH")) if len(parts) == 4 else ""


def collect(branches, offline):
    def refs(repo):
        url = f"https://api.gitcode.com/api/v5/repos/{ORG}/{repo}/branches?per_page=100"
        data = resource("tpc", url, offline, kind="json")
        return repo, (url, [x["name"] for x in (data or []) if isinstance(x, dict) and x.get("name")])

    catalog = dict(parallel(refs, REPOS))

    def build(key):
        b, repo = key
        url, names = catalog[repo]
        v = b.split("-")[1]
        matches = [x for x in names if re.fullmatch(r"\d+_trunk_" + re.escape(v) + r"-Release", x)]
        if b in names:
            ref = b
        elif len(matches) == 1:
            ref = matches[0]
        else:
            return None

        def fetch(r, path):
            src = f"https://raw.gitcode.com/{ORG}/{r}/raw/{ref}/{path}"
            return src, resource("tpc", src, offline) or ""

        note = "TPC 分支声明，未核实实际编译或打包"
        if repo == "chromium_src":
            src, body = (
                fetch("chromium_chrome", "VERSION")
                if "_trunk_" in ref
                else fetch(repo, "chrome/VERSION")
            )
            version = get_version(body)
            if not version and "_trunk_" in ref:
                src, body = fetch(repo, "chrome/VERSION")
                version = get_version(body)
            if not version:
                return None
            if "_trunk_" in ref and version.split(".")[0] != ref.split("_")[0]:
                return None
            name = "Chromium / ArkWeb"
            note = "Chrome 公告作共享上游版本线索，不能推定 ArkWeb 包含相关特性"
        elif repo == "chromium_v8":
            src, body = fetch(repo, "include/v8-version.h")
            nums = dict(
                re.findall(
                    r"^#define V8_(MAJOR_VERSION|MINOR_VERSION|BUILD_NUMBER|PATCH_LEVEL)\s+(\d+)",
                    body,
                    re.MULTILINE,
                )
            )
            version = (
                ".".join(
                    nums[k] for k in ("MAJOR_VERSION", "MINOR_VERSION", "BUILD_NUMBER", "PATCH_LEVEL")
                )
                if len(nums) == 4
                else ""
            )
            name = "V8"
        elif repo == "chromium_third_party_skia":
            src, body = fetch(repo, "include/core/SkMilestone.h")
            m = re.search(r"#define SK_MILESTONE\s+(\d+)", body)
            version = "m" + m[1] if m else ""
            name = "Skia · TPC"
        elif repo == "chromium_cef":
            src, body = fetch(repo, "VERSION.in")
            m = re.search(r"CEF_MAJOR=(\d+)", body)
            version = m[1] + ".x" if m else ""
            name = "CEF"
            note = "仅能确定主版本，不做补丁级比较"
        else:
            src, body = fetch(repo, "README.OpenSource")
            records = parse_readme(body)
            version = records[0][1] if len(records) == 1 else ""
            name = "PDFium"
        if not version:
            # The branch is documented but the version is not. Preserve this distinction.
            src = url
            version = "ref:" + ref
            note = "只有 TPC 分支引用，无可用的独立版本"
        return {
            "branch": b,
            "repo": "third_party_chromium" if repo == "chromium_src" else "tpc_" + repo,
            "name": name,
            "version": version,
            "ref": ref,
            "path": ORG + "/" + repo,
            "manifest": url,
            "source": src,
            "fetched": iso(stamp("tpc", src)),
            "multiple": False,
            "upstream": "",
            "origin": "TPC",
            "note": note,
        }

    return [p for p in parallel(build, [(b, r) for b in branches for r in REPOS]) if p]
