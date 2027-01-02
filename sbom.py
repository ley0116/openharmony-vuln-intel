"""Export the observed source inventory, not an assertion about any built device image."""

from datetime import UTC, datetime
from urllib.parse import quote

from collect import dump
from supplement import osv_pkg


def document(branch, items):
    shell = {
        "type": "platform",
        "name": "OpenHarmony",
        "version": branch.removeprefix("OpenHarmony-"),
        "description": "Source manifest only; components may be optional, build-time or not shipped.",
    }
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "component": shell,
            "properties": [
                {"name":"openharmony:generator","value":"OpenHarmony 漏洞情报平台 · 自行生成"},
                {"name":"openharmony:scope","value":"源码声明，不代表设备构建或完整依赖图。未推断依赖边。"},
                {"name":"openharmony:missing-version","value":str(sum(not x.get("version") for x in items))},
                {"name":"openharmony:unmapped","value":str(sum(x.get("channel")=="未映射" for x in items))},
            ],
        },
        "components": [],
    }
    for index, p in enumerate(items):
        component = {
            "type": "platform" if p["repo"].startswith("kernel_linux_") else "library",
            "bom-ref": branch + "/" + p["repo"] + "/" + str(index),
            "name": p["name"] or p["repo"],
            "properties": [
                {"name": "openharmony:" + key, "value": p[key]}
                for key in ["repo", "path", "ref", "channel", "fetched"]
                if p.get(key)
            ],
            "externalReferences": [
                {"type": "other", "url": p[key], "comment": label}
                for key, label in [("manifest", "Project manifest"), ("source", "Declared version")]
                if p.get(key)
            ],
        }
        if p["version"]:
            component["version"] = p["version"]
        pkg = osv_pkg(p)
        if pkg and pkg[0] in ("crates.io", "npm", "PyPI") and p["version"]:
            kind = {"crates.io": "cargo", "npm": "npm", "PyPI": "pypi"}[pkg[0]]
            component["purl"] = (
                "pkg:"
                + kind
                + "/"
                + quote(pkg[1], safe="")
                + "@"
                + quote(p["version"].removeprefix("v"), safe="")
            )
        if p["multiple"]:
            component["properties"].append(
                {"name": "openharmony:multiple-declarations", "value": "true"}
            )
        bom["components"].append(component)
    return bom


def export(directory, branches, items):
    result = {}
    for b in branches:
        declarations = [p for p in items if p["branch"] == b]
        doc = document(b, declarations)
        dump(directory / "sbom" / (b + ".cdx.json"), doc)
        meta = doc["metadata"]
        props = {p["name"]: p["value"] for p in meta["properties"]}
        unmapped = int(props["openharmony:unmapped"])
        result[b] = dict(
            version=doc["specVersion"], timestamp=meta["timestamp"],
            generator=props["openharmony:generator"], entries=len(declarations),
            missing=int(props["openharmony:missing-version"]),
            mapped=len(declarations)-unmapped, unmapped=unmapped,
        )
    active = set(branches)
    sbom_dir = directory / "sbom"
    if sbom_dir.is_dir():
        for path in sbom_dir.glob("*.cdx.json"):
            if path.name.removesuffix(".cdx.json") not in active:
                path.unlink(missing_ok=True)
    return result
