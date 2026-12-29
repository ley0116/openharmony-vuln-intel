"""Export the observed source inventory, not an assertion about any built device image."""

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
        "metadata": {"component": shell},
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
    for b in branches:
        dump(directory / "sbom" / (b + ".cdx.json"), document(b, [p for p in items if p["branch"] == b]))
