"""Build the Linux distribution only from application files, locked wheels and a verified seed."""

import argparse
import gzip
import hashlib
import io
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
RELEASE_SHA256 = "11eb1ba24633e1716cee140b8183febce5bc0c2d366990317d54e26684e807f5"
APP = "oh-intel"
CONFIG = (
    "oh-intel",
    "test_linux.py",
    "governance.py",
    "insight.py",
    "ledger.py",
    "operations.py",
    "test_governance.py",
    "LINUX.md",
    ".dockerignore",
    "Dockerfile",
    "docker-compose.yml",
    "dashboard.html",
    "products.txt",
    "mapping_sources.json",
    "public_references.json",
    "version_profiles.json",
    "requirements.txt",
    "deploy/linux.lock",
    "deploy/oh-intel.service",
    "deploy/oh-intel-dashboard.service",
    "deploy/install-linux.sh",
    "deploy/oh-intel.env.example",
)
EXECUTABLE = {"oh-intel", "deploy/install-linux.sh"}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(files):
    buffer = io.BytesIO()
    with (
        gzip.GzipFile(
            fileobj=buffer, mode="wb", mtime=0, compresslevel=6
        ) as compressed,
        tarfile.open(mode="w", fileobj=compressed) as tar,
    ):
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.removeprefix(APP + "/") in EXECUTABLE else 0o644
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def snapshot(archive):
    data = archive.read_bytes()
    if digest(data) != RELEASE_SHA256:
        raise ValueError("需要已校验的 GitHub v2.1 OpenHarmony.zip")
    with zipfile.ZipFile(io.BytesIO(data)) as z:

        def members():
            for filename in sorted(z.namelist()):
                path = PurePosixPath(*PurePosixPath(filename).parts[1:])
                if path.is_absolute() or ".." in path.parts or "\\" in filename:
                    raise ValueError(filename)
                if path.as_posix() == "output/summary.json" or (
                    path.parts[:1] == ("cache",)
                    and path.suffix == ".json"
                    and path.name != "poll.json"
                ):
                    yield path.as_posix(), z.read(filename)

        return tar_bytes(members())


def files(wheels, archive):
    # Do not glob the working directory. In particular, never include local env,
    # delivery state, private input, generated exports or caches.
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "*.py"], cwd=ROOT)
    names = set(CONFIG)
    for name in tracked.decode().split("\0"):
        if (
            name
            and "/" not in name
            and name not in {"audit_rules.py", "audit_chromium.py"}
        ):
            names.add(name)
    for name in sorted(names):
        data = (ROOT / name).read_bytes()
        if name in EXECUTABLE or name.startswith("deploy/"):
            data = data.replace(b"\r\n", b"\n")
        yield name, data
    for line in (ROOT / "deploy/linux.lock").read_text(encoding="ascii").splitlines():
        pkg, version, expected = re.fullmatch(
            r"([\w]+)==([\d.]+) --hash=sha256:([a-f0-9]{64})", line
        ).groups()
        name = f"{pkg}-{version}-py3-none-any.whl"
        data = (wheels / name).read_bytes()
        if digest(data) != expected:
            raise ValueError(f"{name} 校验失败")
        yield f"deploy/wheelhouse/{name}", data
    yield "deploy/snapshot.tar.gz", snapshot(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path)
    parser.add_argument("wheels", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    payload = tar_bytes(
        (f"{APP}/{name}", b) for name, b in files(args.wheels, args.release)
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    checksum = f"{digest(payload)}  {args.output.name}\n"
    args.output.with_suffix(args.output.suffix + ".sha256").write_bytes(
        checksum.encode()
    )
    print(checksum, len(payload), "bytes")


if __name__ == "__main__":
    main()
