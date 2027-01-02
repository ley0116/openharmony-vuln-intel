"""CI checks for maintained code and accidental runtime artifacts."""
import re
import runpy
import sys
import subprocess
from pathlib import Path

files = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
bad = [p for p in files if re.search(
    r"(^|/)(?:cache|state|inbox|\.venv|__pycache__|work|output)/|\.sqlite(?:3)?(?:-wal|-shm)?$|(^|/)\.env(?:\..+)?$|\.pem$", p
)]
if bad:
    raise SystemExit("Private or generated files tracked: " + ", ".join(bad))
package = set(runpy.run_path("deploy/build_linux.py")["CONFIG"])
for name in ("Dockerfile", ".dockerignore", "docker-compose.yml", "deploy/linux.lock"):
    if name not in files or name not in package:
        raise SystemExit(f"Missing Linux dashboard build input: {name}")
for name in files:
    if name.endswith(".py"):
        compile(Path(name).read_bytes(), name, "exec")
scripts = re.findall(r"<script>(.*?)</script>", Path("dashboard.html").read_text(encoding="utf-8"), re.S)
if not scripts:
    raise SystemExit("Missing dashboard logic")
for script in scripts:
    subprocess.run(["node", "--check"], input=script.replace("/*DATA*/", "[{},[]]").encode(), check=True)
subprocess.run([sys.executable, "docs/build.py", "--check"], check=True)
subprocess.run([sys.executable, ".github/check_docs.py"], check=True)
print("Repository, Python syntax, dashboard and documentation checks passed")
