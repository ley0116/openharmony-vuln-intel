"""CI checks for maintained code and accidental runtime artifacts."""
import re
import subprocess
from pathlib import Path

files = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
bad = [p for p in files if re.search(
    r"(^|/)(?:cache|state|inbox|\.venv|__pycache__|work|output)/|\.sqlite(?:3)?(?:-wal|-shm)?$|(^|/)\.env(?:\..+)?$|\.pem$", p
)]
if bad:
    raise SystemExit("Private or generated files tracked: " + ", ".join(bad))
for name in files:
    if name.endswith(".py"):
        compile(Path(name).read_bytes(), name, "exec")
scripts = re.findall(r"<script>(.*?)</script>", Path("dashboard.html").read_text(encoding="utf-8"), re.S)
if not scripts:
    raise SystemExit("Missing dashboard logic")
for script in scripts:
    subprocess.run(["node", "--check"], input=script.replace("/*DATA*/", "[{},[]]").encode(), check=True)
print("Repository, Python syntax and dashboard script checks passed")
