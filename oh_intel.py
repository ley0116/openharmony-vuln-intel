"""Cross-platform CLI entry point mirroring ./oh-intel subcommands on Windows and POSIX."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HELP = """OpenHarmony 公开漏洞情报 · 统一命令行入口
  oh-intel init                   创建虚拟环境并安装依赖，准备运行目录
  oh-intel test                   运行单元测试套件，不外发
  oh-intel initialize             首次从公开快照初始化空白数据库，不外发
  oh-intel offline                使用本地缓存复算导出
  oh-intel verify                 独立核查导出文件与看板分片一致性
  oh-intel replay [--json]        七阶段隔离模拟演练，不联网、不外发
  oh-intel demo                   生成离线路由与飞书/QQ 预警卡片演示页
  oh-intel serve [--port 8765]    启动 127.0.0.1 本机只读看板与历史库接口
  oh-intel check-dashboard [--port 8765] [--consistent] [--wait 30]  检查看板就绪或批次对齐
  oh-intel status                 查询建库概况与最近 12 轮采集状态
  oh-intel sources [--key notices] [--limit 12]  按轮次查询各数据源计数
  oh-intel queue [--at N] [--compare N] [--pending-only]  上游补查明细与对账
  oh-intel history ID             查询单编号最近 25 次修订及复核摘要
  oh-intel reviews [--stale-only] 汇总最新人工复核或证据变更待重核项
  oh-intel template ID [选项]      预填带证据指纹的 13 字段复核模板
  oh-intel backup 新路径          在线一致性备份 SQLite 数据库，拒绝覆盖
  oh-intel review 复核文件        独占写锁录入人工复核，冲突返回退出码 75
  oh-intel bootstrap              联网建立或重建 CVE List V5 关注基线
  oh-intel update | fast          联网执行单次完整采集或快速增量检查
  oh-intel watch                  持续轮询采集，OH_INTERVAL 默认 15 分钟
  oh-intel health                 查询近 7 天采集间隔与近 72 小时投递统计
  oh-intel bridge                 启动本机 watchvuln 回环接收端
  oh-intel inventory 分支 路径     导入本机公开分支检出的 README.OpenSource
在线命令仅在显式附加 --send feishu 或 --send qq 时外发。详见 README.md。"""

OPERATIONS_READ = {"status", "sources", "queue", "history", "reviews", "template", "backup"}
WRITERS = {
    "review",
    "initialize",
    "offline",
    "bootstrap",
    "update",
    "fast",
    "watch",
    "inventory",
    "demo",
}


def venv_python(base=ROOT):
    candidates = (
        base / ".venv" / "Scripts" / "python.exe",
        base / ".venv" / "bin" / "python",
    )
    for path in candidates:
        if path.is_file():
            return str(path)
    return sys.executable


def clean_env(environ=None):
    env = dict(os.environ if environ is None else environ)
    env.setdefault("TZ", "Asia/Shanghai")
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key in ("PYTHONHOME", "PYTHONPATH", "PYTHONOPTIMIZE"):
        env.pop(key, None)
    return env


def command_for(action, rest, env):
    interval = env.get("OH_INTERVAL") or "15"
    if action in OPERATIONS_READ:
        return ["operations.py", action, *rest]
    if action == "review":
        return ["operations.py", "review", *rest]
    mapping = {
        "test": ["-m", "unittest", "discover", *rest],
        "verify": ["verify.py", *rest],
        "replay": ["replay.py", *rest],
        "demo": ["demo.py", *rest],
        "serve": ["monitor.py", "--serve", *rest],
        "check-dashboard": ["dashboard.py", "--check", *rest],
        "health": ["health.py", "--interval", interval, *rest],
        "bridge": ["advisory_feeds.py", *rest],
        "initialize": ["monitor.py", "--initialize", *rest],
        "offline": ["monitor.py", "--offline", *rest],
        "bootstrap": ["cvelist.py", "--bootstrap", *rest],
        "update": ["monitor.py", *rest],
        "fast": ["monitor.py", "--fast", *rest],
        "watch": ["monitor.py", "--watch", interval, *rest],
        "inventory": ["local_inventory.py", *rest],
    }
    return mapping.get(action)


def init_env(base, env):
    import scheduler

    try:
        lock = scheduler.single_writer()
        lock.__enter__()
    except OSError:
        print("采集目录正在使用，请先停止已有的采集任务。", file=sys.stderr)
        return 75
    try:
        target = base / ".venv"
        py = venv_python(base)
        if py == sys.executable and target not in Path(py).resolve().parents:
            base_py = env.get("OH_PYTHON") or sys.executable
            rc = subprocess.call([base_py, "-m", "venv", str(target)], cwd=base, env=env)
            if rc:
                return rc
            py = venv_python(base)
        pip = [py, "-m", "pip", "--disable-pip-version-check"]
        lockfile = base / "deploy" / "linux.lock"
        if lockfile.is_file():
            rc = subprocess.call(
                [*pip, "install", "--only-binary=:all:", "--require-hashes", "-r", str(lockfile)],
                cwd=base,
                env=env,
            )
        else:
            rc = subprocess.call(
                [*pip, "install", "-r", str(base / "requirements.txt")], cwd=base, env=env
            )
        if rc:
            return rc
        rc = subprocess.call([*pip, "check"], cwd=base, env=env)
        if rc:
            return rc
        for folder in ("cache", "state/inbox", "output", "inbox"):
            (base / folder).mkdir(parents=True, exist_ok=True)
        return 0
    finally:
        lock.__exit__(None, None, None)


def run(argv=None, *, base=ROOT, environ=None):
    args = list(sys.argv[1:] if argv is None else argv)
    action = args[0] if args else "help"
    rest = args[1:]
    if action in ("-h", "--help", "help"):
        print(HELP)
        return 0
    env = clean_env(environ)
    if action == "init":
        if rest:
            print("用法：oh-intel init", file=sys.stderr)
            return 2
        return init_env(base, env)
    target = command_for(action, rest, env)
    if target is None:
        print("未知操作，请运行 oh-intel help", file=sys.stderr)
        return 2
    py = venv_python(base)
    cmd = [py, "-B", "-X", "utf8", "-u", *target]
    # review and monitor/scheduler acquire single_writer() internally; pre-check
    # non-scheduler writers and contend cleanly with exit code 75 for all writers.
    if action in WRITERS:
        import scheduler

        try:
            with scheduler.single_writer():
                if action in ("offline", "initialize", "update", "fast", "watch", "review"):
                    pass
                else:
                    return subprocess.call(cmd, cwd=base, env=env)
        except OSError:
            print("采集目录正在使用，请先停止已有的采集任务。", file=sys.stderr)
            return 75
        try:
            return subprocess.call(cmd, cwd=base, env=env)
        except KeyboardInterrupt:
            return 130
    try:
        return subprocess.call(cmd, cwd=base, env=env)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(run())
