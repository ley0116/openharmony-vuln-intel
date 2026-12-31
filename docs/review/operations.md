# 现场演示、部署和恢复

## 在新实例中准备历史快照

使用 Python 3.11 以上版本和当前分支源码。从正式包中仅取公开数据。已经运行的实例直接备份和增量更新，禁止把新快照解压到旧实例。以下在 Linux **全新检出目录**中执行，先用 `git status` 确认分支。

```bash
set -euo pipefail
test ! -e state && test ! -e cache && test ! -e output || exit 1
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes -r deploy/linux.lock
pkg=$(mktemp)
curl -fL --retry 3 --proto '=https' --proto-redir '=https' https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.2/oh-intel-linux.tar.gz -o "$pkg"
echo "61863b66d5bca769535e6097db01177fd9bd5eb5ac3c1d917f9fc54cde094c3e  $pkg" | sha256sum -c -
tar -xOzf "$pkg" oh-intel/deploy/snapshot.tar.gz | tar -xzf -
python -X utf8 monitor.py --initialize
python -X utf8 verify.py
python -X utf8 operations.py status
python -X utf8 monitor.py --serve --port 8765
```

初始化从本地公开缓存复算并在临时数据库执行一致性检查。完成后在同一文件系统内安装数据库，要求支持硬链接。已有数据库时拒绝覆盖。此命令不建立通知基线。旧的 `--offline` 只复算输出，不产生新的联网轮次。带快照的新版 Linux 构建可在 `./oh-intel init` 后执行 `./oh-intel initialize`。v2.2 标签中的旧程序没有新增命令。

## 五分钟演示

1. 在第一个终端保持服务启动，用浏览器打开 [本机看板](http://127.0.0.1:8765/)。现场建库时展示终端的 SA、Inventory、Evidence 和八项校验，或让观众查看已运行实例的写库历史。
2. 在“数据质量”展开“最近写库与联网轮次”。指出 seed、full、fast 的区别。展示有异常或延后的一轮，解释快流无变化只覆盖已经取得的数据。
3. 在“维护分支”展开 OpenHarmony-5.1.0-Release，分别指出发布日期、认证截止、默认维护结束边界及官方状态来源。再展示 5.0.3 有明确停维依据的情况。
4. 进入“情报检索”后点“组件版本”，搜索 `libcoap`。对照四个分支声明版本，保持搜索词点“上游初筛”，打开 `CVE-2026-160841`。展示评级出处、两个候选分支及版本命中依据。再用“评分差异”查看同一编号来自不同来源的评级。
5. 切回概览，分别查看普通组件、Chromium 专项和内核初筛。最后用第二个终端运行以下命令，刷新浏览器，展示新轮次和历史修订。没有发生变化时如实展示，无需制造新记录。

```bash
python -X utf8 operations.py status
python -X utf8 monitor.py --fast
python -X utf8 operations.py history CVE-2026-159356
python -X utf8 operations.py status
python -X utf8 health.py --interval 15
```

首次联网没有可信的轮询检查点时，快流会自动升级为完整采集，耗时受网络与索引影响。正式演示可提前运行一次完整更新，再现场执行上述快流。无变化时查询最新轮次，勿把上一轮写库差量当作本次新增。当前阶段不配置通知。第二个终端应使用相同工作目录与虚拟环境。Ctrl+C 可停止服务。

### 可查证的接口

- `GET /api/status` 返回累计记录数、当前证据数、最近 12 次写库及最近 12 轮采集。未建库时返回 `available=false`。
- `GET /api/history?id=CVE-2026-159356` 按编号返回最近 25 次变化和简短复核结论。只读，不返回作者、原始附件或凭据。
- 直接打开 output/index.html 只使用导出文件。本机服务绑定 127.0.0.1。使用 SSH 隧道访问时保持回环绑定。静态文件视图不能证明后台的运行状态。

## 备份、恢复和迁移预案

1. 在更新前执行 `python -X utf8 operations.py backup /private/backups/oh-before.db`。命令调用 SQLite 在线备份并验证完整性，目标路径必须是新文件。数据库包含复核信息，备份目录只允许授权人员访问。
2. 完整迁移时暂停写入，另行保存同一时点的 cache、state、output 与源码版本、依赖锁和运行环境。用 SQLite 备份替代直接复制使用中的数据库文件，恢复时禁止混用旧 WAL/SHM。投递凭据单独保管。先在独立目录恢复，禁止覆盖原实例。
3. 核对 `operations.py status`、`verify.py`、公告月数、检查点、版本记录、未决任务和投递基线。先关闭所有外发，复跑一次快流，再决定是否切换。切换失败时停新实例，恢复旧实例与其匹配的检查点，避免两个写入端并行。
4. 服务部署使用 [Linux 手册](../../LINUX.md) 中的低权限账号和 systemd 模板。迁移前需另行验证候选版 Linux 安装和重启恢复，不把 v2.2 的实测结果套用到开发版。暂未迁移到服务器。

## 后续观测

功能确认后再决定是否做一周测试。目前不启动常驻采集。获准后可按 15 分钟间隔运行，按日保存 health 输出、轮次开始和结束时间、源失败与延后、进程退出、CPU、RSS、缓存和数据库尺寸。重启前后核对最近入库版本及轮询检查点。在线率和缺口应从实际观测时长和计划间隔计算，不能用模拟时间替代。存储预算根据逐日增长和备份保留期再估算。

协作前核对 [贡献指南](../../CONTRIBUTING.md) 和 main 的必需状态检查。只有最新提交 CI 通过、至少一人批准且所有讨论解决后才能合并。协作者邀请、生产迁移和真实收件验收分别安排。
