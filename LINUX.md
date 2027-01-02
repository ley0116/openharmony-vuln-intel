# OpenHarmony 漏洞情报 · v2.4 Linux 服务器正式版

适用于需要长期跟踪公开公告、第三方组件和维护分支的服务器。Windows 历史版本的适用范围和启动方式见[仓库使用说明](https://github.com/ley0116/openharmony-vuln-intel#windows)。Linux 入口为 `oh-intel`，采集和看板可分开运行。首次安装不会启用后台任务或发送群消息。

[v2.4 发布说明](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.4) · [下载正式包](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4/oh-intel-linux.tar.gz) · [下载校验文件](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4/oh-intel-linux.tar.gz.sha256) · [v2.4 正式验收](https://github.com/ley0116/openharmony-vuln-intel/blob/main/verification/v24/release.md) · [历史 v2.3 验收](https://github.com/ley0116/openharmony-vuln-intel/blob/main/verification/v23/release.md)

## 版本与常用命令

**适用版本**　v2.4 Linux 正式包，程序来自 [main 合并提交 003a2be](https://github.com/ley0116/openharmony-vuln-intel/commit/003a2be50648a1d137d2a3013704e14d15db9766)。包内附带 2026-12-29 的公开历史快照，并完整包含 PR #24–#32 全部改进（批次一致性、复核 `_basis` 绑定、来源轮询历史、公告发布窗口、跨年保护、索引与正文自愈、上游队列逐号对账、双端 24 项命令对称与残留导出自动清理）。新安装请先按第 1 节在空目录验收，再按第 2 节部署 systemd 或选择 Docker 看板。升级现有实例请先备份并在副本上验证。不要对已有数据库运行首次初始化。

| 命令 | 用途与边界 |
|---|---|
| `./oh-intel init` | 创建虚拟环境，带数据的构建在空目录导入快照 |
| `./oh-intel initialize` | 从已导入的缓存首次建立 13 表数据库。已有库拒绝重复初始化，不建立通知渠道基线 |
| `./oh-intel status` | 最近 12 次写库和采集状态 |
| `./oh-intel sources [--key notices] [--limit 12]` | 按来源查询轮询记录与耗时 |
| `./oh-intel queue [--at SEQ] [--compare SEQ] [--pending-only]` | 按编号追溯上游补查队列与跨轮对账 |
| `./oh-intel history CVE-2026-160841` | 最近 25 条修订及当前复核摘要 |
| `./oh-intel reviews [--stale-only]` | 按编号、分支、仓库取最新复核，可只列证据变化项 |
| `./oh-intel template CVE-2026-160841 --repo third_party_libcoap -o /private/draft.json` | 预填待确认模板。可选 `--branch` 和 `--repo` 以本机命中为准，省略 `-o` 输出到终端 |
| `./oh-intel backup /private/oh-before.db` | 只读在线备份，验证完整性，目标必须是新文件 |
| `./oh-intel review /private/draft.json` | 人工核对 13 个字段后追加复核。与 watch 共用写锁，冲突退出 75 |
| `./oh-intel offline` 和 `./oh-intel verify [--consistent]` | 只读合并已有复核、更新导出；`verify` 执行 8 组 PASS，`--consistent` 追加第 9 组写库与页面对齐校验 |
| `./oh-intel replay [--json]` | 临时库模拟 7 个阶段，`--json` 打印结构化结果，无真实网络或回执 |
| `./oh-intel demo` | 生成离线路由与飞书/QQ 预警卡片演示页（不真实外发，仅本地演示） |
| `./oh-intel serve` | 只在 127.0.0.1:8765 提供静态文件和只读查询接口 |
| `./oh-intel check-dashboard [--consistent] [--port 8765]` | 检查首页和状态接口，`--consistent` 额外校验写库与页面批次对齐 |

`status`、`sources`、`queue`、`history`、`reviews`、`template`、`backup` 可与采集并行。启动器切换到安装目录后解释相对路径。模板和备份请选择有权限的私有目录，禁止写入 output。使用 systemd 时如需写复核，先停采集服务，由服务账号执行 `review`、`offline` 和 `verify` 后恢复原运行状态。

看板有运行概览、维护分支、组件与 SBOM、情报检索、数据质量五栏。可核对 `output/source_status.csv`、`upstream_queue.csv`、`ratings.csv`、`inventory.csv`、`unmapped.csv`、`coverage.csv` 和 `sbom/*.cdx.json`。Linux 执行全套 238 项测试，Windows 跳过 6 项 Linux 专项。`verify.py` 保留 8 组 PASS，`--consistent` 共 9 组 PASS。七阶段模拟与真实外发、长期稳定性分别验收。

```bash
curl -fsS http://127.0.0.1:8765/api/status
curl -fsS 'http://127.0.0.1:8765/api/history?id=CVE-2026-160841'
```

初始化成功后两项查询应返回 `available=true`。看板的 systemd 单元保持 `ProtectSystem=strict`，只读访问 state 和 output，隔离 cache、两处 inbox 和凭据文件。数据库有活动 WAL 时读取已提交的事务。末次写入关闭后，如只读挂载阻止建立共享文件，仅在无待处理日志且读前读后主库标识一致时使用只读快照。读取失败时报告不可用。不要手工删除 WAL 或 SHM。

<a name="docker-dashboard"></a>

### 可选 Docker 看板

v2.4 发布包及其 systemd 安装目录已包含 Dockerfile、docker-compose.yml 和 .dockerignore。v2.2 正式包不含这些文件。使用原生 Linux、BuildKit 和支持 `up --wait` 的 Docker Compose。容器使用主机网络，只监听回环地址。主机网络不提供额外网络隔离。请先确认 8765 空闲。

**在新解压目录运行**　用有 Docker 使用权限的普通账号操作。只在全新目录执行前三步，已有数据库直接执行 `export` 及后续命令。已初始化的旧目录需先由数据所有者创建 `state/inbox`。

```bash
./oh-intel init
./oh-intel initialize
./oh-intel verify
export OH_DASHBOARD_UID="$(id -u)" OH_DASHBOARD_GID="$(id -g)"
docker compose --profile dashboard up -d --build --wait --wait-timeout 120 dashboard
./oh-intel check-dashboard
docker compose --profile dashboard ps dashboard
# 如需停止
docker compose --profile dashboard stop dashboard
```

**与 systemd 采集器共用数据**　先按第 2 节完成安装。只选择一个看板。以下命令保留采集器，停用同端口的 systemd 看板。不要把 oh-intel 服务账号加入 docker 组。

```bash
cd /opt/oh-intel
sudo systemctl disable --now oh-intel-dashboard
sudo env OH_DASHBOARD_UID="$(id -u oh-intel)" OH_DASHBOARD_GID="$(id -g oh-intel)" \
  docker compose --profile dashboard up -d --build --wait --wait-timeout 120 dashboard
sudo -u oh-intel ./oh-intel check-dashboard
# 如需切换回 systemd
sudo docker compose --profile dashboard stop dashboard
sudo systemctl enable --now oh-intel-dashboard
```

- 镜像构建使用 `deploy/linux.lock` 中的哈希。正式包使用随包 wheel，须预先准备 `python:3.13-slim` 基础镜像或允许 Docker 拉取。仅源码构建需要联网下载依赖。即使以 `umask 077` 解压，镜像也会为程序和公开资源设置可读权限。
- 容器默认使用 65534:65534。启动或重建时须按示例指定拥有数据目录的非 root UID/GID。容器只读挂载 output 和 state，遮蔽 state/inbox，不注入推送变量。不要放宽数据库、数据目录或凭据权限。
- Docker 守护进程启动时会恢复未手动停止的看板。若显示 unhealthy，用 `docker compose --profile dashboard logs --tail 30 dashboard` 排查。检查首页、数据库归属和初始化结果。就绪检查只证明看板可读，来源质量需在数据质量页核对。

## 1　先在服务器上离线验收

准备 Linux、Bash、Python 3.11 或更新版本（含 sqlite3、venv 和 lzma）、GNU tar、gzip、coreutils、awk 和 util-linux 的 flock。Debian 12 x86_64、Python 3.11.2 是本次验证环境。缺少依赖的 Debian 主机可先运行 `sudo apt-get install python3 python3-venv util-linux tar gzip coreutils mawk tzdata`。其他发行版请核对 Python 实际版本。可用 `OH_PYTHON=/usr/bin/python3.12 ./oh-intel init` 指定解释器。

在服务器的**新目录**准备两份附件。可在能访问 GitHub 的电脑下载后传入，也可以使用普通账号在线下载。

```bash
set -eu
release=https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4
curl -fL --retry 3 --proto '=https' --proto-redir '=https' "$release/oh-intel-linux.tar.gz" -o oh-intel-linux.tar.gz
curl -fL --retry 3 --proto '=https' --proto-redir '=https' "$release/oh-intel-linux.tar.gz.sha256" -o oh-intel-linux.tar.gz.sha256
```

正式压缩包 SHA-256 为 `ecdabc917d13eba38cb3ec0e0a93f1803ae9c3d89643e002128decf581c0e720`。以下步骤可离线执行。已有数据库请跳过首次建库。

```bash
set -eu
sha256sum -c oh-intel-linux.tar.gz.sha256
echo 'ecdabc917d13eba38cb3ec0e0a93f1803ae9c3d89643e002128decf581c0e720  oh-intel-linux.tar.gz' | sha256sum -c -
tar -xzf oh-intel-linux.tar.gz
cd oh-intel
./oh-intel init
./oh-intel test
./oh-intel initialize
./oh-intel verify --consistent
./oh-intel status
./oh-intel offline
./oh-intel verify
./oh-intel replay
```

校验失败时停止解压。发布包附带经过哈希校验的纯 Python 依赖和来自 [v2.1](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) 的公开缓存，快照日期为 **2026-12-29**。`init` 仅在 cache、state 和 output 三个目录均不存在时导入快照，重复初始化保留本地数据。首次验收使用干净目录，避免与历史采集结果混用。离线复算不会更新通知检查点。

**首次导入失败时**　快照会先解压到临时目录，解压失败后可校验并恢复发布包，再执行 `./oh-intel init`。若旧版已留下不完整的数据目录，请在新目录重新验收，保留原目录以便核对。初始化与采集、重算、导入互斥，退出码 75 表示应等写入任务结束后再试。

**v2.4 离线验收基准**　Linux 应执行 238 项测试（Windows 跳过 6 项 Linux 专项）。首次建库 `./oh-intel verify --consistent` 通过 9 组 PASS，离线复算 `./oh-intel verify` 通过 8 组 PASS，`./oh-intel replay` 通过 7 个阶段。快照包含 12 个 NVD 年份、4 个维护分支、748 条组件声明、17,507 条情报和 211,320 条版本证据。在线刷新后这些数字会变化。版本命中仍需人工核对补丁、配置及产品构建。

运行 `./oh-intel serve`，看板只监听服务器的 `127.0.0.1:8765`。在个人电脑另开终端，将下方 user 和 server 换成登录用户及主机地址。

```bash
ssh -N -L 8765:127.0.0.1:8765 user@server
```

浏览器访问 [本机看板](http://127.0.0.1:8765/)。在服务器上按 Ctrl+C 停止前台看板，再进行系统服务安装。端口占用时可用 `./oh-intel serve --port 8766` 并修改转发目标。看板没有登录页，不要将端口直接开放到公网。

## 2　部署 systemd 服务

两个服务都会隔离家目录和临时目录。请选择服务账号可读取、可执行的系统 Python，例如 `sudo OH_PYTHON=/usr/bin/python3.12 bash deploy/install-linux.sh`。家目录里的解释器仍可用于第 1 节的前台验收。

在解压目录中执行以下步骤。安装器仅用于**首次安装**。它新建专用系统用户和组 oh-intel，在 /opt/oh-intel 放置程序及独立虚拟环境，并安装两个服务。应用目录由 root 管理，运行用户只写 cache、state、output 和 inbox。遇到已有目录、账号、组或同名本地服务文件会停止。已有 /etc/oh-intel.env 会保留，请在启用采集前检查内容。

```bash
sudo bash deploy/install-linux.sh
# 新安装需要对独立的服务目录建库一次。已有数据库请跳过此步。
sudo -u oh-intel /opt/oh-intel/oh-intel initialize
sudo -u oh-intel /opt/oh-intel/oh-intel verify
sudo systemctl enable --now oh-intel-dashboard
# 服务启动后检查首页和数据库，若尚在启动可稍后重试
sudo -u oh-intel /opt/oh-intel/oh-intel check-dashboard
# 确认服务器可访问公开数据源后再启用持续采集
sudo systemctl enable --now oh-intel
sudo systemctl status oh-intel oh-intel-dashboard --no-pager
sudo journalctl -u oh-intel -n 40 --no-pager
```

若复制程序或初始化失败，安装器会将本次新建的目录移到日志所示的 `/opt/oh-intel.failed-*/app`，修复原因后可重试。确认不再需要诊断文件后可清理该备份。进入创建账号步骤后不会自动迁移目录，失败时先核对账号、服务及配置，保留已有数据。

前台验收目录与 /opt/oh-intel 是两个独立副本。安装器不会从前台目录带入本地数据库、输出、收件箱、密钥或自定义缓存。正式部署时请在 /opt/oh-intel 下查看结果，维护操作使用 `sudo -u oh-intel /opt/oh-intel/oh-intel 命令`。不要在多个副本中同时打开真实推送。

默认时区为 Asia/Shanghai，轮询间隔 15 分钟。启动时跑一次完整采集，此后每 6 小时完整刷新，期间检查增量。需要调整时用 `sudoedit /etc/oh-intel.env` 修改 TZ 和 OH_INTERVAL（整数，最小 15），然后执行 `sudo systemctl restart oh-intel`。看板单独运行，不加载推送凭据。查看最后一次在线轮询及本机七天统计可执行以下命令。

```bash
sudo cat /opt/oh-intel/output/last_poll.json
sudo -u oh-intel /opt/oh-intel/oh-intel health
# 如已修改轮询间隔，给 health 附加对应参数，例如 --interval 30
```

首次在线轮次完成前，last_poll.json 或本机数据库可能尚未生成。服务处于 active 只表示进程在运行。检查 summary.json 的 as_of、offline、warnings、sources、optional_unavailable 和 last_poll.json 中的 time、failed、warnings，判断数据实际刷新情况。来源失败或限流时可能保留缓存，年度索引无法恢复时保留上次有效结果，需结合日志判断时效。

**v2.4 上游编号补查与对账**　`./oh-intel status` 的 `latest_full` 保留最近全量轮次，`upstream.queue.pending` 为最近一次上游编号补查后仍待处理的数量。旧库尚无此记录时返回 null。即使其他输入未变，增量轮询也会继续到期的补查。每轮最多查 12 个，失败后等待 12 小时，未查到公开记录单列。无需重启服务追赶进度。七天 health 的延后次数可能重复计入同一编号。

## 3　按需接入通知

默认只生成本地预览和变化记录。使用有授权的测试群，按需在 `/etc/oh-intel.env` 配置以下变量。保持文件由 root 持有且权限为 0600，避免在命令行、截图、仓库和共享压缩包中泄露凭据。systemd 读取该文件，手工启动命令不会读取它。

| 目标 | 明确启用 | 需要填写的环境变量 |
|---|---|---|
| 仅本机 | `OH_SEND_ARGS=` | 无需凭据 |
| 飞书 | `OH_SEND_ARGS="--send feishu"` | OH_FEISHU_URL，启用签名时填写 OH_FEISHU_SECRET |
| QQ | `OH_SEND_ARGS="--send qq"` | OH_ONEBOT_URL、OH_QQ_GROUP，按网关要求填写 OH_ONEBOT_TOKEN |
| 同时启用 | `OH_SEND_ARGS="--send feishu qq"` | 上述两套配置 |

保存后执行 `sudo systemctl restart oh-intel`。每个渠道首次建立自己的基线，后续才发送变化。QQ 需要可用的 OneBot v11 网关，HTTP 仅限回环地址，远端使用 HTTPS。更换目标群前请独立规划检查点。P0 和 P1 优先处理，P2 在本地时间 18 时后的首个可投递轮次汇总，P3 默认只存档。用 health 和 output/delivery.csv 核对平台响应。真实收件情况还需群内核验。

## 4　前台运行和维护

没有 systemd 时，完成第 1 节后可直接用普通账号运行。一个数据目录同时只启动一个采集进程。前台下显式指定 `./oh-intel watch --send feishu qq` 才会按当前终端中的凭据启用两个渠道。前台看板与采集应分开启动。

| 命令 | 用途 |
|---|---|
| `./oh-intel update` | 联网完整刷新一次，首次自动建立本地变化基线 |
| `./oh-intel fast` | 只检查增量，缺少在线检查点会自动完整采集 |
| `./oh-intel watch` | 持续采集，按 Ctrl+C 停止 |
| `./oh-intel bootstrap` | 从源码首次运行、产品映射变化或基线长期未更新时联网重建 CVE List。需额外下载大文件并留出解压空间 |
| `./oh-intel inventory OpenHarmony-6.1-LTS /srv/oh61` | 从已检出的相应公开分支导入组件清单，之后再复算 |
| `./oh-intel bridge` | 单独运行本机 watchvuln 接收端。需要提前设置 OH_INGEST_KEY，见仓库 README |
| `./oh-intel health` | 查看最近七天的采集、来源异常及 72 小时内的投递统计 |

- **运行结果**　output/index.html 是看板入口，records.json 为全量记录，inventory.csv 为组件声明，evidence.csv 是版本证据。maintained.csv、upstream.csv、kernel.csv 对应互斥初筛列表。output/sbom 下有各分支的 CycloneDX 清单。
- **退出码**　单次采集 0 表示没有主流程警告，1 可能是有警告或执行异常，需结合日志和导出时间判断。2 常见于参数、环境或快照问题。75 表示 Linux 写入锁被占用。停止系统采集器后再手动执行重算、重建或导入，不要删除锁文件来解除占用。
- **备份与迁移**　先停止采集和旁路写入，必要时停止看板。将 cache、state、output、inbox 整体备份，保留 SQLite 和对应 WAL 文件。凭据单独受控保管。新机先安装，再在服务停止时恢复同一批数据并核对属主，避免合并两个不同数据库或覆盖唯一副本。迁移前在副本中保留 products.txt 的原始字节，验证通过再切换采集器。
- **停用**　运行 `sudo systemctl disable --now oh-intel oh-intel-dashboard` 即可停止并取消开机启动，本地记录保留。

## 5　从 Git 源码运行或构建测试包

Git 源码不带 wheel 和缓存。普通用户在仓库根目录运行 `bash oh-intel init`，需能联网安装依赖并有完整 venv。之后依次运行 `bash oh-intel bootstrap`、`bash oh-intel update` 和 `bash oh-intel verify`。源码安装 systemd 服务时同样需要先在服务目录中完成在线基线和首次更新。

**随包 24 项对称命令**　v2.4 正式附件已与 Windows/跨平台 `oh_intel.py` 完全对齐（24/24）：`init`、`test`、`initialize`、`offline`、`verify`、`replay`、`demo`、`serve`、`check-dashboard`、`status`、`sources`、`queue`、`history`、`reviews`、`template`、`backup`、`review`、`bootstrap`、`update`、`fast`、`watch`、`health`、`bridge`、`inventory`。用法详见[源码操作说明](https://github.com/ley0116/openharmony-vuln-intel/blob/main/docs/review/operations.md)。离线复算不产生新的写库批次，核验离线文件请用 `verify`。

在 Git 工作区构建当前源码的本地测试包时，先准备 v2.1 的原始 `OpenHarmony.zip`，再运行以下命令。构建脚本验证原始压缩包和每个依赖的 SHA-256。测试包包含当前源码，摘要随代码和手册变化，分目录保存。需要已发布的 v2.4 时请下载本页顶部的正式附件。

```bash
python3 -m pip download --only-binary=:all: --platform any --implementation py --abi none \
  --python-version 3.11 --require-hashes -r deploy/linux.lock -d work/wheelhouse
python3 deploy/build_linux.py OpenHarmony.zip work/wheelhouse dist/local/oh-intel-linux.tar.gz
```

公开数据受各来源的许可及使用条款约束。This product uses data from the NVD API but is not endorsed or certified by the NVD.
