# OpenHarmony 漏洞情报

本项目汇总 OpenHarmony 官方安全公告、公开邮件、CVE 状态及上游漏洞记录，结合维护分支的组件版本进行初筛，并支持飞书和 QQ 通知。版本命中后，仍需核对补丁、配置和产品构建情况才能判断实际影响。

## 已发布版本

| 发布版本 | 下载附件 | 使用指南 |
|---|---|---|
| **[Linux 服务器版 v2.4](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.4)** | [oh-intel-linux.tar.gz（10.43 MiB）](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4/oh-intel-linux.tar.gz) · [SHA-256 校验文件](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4/oh-intel-linux.tar.gz.sha256) | [首次安装](#linux) · [systemd](#linux-systemd) · [Docker 看板](#linux-docker) · [升级](#linux-upgrade) |
| [Linux 服务器版 v2.3（历史）](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.3) | [oh-intel-linux.tar.gz（10.40 MiB）](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.3/oh-intel-linux.tar.gz) | [历史验收](verification/v23/release.md) |
| [Windows 可复现版 v2.1](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) | [OpenHarmony.zip](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.1/OpenHarmony.zip) | [打开已有看板、更新与持续采集](#windows) |

请下载表中的发布附件。Git 克隆和 GitHub 的 **Source code** 压缩包不含离线依赖和公开快照。Linux 新部署请使用 v2.4 正式版。已有 v2.2 / v2.3 实例可查阅[v2.2 下载与安装步骤](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.2)和[历史验收记录](verification/linux/README.md)。

[v2.4 正式验收记录](verification/v24/release.md) · [看板与日常操作](#linux-usage) · [飞书和 QQ](#notifications) · [导出文件](#exports) · [源码与演示](#development) · [贡献指南](CONTRIBUTING.md)

<a name="linux"></a>

## 1　Linux 服务器版 v2.4

首次体验可在解压目录离线建库并启动看板。长期运行可用 systemd 管理采集器，看板可选 systemd 或 Docker Compose。安装默认不会启动采集或发送群消息。**已有数据库请先看[升级与备份](#linux-upgrade)，跳过首次建库。**

### 下载与离线验收

需要 Bash、Python 3.11 或更高版本（含 `venv`、`sqlite3` 和 `lzma`）、GNU tar、gzip、coreutils、awk 和 `flock`。Debian 12 可用 `sudo apt-get install python3 python3-venv util-linux tar gzip coreutils mawk tzdata curl` 补齐依赖。

用普通账号在**新目录**下载两个附件。离线服务器可从其他电脑复制这两个文件，直接从校验步骤开始。

```bash
release=https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.4
curl -fLO --retry 3 --proto '=https' --proto-redir '=https' "$release/oh-intel-linux.tar.gz" &&
curl -fLO --retry 3 --proto '=https' --proto-redir '=https' "$release/oh-intel-linux.tar.gz.sha256"
```

安装包的 SHA-256 为 `ecdabc917d13eba38cb3ec0e0a93f1803ae9c3d89643e002128decf581c0e720`。确认校验文件中的摘要与此一致后执行以下命令。任一步失败都会停止后续步骤。

```bash
sha256sum -c oh-intel-linux.tar.gz.sha256 &&
tar -xzf oh-intel-linux.tar.gz &&
cd oh-intel &&
./oh-intel init &&
./oh-intel test &&
./oh-intel initialize &&
./oh-intel verify --consistent &&
./oh-intel status &&
./oh-intel replay
```

- `init` 创建虚拟环境，从随包 wheel 安装依赖。仅当 `cache`、`state` 和 `output` 都不存在时导入 **2026-12-29** 公开快照。
- `initialize` 从快照首次建立 SQLite 历史库，要求 `state` 所在文件系统支持硬链接。已有库会拒绝重复建库。日后只需重新生成导出时用 `./oh-intel offline`，它不增加修订，也不推进通知检查点。
- **验收基准**　Linux 正式包通过 238 项单元测试（Windows 跳过 6 项 Linux 专项），`verify --consistent` 输出 9 组 `PASS`（离线复算 `verify` 输出 8 组 `PASS`），`replay` 通过 7 个阶段。首次建库按 v2.4 规则重算得到 59 期中文公告、17,507 条情报、748 条组件声明和 211,320 条版本证据。快照中的 4 个维护分支仅反映当时的输入，联网后会重新核对维护通知。

<a name="linux-usage"></a>

### 启动看板与日常使用

在解压后的 `oh-intel` 目录运行 `./oh-intel serve`，保持终端开启。在服务器另一个终端进入同一目录，执行 `./oh-intel check-dashboard` 检查首页和数据库。看板只监听 `127.0.0.1:8765`，没有登录验证，请勿直接暴露到公网。

远程访问时，在个人电脑执行下列命令，将 `user@server` 换成实际账号和主机地址。保持 SSH 连接，打开[本机看板](http://127.0.0.1:8765/)。

```bash
ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 user@server
```

| 看板入口 | 可以核对的内容 |
|---|---|
| 运行概览 | 维护分支数、最新情报、初筛构成、近期变化和采集异常 |
| 维护分支 | 发布日期、认证截止、维护阶段、停维通知和原文。详见[来源与分支核验](docs/review/sources.md) |
| 组件与 SBOM | 按分支查看 CycloneDX 1.6 清单和缺失声明，点击仓库反查情报 |
| 情报检索 | 分开查看官方披露、上游版本命中、平台推断和人工复核，查询修订历史或筛选证据变化的记录 |
| 数据质量 | 来源、覆盖窗口、最近一次完整同步、上游编号补查进度和失败原因 |

看板只读已有结果。要更新数据，请在另一个终端进入同一目录，按需执行下表命令。采集完成后刷新页面。前台看板和持续采集可分别按 Ctrl+C 停止。

| 命令 | 用途 |
|---|---|
| `./oh-intel update` | 完整联网采集一次，更新数据库及 `output/` |
| `./oh-intel fast` | 检查增量，缺少在线检查点时自动完整采集 |
| `./oh-intel watch` | 启动时完整采集，默认每 15 分钟检查增量，每 6 小时完整刷新 |
| `./oh-intel status` · `./oh-intel health` | 查看近期入库、轮询、来源异常和投递统计 |
| `./oh-intel history CVE-2026-160841` | 查询单个编号最近 25 条修订及复核摘要 |
| `./oh-intel reviews --stale-only` | 查找证据发生变化、需要重新核对的复核记录 |

完整采集和增量轮询每轮最多补查 12 个缺少公开状态的上游 CVE。即使其他输入没有变化，到期任务也会继续。`status` 中的 `upstream.queue.pending` 表示当前待查数，七天累计延后次数可能重复计入同一编号。队列清空后仍要核对 `latest_full` 和来源告警。直接用 `file://` 打开导出页面只能查看静态结果。

同一数据目录只允许一个写入任务。退出码 `75` 表示写锁被占用，等当前任务结束或停止采集后再复算、导入或写入复核。只读查询和在线备份可与采集并行。

<a name="linux-systemd"></a>

### 用 systemd 长期运行

以下步骤仅用于**首次安装**。先停止前台看板和轮询，在解压后的 `oh-intel` 目录执行。安装器使用服务账号可访问的系统 Python，例如 `/usr/bin/python3`。它会创建专用账号和独立的 `/opt/oh-intel` 目录，不会复制前台数据库、缓存或凭据，因此需要在服务目录单独建库。

```bash
sudo bash deploy/install-linux.sh &&
sudo -u oh-intel /opt/oh-intel/oh-intel initialize &&
sudo -u oh-intel /opt/oh-intel/oh-intel verify &&
sudo systemctl enable --now oh-intel-dashboard
```

服务刚进入 `active` 时端口可能还未就绪。执行 `sudo -u oh-intel /opt/oh-intel/oh-intel check-dashboard`，必要时等几秒再试。确认能通过 SSH 转发查看离线结果后，检查服务器能否访问公开数据源，并确认 `/etc/oh-intel.env` 中的通知设置符合预期，再启用采集器。

```bash
sudo systemctl enable --now oh-intel
sudo systemctl status oh-intel oh-intel-dashboard --no-pager
sudo journalctl -u oh-intel -n 40 --no-pager
```

- **查看结果**　首次完整采集结束后，用 `sudo -u oh-intel /opt/oh-intel/oh-intel health` 查看统计，核对 `/opt/oh-intel/output/last_poll.json` 中的轮询时间及异常。此后针对服务数据的操作请始终使用服务账号和安装目录中的命令。
- **调整间隔**　用 `sudoedit /etc/oh-intel.env` 设置 `OH_INTERVAL`（分钟，最小 15），执行 `sudo systemctl restart oh-intel`。如果设为 30，手工查询统计时使用 `sudo -u oh-intel /opt/oh-intel/oh-intel health --interval 30`。
- **停用服务**　执行 `sudo systemctl disable --now oh-intel oh-intel-dashboard` 停止两个服务并取消开机启动，已有数据保留。若使用 Docker 看板，另按下节停止容器。

<a name="linux-docker"></a>

### 可选的 Docker 只读看板

以下示例保留 systemd 采集器，改用 Docker 展示同一份数据。需要原生 Linux、Docker Engine、BuildKit、支持 `up --wait` 的 Compose 和 `python:3.13-slim` 基础镜像。镜像构建使用随包依赖，基础镜像需提前准备或允许联网拉取。前台、systemd 和 Docker 看板都使用 `127.0.0.1:8765`，请只启动一种。

```bash
cd /opt/oh-intel &&
sudo systemctl disable --now oh-intel-dashboard &&
sudo env OH_DASHBOARD_UID="$(id -u oh-intel)" OH_DASHBOARD_GID="$(id -g oh-intel)" \
  docker compose --profile dashboard up -d --build --wait --wait-timeout 120 dashboard &&
sudo -u oh-intel ./oh-intel check-dashboard
```

容器以数据所属的非 root 账号只读挂载 `output` 和 `state`，并遮蔽 `state/inbox`。无需将 `oh-intel` 加入 docker 组或放宽数据目录权限。不要同时启动 Compose 的 `collector`。

如需切回 systemd 看板，在 `/opt/oh-intel` 中执行 `sudo docker compose --profile dashboard stop dashboard`，再执行 `sudo systemctl enable --now oh-intel-dashboard`。直接在普通账号解压目录运行 Docker 看板的步骤见**随包** `LINUX.md` 的“可选 Docker 看板”一节。

<a name="linux-upgrade"></a>

### 已有部署的升级与备份

1. 停止采集器和其他写入。备份原安装目录、`cache`、`state`、`output`、`inbox` 及独立配置，保留 SQLite 主库和配套日志。v2.3 可另用 `./oh-intel backup /path/to/backup.db` 在线备份数据库，目标须为可写私有目录中的新文件，不要放在 `output` 下。
2. 在独立目录解压新包，将备份的数据目录复制到该副本，核对属主和权限，再运行 `./oh-intel init` 安装依赖。不要向原目录解压或用首次安装器覆盖 `/opt/oh-intel`。
3. **已有 `state/monitor.sqlite3` 时跳过 `initialize`。** 在副本中运行 `./oh-intel status` 核对旧库，再用 `./oh-intel offline` 重新生成导出。如果此前仅离线复算、确认从未建库且公开缓存完整，可先运行 `./oh-intel initialize` 建库。两种情况都要执行 `./oh-intel verify`。
4. 确认网络可用后，在副本中执行 `./oh-intel update` 完整采集。旧库首次成功归档时补建历史表，旧版本没有记录的修订无法补回。确认看板、历史查询和更新正常后再切换，避免新旧采集器同时写入。回退时停止新服务并恢复整套备份。

### 正式版实测

[v2.4 发布说明](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.4)与[v2.4 验收记录](verification/v24/release.md)记录了实包离线验收（238 项单测、9 组 `verify --consistent` PASS、7 阶段演练）及 2027-01-02 在线实测（`17,049` 条情报、2 主动维护分支、`386` 声明、`106,232` 证据、`warnings=[]`、87/87 上游确认）。此前的 [v2.3 Debian 12.15 实测](verification/v23/release.md)验证了系统重启后 systemd 采集器和 Docker 看板自动恢复。真实飞书/QQ 群送达与七天连续运行均尚未验证。

<a name="windows"></a>

## 2　Windows 可复现版 v2.1

### 先看结果

**查看已有结果**　从 [v2.1 发布页](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) 下载附件 `OpenHarmony.zip`。Git 克隆和 GitHub 自动生成的 Source code 压缩包均不含 `cache`、`output` 和 `snapshot`。

解压完整发布包，直接用浏览器打开 `output/index.html`。本地搜索、筛选和详情无需 Python 或联网。保留 `output/data` 下的 JSON 和 JS 分片。表格下载依赖同级文件，外部来源链接需要联网。浏览器限制本地脚本时，双击 `启动看板.cmd` 后访问 [本机看板](http://127.0.0.1:8765/)。

1. 选择“最新一期”，查看官方公告的自身和第三方记录。点一行可看公告、CVE 状态和修复链接。
2. 选择“RESERVED”或“无 CVE 公告”，查看只依靠公开 CVE 详情可能遗漏的记录。
3. 点“重置”，再搜 `CVE-2026-90781`，对照“官方列明的维护分支”和“上游命中分支”。搜 `CVE-2026-160841` 可复核次日增量样例。
4. 点“组件版本”，选维护分支并搜 `third_party_libcoap`，点击条目核实版本文件。展开“数据覆盖与统计口径”下载对应分支的 CycloneDX 清单。
5. 点“上游初筛”，切换“排除 Chromium 宽泛候选”，再按优先级与维护阶段筛选。该开关只影响显示。点“社区动态”并搜索 `OH-PR-chromium_third_party-1221`，可核对中文标题与 CVE 的关联。展开“推送时延与数据源状态”查看平台统计。

默认打开“维护分支公告”。选择分类后，搜索只在该分类中进行。点击已选分类或“重置”可查全部。Linux 单独列出，汇报时不应把内核初筛条数当作产品未修复漏洞总数。

### 更新、离线复算与持续采集

需要 Python 3.11 或更新版本，实测 Python 3.13.4 和 requests 2.34.2。本节命令在项目根目录的 PowerShell 中执行。Linux 入口见 [Linux 安装与运行手册](LINUX.md)。依赖已安装时跳过安装步骤。

**从源码首次运行**　先安装依赖并联网建立基线。CVE List 首次下载约 700 MB。跳过此步会缺少这一路数据，普通更新只会提示基线缺失。看到更新告警时，请先查看 `output/summary.json` 中的 `warnings` 和数据源状态。

```powershell
python -m pip install -r requirements.txt
python -X utf8 cvelist.py --bootstrap
python -X utf8 monitor.py
python -X utf8 verify.py
python -X utf8 monitor.py --serve
```

启动服务后访问 [本机看板](http://127.0.0.1:8765/)，按 Ctrl+C 停止。`--serve` 只展示已有文件。持续更新需另行启动下表中的轮询命令。

**复现发布包快照**　使用完整发布包，或在新的源码副本中复制发布包内的 `cache` 和 `output/summary.json` 到对应位置。后者用于固定快照日期。保留待测源码，避免覆盖已有工作目录或运行状态。

```powershell
python -m pip install -r requirements.txt
python -X utf8 monitor.py --offline
python -X utf8 verify.py
```

离线命令用随附的公开数据缓存重新生成 `output`，沿用快照的日期判断维护期，不会联网、发消息或推进渠道检查点。已有的 `changes.txt` 和投递记录保留。`snapshot` 下保存首轮、次日 v1 和 v2 对照，重算不会覆盖。首次在线运行需要留出下载及更新大索引的时间。打包版附带精简后的离线索引，修改 `products.txt` 后应先执行 `python -X utf8 cvelist.py --bootstrap` 重建 CVE List 基线，再在线刷新 NVD 索引。

| 操作 | 命令或入口 | 结果 |
|---|---|---|
| 更新一次 | `python -X utf8 monitor.py` 或双击 `一键更新.cmd` | 读取公开源，重算看板并记录本地变化。双击脚本还会打开看板 |
| 快速检查 | `python -X utf8 monitor.py --fast` | 单次检查公告、邮件、社区、外部通告和增量标签。首次或无本机状态会完整采集 |
| 保持采集 | `python -X utf8 monitor.py --watch 15` 或双击 `持续采集.cmd` | 启动时完整采集，之后每 15 分钟检查一次，每 6 小时执行完整流程。分支资产通常缓存 24 小时 |
| 看板服务 | `python -X utf8 monitor.py --serve` 或双击 `启动看板.cmd` | 单独窗口，只读服务仅监听 127.0.0.1。端口被占用可加 `--port 8766` |
| 运行统计 | `python -X utf8 health.py` | 只读本机 SQLite，查看七天内采集间隔、来源失败与延后次数、近 72 小时真实平台回执。自定义轮询长度时同步设置 `--interval` |
| 停止采集 | 在运行窗口按 `Ctrl+C` | 保留缓存和检查点 |
| 查看参数 | `python -X utf8 monitor.py --help` | 查看模式和限制 |

轮询最短间隔为 15 分钟。只需启动一个采集窗口。命令行退出后就停止，没有安装后台服务、系统计划任务或开机自启。打开的看板需要在采集完成后刷新。上游发布和缓存都有延迟，轮询间隔不代表漏洞披露到收到通知的总时长。

<a name="notifications"></a>

## 3　飞书和 QQ

在线采集默认只在本地生成消息预览 `output/preview.txt` 和本轮变化 `output/changes.txt`。只有显式提供 `--send` 和相应环境变量后才会启用外发。首次启用每个渠道只建立该渠道的基线，防止把多年历史消息集中发进群里。后续运行才向已选渠道推送新增或变化的记录。

**Linux 服务**　用 `sudoedit /etc/oh-intel.env` 修改配置，保持文件由 root 持有、权限为 `0600`。默认 `OH_SEND_ARGS=` 关闭外发。启用飞书可设 `OH_SEND_ARGS="--send feishu"`，启用 QQ 可设 `OH_SEND_ARGS="--send qq"`，并按 [Linux 手册第 3 节](LINUX.md) 填写对应凭据。保存后执行 `sudo systemctl restart oh-intel`。前台命令不会读取该配置文件。

**Windows 终端**　以下命令使用当前 PowerShell 会话的环境变量。

**飞书。** 在有权限的群里添加[飞书自定义机器人](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot)，取得 Webhook。如启用了签名校验，再配置签名密钥。机器人如配置了关键词，建议包含消息中固定出现的 `OpenHarmony`。下例适用于 PowerShell 7，输入的凭据仅在当前会话使用。

```powershell
$env:OH_FEISHU_URL = Read-Host '飞书机器人 Webhook' -MaskInput
$env:OH_FEISHU_SECRET = Read-Host '签名密钥，未启用签名可留空' -MaskInput
python -X utf8 monitor.py --watch 15 --send feishu
```

**QQ。** 通过有群消息权限、提供 [OneBot v11 群消息接口](https://github.com/botuniverse/onebot-11/blob/master/api/public.md) 的现有网关接入，需自行具备可用网关和获准收件的群。此处不含 QQ 账号登录程序。填写网关基础地址，程序会追加 `/send_group_msg`。HTTP 只允许本机回环，远端须使用 HTTPS。网关启用令牌时填入访问令牌。

```powershell
$env:OH_ONEBOT_URL = 'http://127.0.0.1:3000'
$env:OH_QQ_GROUP = Read-Host '目标群号'
$env:OH_ONEBOT_TOKEN = Read-Host '网关令牌，无则留空' -MaskInput
python -X utf8 monitor.py --watch 15 --send qq
```

两套变量均配置后，停止单渠道命令，运行 `python -X utf8 monitor.py --watch 15 --send feishu qq`。不要将 Webhook、令牌或群号写进源代码或打包分享。更换收件群时建议换用新解压的项目副本，避免沿用原群的检查点。

| 分级 | 去向和主要规则 |
|---|---|
| P0 即时确认 | 涉及维护分支的官方通告、明确点名项目的公开披露。同一月份超过 5 条公告合为一批 |
| P1 即时预警 | 主动维护分支命中中危以上或未评级版本风险，被动维护分支要求 CVSS ≥ 7。仅 Chromium 系列命中时还需核心模块高危证据或相关 TPC 修复记录。同轮超过 3 条浏览器 P1 聚为一批 |
| P2 每日摘要 | 每天本地时间 18 时后的首个可投递轮次合并摘要，包含内核高危、Chromium 宽泛候选、其他待核与低于阈值的条目 |
| P3 本地归档 | 历史记录、已拒绝编号及中低危或未评级的 Linux 内核初筛。已发送的即时项被明确撤销时单独提醒 |

飞书使用 2.0 交互卡片，QQ 经 OneBot v11 发送转义纯文本。QQ 剩余即时项超过 3 条时每 10 条合并一条。每轮每渠道默认最多 30 批即时消息，另留一批每日摘要。失败不确认为成功，超过配额的即时项留到后续轮次。平台已收但响应中断时可能重发。先看[离线模拟页](演示/预警卡片.html)和[模拟载荷](verification/demo.json)，两者不会向外发送。

<a name="exports"></a>

## 4　如何查证每条情报

Windows 和 Linux 前台运行时，请打开项目目录下的 `output/`。systemd 部署请查看 `/opt/oh-intel/output/`。下表列出本地输出文件，部分文件在首次在线采集后才会生成。

| 输出文件 | 用途 |
|---|---|
| `summary.json` · `lifecycle.csv` | 从数据摘要和分支生命周期核查快照日期、分支发布依据、当期安全补丁标签和异常 |
| `advisories.csv` · `mail.csv` | 从官方公告原始行和邮件归档核对跨月记录、原始版本、SA、公告地址和修复链接 |
| `cve_status.csv` · `reserved.csv` | 核查公告中出现的 CVE 的状态、来源和预留编号 |
| `inventory.csv` · `unmapped.csv` · `manifest_gaps.csv` | 对照分支组件清单、未映射声明及公告与清单的差异，检查仓库、路径、引用、组件和声明版本 |
| `maintained.csv` · `upstream.csv` · `kernel.csv` | 维护分支公告、普通上游初筛和内核初筛按编号互斥，共同构成初筛清单 `shortlist.csv` |
| `evidence.csv` | 按编号、分支、仓库、证据来源核查规则明细。保留命中、区间外与待复核结果 |
| `all.csv` · `records.json` | 从全源去重表和结构化记录检索已归类的条目，包括历史、已拒绝和待复核。仅有区间外证据的编号只保留在规则明细中 |
| `coverage.csv` · `embedded.csv` | 核查映射覆盖和子目录，区分候选名称、实际获得的规则、版本命中和目录分页状态 |
| `bilingual.csv` · `mail_months.csv` | 对照双语核验和邮件月份，区分空月份、读取异常与编号差异 |
| `community.csv` · `external.csv` | 查看社区动态和外部依据中的公开编号、状态、PR 目标、标题与来源链接 |
| `last_poll.json` · `delivery.csv` | 最后一次在线检查及最近 5,000 条平台响应明细。空表表示没有投递明细 |

Linux v2.4 还可查看 `source_status.csv` 中的来源状态、`upstream_queue.csv` 中的上游补查明细和 `ratings.csv` 中的不同评级。看板服务提供 `GET /api/status`、`GET /api/sources` 和 `GET /api/history?id=编号` 三个本机只读接口。用 `./oh-intel template 编号` 预填带 `_basis` 指纹的复核草稿，核对后用 `./oh-intel review 文件` 追加复核，详见[命令与复核流程](docs/review/database.md)。

CSV 使用带 BOM 的 UTF-8。`output/sbom` 下每条维护分支有一份 CycloneDX 1.6 JSON，覆盖本轮从源代码仓库提取的声明。实际设备、预编译组件、静态链接库或厂商定制内容需要产品侧物料清单确认。

## 5　数据刷新与排查

- `cache` 放公开资料和索引。`state/monitor.sqlite3` 使用 WAL 模式，存储情报、规则、资产快照、来源运行日志、摘要队列和渠道检查点。`state/history` 保存有变化的本地轮次。发布包不包含本机状态。备份 SQLite 时要包含未合并的 WAL，推荐停止采集后使用 SQLite 备份接口。
- 每轮重新检查官方索引和最近三期公告。CVE List 按已发布的小时增量更新，跨日先补上前一日最终增量。OSV 批量查询只提交公开组件的包名、标签、版本或提交标识。NVD 采用 FKIE 年度镜像，公开源和缓存时效详见调研报告第七节。
- 在线单轮退出码 0 表示本轮没有主流程警告。可选来源仍可能失效，核对 `optional_unavailable`、`sources`、`warnings` 和 `last_poll.json`。`deferred` 统计暂缓的请求，包括等待下一批和处于冷却期的请求，`failed` 统计实际失败。公告解析异常或分支清单为空时停止本次生成。主来源降级时暂缓已提醒条目的普通变化，保留新增和明确拒绝。
- GitCode 社区动态按仓库分别读取 Issue 和 PR。首次采集从各自最近 90 条中筛选，升级旧检查点时补读近期页面。后续按更新时间增量读取，每轮每类最多 3 页，未读完时保留原时间边界，下一次轮到该仓库时续读。该表不保证覆盖全部历史。
- GitCode 走进程内直连。可通过环境变量 `OH_GITCODE_TOKEN` 和 `GITHUB_TOKEN` 为相应 API 提供最小只读权限。令牌只发给对应 HTTPS API 主机。本项目不需要私有仓库访问权。`public_references.json` 保存显式列入核对的公开参考链接，日常轮询也读取独立的公开编号和社区安全标记。
- 如果已经有**对应的公开源码检出**，在停止采集后运行 `python -X utf8 local_inventory.py OpenHarmony-6.1-LTS "D:\src\oh61"`，再运行 `python -X utf8 monitor.py --offline`。参数目录应包含 manifest 的各项目相对路径。该命令遍历所有深度的 `README.OpenSource`，略过链接与版本控制目录。导入结果保存在 `state/manifests`，重新导入会替换该分支记录。需自行核实本地分支和检出时间。额外声明不会自动把父仓库的规则套给子组件，也不会自动提交 OSV。
- 随附的 CVE List 关注索引足够日常使用。若无基线、已调整 `products.txt` 或积压较久，可在线执行 `python -X utf8 cvelist.py --bootstrap` 再执行 `python -X utf8 monitor.py`。重建需下载当日约 700 MB 的压缩包，另需解压空间和时间。项目不执行下载包内的代码。
- 接入新组件时先确认厂商与产品身份。在 `products.txt` 补充精确厂商和产品对，或在 `supplement.py` 补充 OSV 生态映射。特殊的版本排序只应接入已经核实的组件和系列。若上游规则复杂或元数据有冲突，应保留待复核理由。

Windows v2.1 压缩包包含离线复算所需的缓存 JSON 和两期核验资料，省去了 CVE List 原始大包和 NVD 年度压缩原件。若线上数据更新，程序会按需重新下载受影响的年度包。用户已有的第三方依赖不会随项目打包。

## 6　无人值守与旁路接入

选择一种采集方式。同一数据目录同时只允许一个采集写入者。看板可单独启动。安装和设为开机启动是两个独立步骤，按实际环境选择。

| 方式 | 使用方法 |
|---|---|
| Windows | PowerShell 中先用 `.\deploy\注册采集任务.ps1 -WhatIf` 查看计划，再执行 `.\deploy\注册采集任务.ps1` 注册当前用户下次登录任务。使用 `-Remove` 停止并移除。可选 `-Send feishu,qq` 要求登录任务的环境中有对应凭据，终端临时变量不会自动继承至下次登录 |
| Linux | 按 [Linux 服务器版部署步骤](#linux) 安装独立的采集和看板服务。看板只绑定回环地址，服务默认不外发 |
| Docker 看板 | [只读看板](#linux-docker)使用 `dashboard` 配置，可与 systemd 采集器共用数据 |
| Docker 采集器 | 若已有采集器，请先停止它。`docker compose up -d --build collector` 启动本地采集，挂载宿主机数据目录。用 `docker compose down` 停止。未设定任何外发参数。可按部署策略固定已审查的镜像摘要 |
| watchvuln | 将至少 24 位安全随机字母数字串放入 `OH_INGEST_KEY`，再运行 `docker compose --profile bridge up -d --build collector bridge watchvuln`。桥接端只连接内部网络。AVD 只走此类输入，不直接访问校验页。旁路自身数据源的可用性需单独核查 |
| NapCatQQ | 已有 OneBot 网关时直接按第 3 节接入。旧 NapCat Docker 仓库在本轮核验时返回 404，模板使用本机镜像且禁止自动拉取。可将 `OH_NAPCAT_IMAGE` 设为已核验的兼容镜像名，核对卷路径后运行 `docker compose --profile qq up -d napcat`。仅映射宿主机回环 6099 和 3000。经授权登录后设置管理密码，启用带访问令牌的 OneBot HTTP，再由宿主机上的 Python 采集器连接 |

已有 [watchvuln](https://github.com/zema1/watchvuln) 时，也可用 `python -X utf8 advisory_feeds.py` 启动本机回环接收端。向 `http://127.0.0.1:8787/watch/<OH_INGEST_KEY>` 提交[上游消息格式](https://github.com/zema1/watchvuln/blob/main/examples/webhook/README.md)，或将对应 JSON 单条或数组放在 `inbox`。只保存通知所需字段，密钥不可写入链接截图或发布包。`--container` 仅供隔离网络下的桥接容器使用。另见 [NapCatQQ 项目主页](https://github.com/NapNeko/NapCatQQ)。

## 7　验收与代码入口

<a name="development"></a>

### 从源码运行和演示

**v2.4 正式包已完整收入 PR #24–#32 全部改进**　下表功能均已随[第 1 节](#linux)的 v2.4 正式附件发布（双端 `oh-intel` / `oh_intel.py` 现已完全对齐 24 项命令）。已有实例请先备份，再用对应版本的程序重算和校验导出。

| 需要核对的问题 | 当前源码提供的入口 |
|---|---|
| 看板与数据库是否属于同一批次 | `./oh-intel check-dashboard --consistent --wait 30`（Windows 可用 `.\oh-intel check-dashboard --consistent --wait 30`）核对已建库或联网导出的页面。离线复算不写库，改用 `verify.py` 核对文件 |
| 为什么一轮快流有告警 | 数据质量页按来源筛选最近 12 轮，或执行 `./oh-intel sources --key notices --limit 12`。月初官方未发当月月报且主索引连续时标记 `waiting`，跨年 UTC 时差或年初首包未生成时不误报 NVD 缺年 |
| 复核依据是否仍适用 | 详情页按公告行列出分支与仓库。模板绑定声明版本和命中规则，证据变化时重新生成，`reviews --stale-only` 查看待重核条目，列表行直接展示复核与评分差异徽标 |
| 跨平台统一命令与筛选导出 | Windows 源码新增 `.\oh-intel`（`oh-intel.cmd` / `oh_intel.py`）对齐 Linux 子命令，两端均支持 `oh-intel replay [--json]` 七阶段演练。看板新增概览指标口径速查、维护分支一键跳转与“导出筛选 CSV” |

详见[当前源码验收](verification/continuity/README.md)和[数据字典](docs/review/database.md)。

源码不附带历史数据。Linux 首次联网运行可在全新检出目录依次执行 `bash oh-intel init`、`bash oh-intel bootstrap`、`bash oh-intel update` 和 `bash oh-intel verify`。

需要复现固定快照时，另用全新检出目录，按[源码演示步骤](docs/review/operations.md)准备虚拟环境、安装依赖并解压公开数据，执行到快照解压为止。随后在已激活的环境中运行下列命令。已有库无需导入快照，并跳过第一行。

```bash
python -X utf8 monitor.py --initialize
python -X utf8 verify.py
python -X utf8 operations.py status
python -X utf8 monitor.py --offline
python -X utf8 verify.py
python -X utf8 replay.py
python -X utf8 monitor.py --serve
```

[系统架构和指标](docs/review/README.md) · [来源与分支核验](docs/review/sources.md) · [数据字典与人工复核](docs/review/database.md) · [现场演示和恢复](docs/review/operations.md) · [发布前测试记录](verification/v23/README.md) · [贡献指南](CONTRIBUTING.md)

[系统设计与演进验收](系统设计与演进验收报告.md) · [预警卡片演示](演示/预警卡片.html) · [首轮调研](调研与首轮验证报告.md) · [增量对照](增量核验.md)

当前源码的跨平台测试中，Linux 执行完整套件，Windows 仅跳过 6 项 Linux 专项。面向 main 的协作 PR 需六项检查成功、解决讨论并取得至少一人独立批准。仓库所有者可按授权使用管理员豁免。AI 生成的代码须逐项审查。

### 测试与代码入口

以下 PowerShell 命令适用于项目源码或包含审计和回放脚本的 Windows 完整包。Linux 发布包的测试与数据校验见[第 1 节](#linux)。

```powershell
python -X utf8 -m unittest -v
python -X utf8 verify.py
python -X utf8 audit_rules.py
python -X utf8 audit_chromium.py
python -X utf8 demo.py
python -X utf8 replay.py
```

单元测试使用临时数据库、本机回环 HTTP 和模拟接口。`verify.py` 核对去重、分组、CVE 状态、组件清单、分支匹配、规则明细和全部看板分片。`audit_rules.py` 复核初始 164 个编号。另见[测试日志](verification/evolution-tests.txt)、[跨文件一致性](verification/evolution-integrity.txt)、[清单规范校验](verification/evolution-sbom.txt)及[桌面和手机宽度检查](verification/evolution-ui.txt)。

`monitor.py` 负责主流程，`scheduler.py` 负责轮询、输入变化与单写锁。`collect.py`、`assets.py`、`chromium_inventory.py` 处理资产。`feeds.py`、`cvelist.py`、`supplement.py`、`bulletins.py`、`gitcode_watch.py`、`advisory_feeds.py` 负责采集。`versions.py` 和 `screen.py` 负责初筛。`storage.py`、`routing.py` 与 `notify.py` 负责记账和通知。`sbom.py` 输出清单，`dashboard.html` 是模板，生成的看板入口为 `output/index.html`。

课堂演示可运行 `demo.py` 查看路由。Windows v2.1 的 `replay.py` 保留首轮与次日差异的四轮历史回放。v2.3 使用临时数据库和模拟发送器进行七阶段演练，Linux 正式包可在解压目录执行 `.venv/bin/python -X utf8 replay.py`。这些演练均不访问群机器人。编辑 Markdown 后，按[文档检查步骤](CONTRIBUTING.md)重建四份阅读页面，提交前核对内部链接。

GitHub v2.1 附件 `OpenHarmony.zip` 的 SHA-256 为 `11eb1ba24633e1716cee140b8183febce5bc0c2d366990317d54e26684e807f5`。在下载目录运行 `Get-FileHash -Algorithm SHA256 -LiteralPath .\OpenHarmony.zip` 对照。仓库中的 `OpenHarmony漏洞情报_可复现版.zip.sha256` 列出了另一个文件名和摘要，仅适用于其对应的压缩包。

公开数据受各来源的许可及使用条款约束。This product uses data from the NVD API but is not endorsed or certified by the NVD.
