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
curl -fL --retry 3 --proto '=https' --proto-redir '=https' https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.3/oh-intel-linux.tar.gz -o "$pkg"
echo "8d20f3b1b280d9b94e2442b7ca6a3ed88d65bb89b3ffba877c72eb9962af8a68  $pkg" | sha256sum -c -
snapshot=$(mktemp)
tar -xOzf "$pkg" oh-intel/deploy/snapshot.tar.gz > "$snapshot"
echo "dff3502a8e92bcf3d6e8544cc4afeba3767c702a4ec79e796e584c9dcbe1ac15  $snapshot" | sha256sum -c -
tar -xzf "$snapshot"
python -X utf8 monitor.py --initialize
python -X utf8 verify.py
python -X utf8 operations.py status
python -X utf8 monitor.py --serve --port 8765
```

初始化从本地公开缓存复算并在临时数据库执行一致性检查。完成后在同一文件系统内安装数据库，要求支持硬链接。已有数据库时拒绝覆盖。此命令不建立通知基线。`--offline` 只读已有复核并复算输出，不增加数据库记录，不推进调度或通知检查点。使用 [v2.3 Linux 正式包](../../LINUX.md)时，直接在新目录执行 `./oh-intel init` 和 `./oh-intel initialize`，无需另取快照。

## 五分钟演示

1. 在第一个终端保持服务启动，用浏览器打开 [本机看板](http://127.0.0.1:8765/)。现场建库时展示终端的 SA、Inventory、Evidence 和八项校验，或让观众查看已运行实例的写库历史。
2. 在“数据质量”展开“最近写库与联网轮次”。指出 seed、full、fast 的区别。展示有异常或延后的一轮，解释快流无变化只覆盖已经取得的数据。
3. 在“维护分支”展开 OpenHarmony-5.1.0-Release，对照发布日期、认证截止、默认维护结束和专项通知；展开任一在维分支可直接点“查看分支组件与 SBOM →”或“检索分支关联情报 →”。演示前确认当前输入。旧快照没有最新通知，查看[两种口径](sources.md)。
4. 在“组件与 SBOM”搜索 `third_party_libcoap`，检查各分支版本及生成时间。点组件详情中的“检索该仓库关联情报 →”，再输入 `CVE-2026-160841`。查看四层详情、候选分支、评分原文和修订，点仓库返回组件页。任意筛选条件下可点“导出筛选 CSV”保存当前结果，用“重置”清除范围。已有人工复核和证据变化待重核都按导出快照筛选。
5. 切回概览，分别查看普通组件、Chromium 专项和内核初筛。最后用第二个终端运行以下命令，刷新浏览器，展示新轮次和历史修订。没有发生变化时如实展示，无需制造新记录。

```bash
python -X utf8 operations.py status
python -X utf8 monitor.py --fast
python -X utf8 operations.py history CVE-2026-159356
python -X utf8 operations.py status
python -X utf8 health.py --interval 15
```

首次联网没有可信的轮询检查点时，快流会自动升级为完整采集，耗时受网络与索引影响。正式演示可提前运行一次完整更新，再现场执行上述快流。无变化时查询最新轮次，勿把上一轮写库差量当作本次新增。当前阶段不配置通知。第二个终端应使用相同工作目录与虚拟环境。Ctrl+C 可停止服务。

### 查看上游编号补查

在数据质量页对照“最近全量同步”和“上游 CVE 编号补查”。前者保留全量采集当时的状态，即使之后增量轮询成功也不改写。补查对象仅限合并后缺少状态的上游 CVE 编号，已拒绝、已有状态、非 CVE 线索和官方公告不进入此队列。

每次全量或增量最多补查 12 个编号。全量采集或输入变化发现新任务后，下次增量会继续处理到期的积压，复用慢速数据源缓存重算。无待执行任务且其他输入未变时只记轮询，不重复归档。有效响应和无公开结果的缓存均保留 48 小时，失败的编号等待 12 小时。来源限流时遵循冷却时间。离线复算不发起补查。

例如，87 个编号均能正常返回且没有新增任务时，首次补查 12 个，剩余 75 个，随后 7 轮可处理完。实际进度受限流、失败和新增编号影响。无公开结果不能用来推断编号是 RESERVED 或 REJECTED。即使待补查数归零，也应另查其他来源的失败记录。

`health.py`、`operations.py status` 和本机看板都从历史库读取最近一次补查。使用 `upstream.queue.pending` 判断还剩多少编号，`deferred_source_calls_7d` 统计七天内各轮延后次数之和，同一编号可能多次计入。可对照[实机复测与看板截图](../../verification/v23/upstream.md)。

### 按编号核对上游补查进度

在看板「数据质量」中展开「查看和导出上游编号补查明细」，可按编号和本轮结果筛选。每页显示 10 条，导出包含所有匹配行。同步生成的 `output/upstream_queue.csv` 是当前导出的快照。离线重建只写表头，历史对账仍从数据库读取。

```sh
python oh_intel.py sources --key CVE-upstream --limit 12
python oh_intel.py queue
python oh_intel.py queue --pending-only
python oh_intel.py queue --at 369 --compare 343 --pending-only
```

示例中的 343 和 369 请换成本机包含 CVE-upstream 的两次轮询序号（overall.seq），不要使用数据批次号。省略 `--at` 默认读取最近一次包含该来源的轮询。`--pending-only` 仅过滤 records，不影响总数和对账分组。

- 从较早一轮待补查的编号出发，confirmed 表示本轮有明确状态，absent 表示未查到公开记录，pending 表示仍需处理，outside 表示已离开本轮队列。只有 confirmed 计入已确认。未查到记录不能推断为 REJECTED。
- new_pending 单列本轮新增待处理编号。遇到退避、限流、预算耗尽或失败时，即使有上次状态也要看本轮结果。有效缓存不会产生新请求，最近有效响应时间使用 UTC。
- 旧轮询未保存明细时返回 `available=false`，不能参与对账。首次升级后请保留一轮完整记录作为基线。

### 无网络时的七阶段演练

运行 `python -X utf8 replay.py`（当前源码在 Linux 与 Windows 下亦可执行 `./oh-intel replay` 或 `.\oh-intel replay`；另均提供 `demo` 子命令生成离线路由与卡片演示页，写锁冲突返回退出码 75），加 `--json` 输出结构化报告。脚本在临时 SQLite 中按模拟时钟依次验证建库、防重复初始化、两渠道静默基线与增量、重复同步、分支迁移、来源降级和补采、复核失效以及在线备份恢复。终端按 7 阶段汇报，模拟发送器只记录测试事件，不读取群凭据，不更新实际实例。演练结果不能作为真实送达或连续运行证明。

Linux 运行 `./oh-intel status`、`history 编号`、`reviews --stale-only`、`template 编号` 和 `backup 新路径` 可与 watch 并行。`./oh-intel review 文件` 需要写锁，冲突返回 75。模板参数与防覆盖示例见[数据字典](database.md)，systemd 和可选 Docker 看板见 [Linux 手册](../../LINUX.md)。

### 可查证的接口

- `GET /api/status` 返回累计记录数、当前证据数、最近 12 次写库及最近 12 轮采集。另有 `latest_full` 和 `upstream`，分别保留最近全量轮次与上次补查时间和计数。没有对应记录时为 null。未建库时返回 `available=false`。
- `GET /api/history?id=CVE-2026-159356` 按编号返回最近 25 次变化和简短复核结论。只读，不返回作者、原始附件或凭据。
- 直接打开 output/index.html 只使用导出文件。本机服务绑定 127.0.0.1。使用 SSH 隧道访问时保持回环绑定。静态文件视图不能证明后台的运行状态。

### 按来源排查最近轮询（v2.3 发布后的源码）

```bash
./oh-intel sources --key notices --limit 12
./oh-intel sources --key nvd --limit 24
python -X utf8 operations.py sources --limit 12
```

`--limit` 按最近的联网轮次计，范围 1 至 100，默认 12。`--key` 可选，标识取自来源同步表。选择单个来源仍保留未记录该来源的轮次，便于发现采集缺口。`GET /api/sources` 只返回最近 12 轮的汇总与已登记来源的计数和时间，不返回错误 URL、警告原文或私密复核材料。

| 观测 | 含义 |
|---|---|
| `ok` | 整轮无已记录的警告、失败和延后，快流可能只检查了部分来源 |
| `degraded` | 轮次有警告、来源失败或延后。需结合各来源计数查看 |
| `failed` | 采集过程因异常中断，可能只有部分来源记录。旧版本缺少明确中断标志的异常仍按原记录解释 |
| `sources` 中无相应标识或计数为 `null` | 该轮未记录此来源，或该项没有可靠数值。不能据此判断有无漏洞 |

`health` 的 `collection_7d` 按实际轮次统计，`clean_runs`、`warning_runs` 和 `failed_runs` 的和等于 `observed_runs`。兼容字段 `degraded_runs` 包括警告和中断两类。`last_clean_utc` 是窗口内最近一次没有已知警告的轮次结束时间。七天是查询窗口，空窗、短测和无变化快流都不能证明已经连续稳定运行七天。

### 排查写库与页面不同步（v2.3 发布后的源码）

按以下顺序判断看板是否可以用于汇报。v2.3 正式附件只支持第一条命令。

```bash
./oh-intel check-dashboard
./oh-intel check-dashboard --consistent --wait 30
./oh-intel verify --consistent
```

第一条检查首页和历史库是否可读，供 Docker 健康检查使用。第二条还核对最新写库批次、记录数、页面内嵌数据、`summary.json` 与最近轮询，最多等待 30 秒重试。第三条在 `verify` 导出与分片/SBOM 无残留核验后，直接核对本机数据库与发布标记是否对齐。未对齐时返回非零。Windows 源码使用 `python -X utf8 dashboard.py --check --consistent --wait 30`。成功只说明各视图对应同一批数据，仍需查看来源警告。

| `/api/status` 的 `publication.state` | 如何处理 |
|---|---|
| `aligned` | 历史初始化或联网导出已完成。无变化的快流沿用原写库批次，轮询序号单独前进 |
| `updating` | 正在写入或写入中断。等待本轮结束，若采集进程异常退出则重启采集，下次快流会重新构建 |
| `failed` 或 `mismatch` | 最近轮询失败或各文件与数据库不同步。检查采集日志，在下一次完整采集结束后重查 |
| `unverified` | 缺少发布标记。升级旧实例后，首次完整采集会建立新标记 |
| `offline` | 离线复算只更新文件，未形成新写库批次。用 `verify.py` 验证导出，严格批次检查不通过属于预期行为 |

已有浏览器页面会提示更新，可手动刷新以保留对当前查询的控制。HTTP 视图读取 JSON 时校验分片摘要，直接打开文件时核对随 JS 一起生成的摘要标识，遇到其他批次的分片会拒绝显示。静态文件须整套复制，勿在采集中途单独拷贝。`verify.py` 会逐片核对两种格式。

## 备份、恢复和迁移预案

1. 在更新前执行 `python -X utf8 operations.py backup /private/backups/oh-before.db`。命令调用 SQLite 在线备份并验证完整性，目标路径必须是新文件。数据库包含复核信息，备份目录只允许授权人员访问。
2. 完整迁移时暂停写入，另行保存同一时点的 cache、state、output 与源码版本、依赖锁和运行环境。用 SQLite 备份替代直接复制使用中的数据库文件，恢复时禁止混用旧 WAL/SHM。投递凭据单独保管。先在独立目录恢复，禁止覆盖原实例。
3. 核对 `operations.py status`、`verify.py`、公告月数、检查点、版本记录、未决任务和投递基线。先关闭所有外发，复跑一次快流，再决定是否切换。切换失败时停新实例，恢复旧实例与其匹配的检查点，避免两个写入端并行。
4. 服务部署使用 [Linux 手册](../../LINUX.md) 中的低权限账号和 systemd 模板。[正式版验证](../../verification/v23/release.md)和[后续源码验证](../../verification/continuity/README.md)分别记录测试范围。迁移前仍需在目标服务器检查服务账号、存储、网络和恢复方案。

## 后续观测

功能确认后再决定是否做一周测试。目前不启动常驻采集。获准后可按 15 分钟间隔运行，按日保存 health 输出、轮次开始和结束时间、源失败与延后、进程退出、CPU、RSS、缓存和数据库尺寸。重启前后核对最近入库版本及轮询检查点。在线率和缺口应从实际观测时长和计划间隔计算，不能用模拟时间替代。存储预算根据逐日增长和备份保留期再估算。

协作前核对 [贡献指南](../../CONTRIBUTING.md) 和 main 的必需状态检查。协作者提交须通过最新 CI、取得独立批准并解决讨论。所有者豁免按明确授权使用。协作者邀请、生产迁移和真实收件验收分别安排。
