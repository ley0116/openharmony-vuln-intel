# OpenHarmony 漏洞情报使用说明 · v2.1

[下载含看板的 v2.1 发布包](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) · [系统设计与演进验收](系统设计与演进验收报告.md) · [预警卡片演示](演示/预警卡片.html) · [首轮调研](调研与首轮验证报告.md) · [增量对照](增量核验.md)

这个项目面向负责跟踪 OpenHarmony 社区公开安全动态的同学和维护人员。它把官方公告、公开邮件、CVE 状态、上游漏洞记录与分支组件版本整理到一起。所有“初筛”结果都需要再核对补丁和实际构建情况。课题本阶段到版本筛选与消息通知为止。

**Linux 服务器部署**　请先看 [Linux 安装与运行手册](LINUX.md) 和 [Debian 12 验收记录](verification/linux/README.md)。Linux 发布包内含离线依赖和 2026-12-29 公开快照，解压后可运行 `./oh-intel init`、`./oh-intel test`、`./oh-intel offline` 和 `./oh-intel verify`。从 Git 克隆时按手册第 5 节建立在线基线。

## 1　先看结果

**查看已有结果**　从 [v2.1 发布页](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) 下载附件 `OpenHarmony.zip`。Git 克隆和 GitHub 自动生成的 Source code 压缩包均不含 `cache`、`output` 和 `snapshot`。

解压完整发布包，直接用浏览器打开 `output/index.html`。本地搜索、筛选和详情无需 Python 或联网。保留 `output/data` 下的 JSON 和 JS 分片。表格下载依赖同级文件，外部来源链接需要联网。浏览器限制本地脚本时，双击 `启动看板.cmd` 后访问 [本机看板](http://127.0.0.1:8765/)。

1. 选择“最新一期”，查看官方公告的自身和第三方记录。点一行可看公告、CVE 状态和修复链接。
2. 选择“RESERVED”或“无 CVE 公告”，查看只依靠公开 CVE 详情可能遗漏的记录。
3. 点“重置”，再搜 `CVE-2026-90781`，对照“官方列明的维护分支”和“上游命中分支”。搜 `CVE-2026-160841` 可复核次日增量样例。
4. 点“组件版本”，选维护分支并搜 `third_party_libcoap`，点击条目核实版本文件。展开“数据覆盖与统计口径”下载对应分支的 CycloneDX 清单。
5. 点“上游初筛”，切换“排除 Chromium 宽泛候选”，再按优先级与维护阶段筛选。该开关只影响显示。点“社区动态”并搜索 `OH-PR-chromium_third_party-1221`，可核对中文标题与 CVE 的关联。展开“推送时延与数据源状态”查看平台统计。

默认打开“维护分支公告”。选择分类后，搜索只在该分类中进行。点击已选分类或“重置”可查全部。Linux 单独列出，汇报时不应把内核初筛条数当作产品未修复漏洞总数。

## 2　更新、离线复算与持续采集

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

## 3　飞书和 QQ

默认仅生成[消息预览](output/preview.txt)与[本轮变化](output/changes.txt)。只有显式提供 `--send` 和相应环境变量后才会启用外发。首次启用每个渠道只建立该渠道的基线，防止把多年历史消息集中发进群里。后续运行才向已选渠道推送新增或变化的记录。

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

## 4　如何查证每条情报

| 文件 | 用途 |
|---|---|
| [数据摘要](output/summary.json) · [分支生命周期](output/lifecycle.csv) | 核查时间、数据快照、分支发布依据、当期安全补丁标签和异常 |
| [官方公告原始行](output/advisories.csv) · [邮件归档](output/mail.csv) | 留存跨月记录、原始版本、SA、公告地址和修复链接 |
| [CVE 状态表](output/cve_status.csv) · [预留编号](output/reserved.csv) | 仅针对公告中出现的 CVE，核查编号状态与来源 |
| [分支组件清单](output/inventory.csv) · [未映射声明](output/unmapped.csv) · [公告与清单差异](output/manifest_gaps.csv) | 核对仓库、路径、引用、组件、声明版本和覆盖缺口 |
| [维护分支公告](output/maintained.csv) · [普通上游初筛](output/upstream.csv) · [内核初筛](output/kernel.csv) | 三张表按编号互斥，共同构成[初筛清单](output/shortlist.csv) |
| [规则明细](output/evidence.csv) | 按编号、分支、仓库、证据来源核查每条规则。保留命中、区间外与待复核结果 |
| [全源去重表](output/all.csv) · [结构化记录](output/records.json) | 检索全部已归类记录，包括历史、已拒绝和待复核。仅有区间外证据的编号只保留在规则明细中 |
| [映射覆盖](output/coverage.csv) · [子目录](output/embedded.csv) | 逐项区分候选名称、实际获得的规则、版本命中和目录分页状态 |
| [双语核验](output/bilingual.csv) · [邮件月份](output/mail_months.csv) | 分开列明空月份、读取异常与编号差异 |
| [社区动态](output/community.csv) · [外部依据](output/external.csv) | 公开编号、状态、PR 目标、标题与来源链接 |
| [最后轮询](output/last_poll.json) · [投递明细](output/delivery.csv) | 最后一次在线检查及最近 5,000 条平台响应明细。空表表示没有投递明细 |

CSV 使用带 BOM 的 UTF-8。`output/sbom` 下每条维护分支有一份 CycloneDX 1.6 JSON，覆盖本轮从源代码仓库提取的声明。实际设备、预编译组件、静态链接库或厂商定制内容需要产品侧物料清单确认。

## 5　数据刷新与排查

- `cache` 放公开资料和索引。`state/monitor.sqlite3` 使用 WAL 模式，存储情报、规则、资产快照、来源运行日志、摘要队列和渠道检查点。`state/history` 保存有变化的本地轮次。发布包不包含本机状态。备份 SQLite 时要包含未合并的 WAL，推荐停止采集后使用 SQLite 备份接口。
- 每轮重新检查官方索引和最近三期公告。CVE List 按已发布的小时增量更新，跨日先补上前一日最终增量。OSV 批量查询只提交公开组件的包名、标签、版本或提交标识。NVD 采用 FKIE 年度镜像，公开源和缓存时效详见调研报告第七节。
- 在线单轮退出码 0 表示本轮没有主流程警告。可选来源仍可能失效，核对 `optional_unavailable`、`sources`、`warnings` 和 `last_poll.json`。`deferred` 是冷却期延后请求，`failed` 是实际失败。公告解析异常或分支清单为空时停止本次生成。主来源降级时暂缓已提醒条目的普通变化，保留新增和明确拒绝。
- GitCode 社区动态按仓库分别读取 Issue 和 PR。首次采集从各自最近 90 条中筛选，升级旧检查点时补读近期页面。后续按更新时间增量读取，每轮每类最多 3 页，未读完时保留原时间边界，下一次轮到该仓库时续读。该表不保证覆盖全部历史。
- GitCode 走进程内直连。可通过环境变量 `OH_GITCODE_TOKEN` 和 `GITHUB_TOKEN` 为相应 API 提供最小只读权限。令牌只发给对应 HTTPS API 主机。本项目不需要私有仓库访问权。`public_references.json` 保存显式列入核对的公开参考链接，日常轮询也读取独立的公开编号和社区安全标记。
- 如果已经有**对应的公开源码检出**，在停止采集后运行 `python -X utf8 local_inventory.py OpenHarmony-6.1-LTS "D:\src\oh61"`，再运行 `python -X utf8 monitor.py --offline`。参数目录应包含 manifest 的各项目相对路径。该命令遍历所有深度的 `README.OpenSource`，略过链接与版本控制目录。导入结果保存在 `state/manifests`，重新导入会替换该分支记录。需自行核实本地分支和检出时间。额外声明不会自动把父仓库的规则套给子组件，也不会自动提交 OSV。
- 随附的 CVE List 关注索引足够日常使用。若无基线、已调整 `products.txt` 或积压较久，可在线执行 `python -X utf8 cvelist.py --bootstrap` 再执行 `python -X utf8 monitor.py`。重建需下载当日约 700 MB 的压缩包，另需解压空间和时间。项目不执行下载包内的代码。
- 接入新组件时先确认厂商与产品身份。在 `products.txt` 补充精确厂商和产品对，或在 `supplement.py` 补充 OSV 生态映射。特殊的版本排序只应接入已经核实的组件和系列。若上游规则复杂或元数据有冲突，应保留待复核理由。

压缩包包含离线复算所需的缓存 JSON 和两期核验资料，省去了 CVE List 原始大包和 NVD 年度压缩原件。若线上数据更新，程序会按需重新下载受影响的年度包。用户已有的第三方依赖不会随项目打包。

## 6　无人值守与旁路接入

选择一种采集方式。同一数据目录同时只允许一个采集写入者。看板可单独启动。安装和设为开机启动是两个独立步骤，按实际环境选择。

| 方式 | 使用方法 |
|---|---|
| Windows | PowerShell 中先用 `.\deploy\注册采集任务.ps1 -WhatIf` 查看计划，再执行 `.\deploy\注册采集任务.ps1` 注册当前用户下次登录任务。使用 `-Remove` 停止并移除。可选 `-Send feishu,qq` 要求登录任务的环境中有对应凭据，终端临时变量不会自动继承至下次登录 |
| Linux | 在新部署上执行 `sudo bash deploy/install-linux.sh`，创建专用账号及独立的采集和看板服务。按 [Linux 手册](LINUX.md) 初始化数据、核验并启用。看板只绑定回环地址，服务默认不外发 |
| Docker Compose | `docker compose up -d --build collector` 启动本地采集，挂载宿主机数据目录。用 `docker compose down` 停止。未设定任何外发参数。可按部署策略固定已审查的镜像摘要 |
| watchvuln | 将至少 24 位安全随机字母数字串放入 `OH_INGEST_KEY`，再运行 `docker compose --profile bridge up -d --build collector bridge watchvuln`。桥接端只连接内部网络。AVD 只走此类输入，不直接访问校验页。旁路自身数据源的可用性需单独核查 |
| NapCatQQ | 已有 OneBot 网关时直接按第 3 节接入。旧 NapCat Docker 仓库在本轮核验时返回 404，模板使用本机镜像且禁止自动拉取。可将 `OH_NAPCAT_IMAGE` 设为已核验的兼容镜像名，核对卷路径后运行 `docker compose --profile qq up -d napcat`。仅映射宿主机回环 6099 和 3000。经授权登录后设置管理密码，启用带访问令牌的 OneBot HTTP，再由宿主机上的 Python 采集器连接 |

已有 [watchvuln](https://github.com/zema1/watchvuln) 时，也可用 `python -X utf8 advisory_feeds.py` 启动本机回环接收端。向 `http://127.0.0.1:8787/watch/<OH_INGEST_KEY>` 提交[上游消息格式](https://github.com/zema1/watchvuln/blob/main/examples/webhook/README.md)，或将对应 JSON 单条或数组放在 `inbox`。只保存通知所需字段，密钥不可写入链接截图或发布包。`--container` 仅供隔离网络下的桥接容器使用。另见 [NapCatQQ 项目主页](https://github.com/NapNeko/NapCatQQ)。

## 7　验收与代码入口

```powershell
python -X utf8 -m unittest -v
python -X utf8 verify.py
python -X utf8 audit_rules.py
python -X utf8 audit_chromium.py
python -X utf8 demo.py
python -X utf8 replay.py
```

单元测试使用临时数据库、本机回环 HTTP 和模拟接口。`verify.py` 核对去重、分组、CVE 状态、组件清单、分支匹配、规则明细和全部看板分片。`audit_rules.py` 复核初始 164 个编号。另见[测试日志](verification/evolution-tests.txt)、[跨文件一致性](verification/evolution-integrity.txt)、[清单规范校验](verification/evolution-sbom.txt)及[桌面和手机宽度检查](verification/evolution-ui.txt)。

`monitor.py` 负责主流程，`scheduler.py` 负责轮询、输入变化与单写锁。`collect.py`、`assets.py`、`chromium_inventory.py` 处理资产。`feeds.py`、`cvelist.py`、`supplement.py`、`bulletins.py`、`gitcode_watch.py`、`advisory_feeds.py` 负责采集。`versions.py` 和 `screen.py` 负责初筛。`storage.py`、`routing.py` 与 `notify.py` 负责记账和通知。`sbom.py` 输出清单，`dashboard.html` 是模板，使用时打开 [output/index.html](output/index.html)。

课堂演示优先运行 `demo.py` 查看新版路由。`replay.py` 另行保留首轮与次日差异的四轮历史回放。两者都不访问群机器人。编辑 Markdown 后，可选执行 `python -m pip install Markdown` 和 `python -X utf8 docs/build.py` 重建四份阅读页面。

GitHub v2.1 附件 `OpenHarmony.zip` 的 SHA-256 为 `11eb1ba24633e1716cee140b8183febce5bc0c2d366990317d54e26684e807f5`。在下载目录运行 `Get-FileHash -Algorithm SHA256 -LiteralPath .\OpenHarmony.zip` 对照。仓库中的 `OpenHarmony漏洞情报_可复现版.zip.sha256` 列出了另一个文件名和摘要，仅适用于其对应的压缩包。

公开数据受各来源的许可及使用条款约束。This product uses data from the NVD API but is not endorsed or certified by the NVD.
