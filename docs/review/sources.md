# 公开来源、更新方式和分支核验

本表保留 2026-12-31 较早的联网实测数据，发布工作组一行另列候选版直连结果。时间为北京时间。取原始缓存成功时间或来源内较新的单项时间，不能据此断言整个来源全部同步。时间缺失就保留未知，不拿报表生成时间替代。各来源均由本仓库 Python 代码直接解析公开接口或已发布的索引，外部工具只在下文注明的范围内复用。

## 如何判断当月安全公告是否缺失

[社区披露说明](https://gitcode.com/openharmony/security/blob/master/zh/security-process/security-disclosure.md)给出通常的发布节奏。平台按采集机本地日期，在每月首个周二开始提醒复查。这个日期是保守的检查点，可能早于社区实际发布日。每轮仍读取[中文索引](https://gitcode.com/openharmony/security/blob/master/zh/security-disclosure/README.md)，提前发布也会采集。

本轮从 GitCode 取得的中文索引若止于上月，程序会按既有文件结构再检查一次当月公开正文。只查询当月一个路径，不推测其他未列月份。`probe` 记录此次请求的结果。`absent` 表示该路径返回 404，`found` 表示标题月份、补丁表和公告行均已核对，`failed` 表示请求异常或内容无效，未请求时留空。网络错误、限流、异常页面和错月正文均不能作为正常等待的证据。离线模式不发起请求。

联网导出的 `summary.json` 中，`bulletin_window` 保存目标月份、参考复查日和判断状态。看板在首页显示等待或异常原因。离线复算不判断当前发布进度。

| 状态 | 判据与处理 |
| --- | --- |
| `available` | 已取得当月正文。仍需检查是否沿用缓存及其他来源告警。 |
| `direct` | 主索引尚未列出本月，但官方仓库已返回可解析的当月正文。提前计入已读月份，在数据质量页单列，不改写官方索引。 |
| `waiting` | 本轮新取得 GitCode 主索引，索引月份与已读正文一致，最新为上月，当月路径返回 404，尚未到复查日。显示提示，不单独触发降级。 |
| `missing` | 已到复查日，主索引仍止于上月。保留缺月告警。 |
| `unread` | 索引列出当月但没有读到正文。检查公告 URL 与请求记录。 |
| `unverified` | 主索引未刷新、使用镜像、索引和正文不符或月份异常。核对源站、缓存与上次成功采集。 |

若上一轮仅因当月公告缺失而降级，快速轮询重新取得有效公告后即可解除该告警。若还存在未复查的慢来源异常，仍需完整采集。旧版检查点没有记录原因时，先执行一次完整采集。

`bulletin_months` 保存实际读到的月份，系统用上次导出和独立校验的月份基线检查历史连续性。升级旧实例时，首次可从与旧统计相符的 `bulletin_index.csv` 恢复已知月份。新公告不能抵消旧月份丢失。快速轮询也会下载索引新补录、缓存中不存在的历史正文。若历史月份仍然缺失，先检查网络和旧缓存，恢复后再重新采集。不要通过删除基线消除告警。

`CVE-upstream` 的 `budget_wait` 是每轮最多查询 12 个公开编号所产生的等待量。它与月报发布时间相互独立。请结合 `pending`、`failed`、`limited` 与 `backoff` 判断是否还要补查。详见[当月公告与编号补采实测](../../verification/continuity/bulletin.md)。

## 如何读来源表

`summary.json` 的 `source_catalog` 与 `output/source_status.csv` 对照本次导出的原始入口、采集方式、缓存有效期和覆盖窗口。索引、年度包、目录、正文和批量查询按资源计数，不能当作漏洞数。旧快照中没有时间证据时留空。无变化的快流不会重新导出这张表。

在 v2.3 发布后的源码中，来源有请求失败或延后优先显示“有延后或异常”。其余来源按实际观测分为“正常”“仅缓存”“无数据”和“未观测”。“无数据”表示有缺失或空结果的记录。“未观测”表示本轮没有可归类的计数。两者在 v2.3 附件中可能都标为“未启用”。最近单项成功时间可以来自旧缓存，需结合本轮成功数判断是否联网刷新。上游编号补查独立展示已确认、无公开记录和待补查数量。

在本机服务的“数据质量”中展开“按来源查看最近 12 轮联网记录”，可选择某一来源，对照快流和全量轮次。直接打开静态文件只能查看导出时的统计。详见[轮询查询与状态口径](operations.md)。

[v2.3 正式版实测](../../verification/v23/release.md)和[当前源码记录](../../verification/continuity/README.md)另列。下面的取样窗口与当前运行状态可能不同。

## 来源对照

| 入口与采集程序 | 范围和刷新策略 | 最近可证时间及局限 |
|---|---|---|
| [中文安全公告索引](https://gitcode.com/openharmony/security/blob/master/zh/security-disclosure/README.md) · collect、screen | 每轮查索引，快流刷近两期，完整轮刷近三期，较早正文缓存 7 天。索引回退时保留较新缓存 | 最新公告抓取 10:02:35。59 期，2021-03 至 2026-12。原始 2,218 行，唯一编号 2,143 个。公告条目是官方披露 |
| [英文公告](https://gitcode.com/openharmony/security/blob/master/en/security-disclosure/README.md) · bulletins | 对照中英文 CVE 集合。索引及近期缓存 15 分钟，较早正文缓存 7 天 | 10:02:48。59 期编号集合一致，未验证每个描述和版本完全相同 |
| [发行说明](https://gitcode.com/openharmony/docs/blob/master/zh-cn/release-notes/Readme.md)、[生命周期](https://gitcode.com/openharmony/release-management/blob/master/OpenHarmony生命周期发布公告.md)及[安全流程](https://gitcode.com/openharmony/security/blob/master/zh/security-process/README.md) · collect、governance | 完整轮检查，缓存 24 小时。识别发行说明中的 Release 和 LTS 日期以及策略表中的认证截止 | 09:49:30 至 09:49:31。发布说明匹配 40 个条目，不等同于在维护的分支数 |
| [Release SIG 目录](https://gitcode.com/openharmony/release-management) · governance | GitCode 目录和正文优先，分别回退到 GitHub 目录和正文。缓存 6 小时，每次最多读取 48 份。双源均不可用时保留已有原文并告警 | 10:02 的旧镜像取得 7 份。候选版本次独立直连取得 9/9 份。路线图与生命周期、发布索引、安全流程按 24 小时刷新，参与 publications 原文存档 |
| [组件清单](https://gitcode.com/openharmony/manifest)及各仓 README.OpenSource、内核 Makefile · collect、assets | 按维护分支取源码声明，完整轮更新，快流复用。嵌套仓库与提交信息取样补充 | manifest 缓存 09:49:38。748 条声明、197 个不同仓库、92 个有可用规则。未映射或版本证据不全不能推出安全 |
| [CVE Services](https://cveawg.mitre.org/api/)及[CVE List](https://github.com/CVEProject/cvelistV5/releases) · supplement、cvelist | 随包索引加增量，快流检查标签。公告编号按状态缓存 1 小时或 48 小时。上游补查在全量和增量轮次均可推进，每轮最多 12 个，缓存 48 小时，失败退避 12 小时 | Services 缓存 10:00:19，CVE List 索引 09:55:53。公告中 2,121 个 CVE 对应 2,022 个 PUBLISHED、70 个 RESERVED、29 个 REJECTED。全库拒绝类另含外部线索 |
| [NVD](https://nvd.nist.gov/)及[年度镜像](https://github.com/fkie-cad/nvd-json-data-feeds/releases) · feeds | 完整轮校验发布元数据、年份与摘要，按产品映射和关注编号保留精简索引 | 09:57:03 获取发布信息。2015 至 2026 共 12 个年度索引。镜像只传递 NVD 数据，不能作为第二个独立评级机构 |
| [OSV](https://osv.dev/)及[curl](https://curl.se/docs/vuln.json) · supplement | 组件生态及标签查询、精确版本规则。OSV 批量查询及 curl 缓存 1 小时，OSV 详情 1 天 | OSV 最近缓存 09:56:55，共 411 个查询条件。curl 最近单项时间可查本机 cache/curl.json，不按 OSV 时间推定 |
| [安全邮件归档](https://lists.openatom.io/hyperkitty/list/security@openharmony.io/) · bulletins | RSS、线程接口、月页和邮件正文相互补充。近期 15 分钟，旧页和正文 7 天 | 09:55:10 归档缓存。2022-05 起查 56 个月，48 个有线程、8 个明确空页，共 52 个邮件条目。空页不能证明没有通过其他渠道发信 |
| [GitCode 项目](https://gitcode.com/openharmony) · gitcode_watch | 公开 Issue、PR 标题和明确链接，仓库轮转、分页和补查，快流与完整轮预算不同 | 历史集合 61 条。本轮有延后，无法给出全部仓库最近同步成功时间。PR 关联不表示修复合入，更不代表已进入设备 |
| [GHSA](https://github.com/advisories)、[Chrome Releases](https://chromereleases.googleblog.com/)及[OSCS](https://www.oscs1024.com/) · advisory_feeds | 公开通告近期窗口，按已有编号、项目名称或别名关联。非全量历史镜像 | GHSA 列表和 Chrome 缓存 09:55:13 至 09:55:14。关联 GHSA 33 条、Chrome 305 条。未取得单项时间的入口按未知处理 |

入口在导出文件 bulletin_index.csv、source_status.csv、ratings.csv、cve_status.csv、mail_months.csv 和对应记录详情中可追溯。每次完整轮次与增量重算产生 builds 记录。无变化轮次查看 source_runs。请求、失败、延后均按调用计数，同一地址可多次计入。

## 5.1.0 的核对结果

| 事件 | 时间 | 证据和判断 |
|---|---|---|
| 发布 | 2025-04-30 | [发布说明索引](https://gitcode.com/openharmony/docs/blob/master/zh-cn/release-notes/Readme.md)和 [Release 路线图](https://gitcode.com/openharmony/release-management/blob/master/OpenHarmony-RoadMap.md)相符。默认以发布日期作为维护起点 |
| 主动维护结束边界 | 2026-04-30 | [默认策略](https://github.com/openharmony/release-management/blob/master/OpenHarmony生命周期发布公告.md)按发布日加 12 个自然月。政策默认值，未取得这一天的单独停维公告 |
| 署名专项停维 | 2026-11-24 | [5.1 和 6.0 联合公告](https://gitcode.com/openharmony/release-management/blob/master/OpenHarmony%205.1%266.0-Release分支停止维护公告.md)说明从即日起停止维护，取 Release SIG 署名日。5.1 对应 5.1.0-Release 是平台的版本名映射，不外推至其他补丁分支 |
| 后续补丁表 | 2026-12-01 | [12 月安全公告](https://gitcode.com/openharmony/security/blob/master/zh/security-disclosure/2026/2026-12.md)末表列出 5.1.0.x 和[参考补丁标签](https://gitcode.com/openharmony/startup_init/pull/5153)。公告正文明确停维的对象是 5.0.3 |
| 认证截止 | 2026-12-30 | 生命周期表的 5.1 Release 行。保留此日期用于认证信息核对，不触发停止维护 |
| 默认维护结束边界 | 2027-04-30 | 按发布日加 24 个自然月推算，仅用于比较。已生效的明确通知优先 |

**同一补丁表，两组输入。** v2.2 与 v2.3 附件共用的 2026 年 12 月 29 日快照没有上述通知，离线复算保留 4 条跟踪分支。12 月 31 日用 GitCode 的 9 份专项通知和 4 份政策原文复核该补丁表，平台将 5.1.0-Release 和 6.0-Release 标记为已停维，主动维护的 7.0-Release、6.1-LTS 两条仍计入。此处仅交叉核验生命周期，没有用新材料改写历史快照。12 月补丁表保留旧系列标签，需与社区确认其范围。

6.0 的发行说明写 2025-09-06，生命周期规划表标注 2025-09-07。当前以发行说明为推算起点，保留两份原文供核对。这一日差异不改变此次阶段判断。

可交叉核对 [5.0 系列专项通知](https://gitcode.com/openharmony/release-management/blob/master/OpenHarmony%205.0.%2A-Release分支停止维护公告.md)。其署名日和生效日不同。对 6.1 的 Release 与 [LTS 公告](https://gitcode.com/org/openharmony/discussions/14)分别记录，当前补丁表只把 6.1-LTS 计入。[6.1-Release 停维通知](https://gitcode.com/openharmony/release-management/blob/master/OpenHarmony%206.1-Release分支停止维护公告.md)于 2026-11-03 署名生效，不适用于 6.1-LTS。

尚需向社区确认，安全公告表中列明的版本是本期维护范围还是完整受影响版本集合？若分支政策经过调整，能否提供 Release SIG 或 PMC 决议与公开通知的固定索引？以上待确认问题尚未向外发送。

## 评级冲突与工具选择

[OpenHarmony 安全处理流程](https://gitcode.com/openharmony/security/blob/master/zh/security-process/README.md)说明了严重程度的评估方式。平台保留公告表头、原始等级和分数。最近一期公告无可用评级时依次采用 CVE List 的 CNA 评分、NVD 收录的评分、OSV、已关联的 GHSA 和 curl 官方等级。只有向量或定性等级时不反推标量。OSV 等级 HIGH 映射高危，MODERATE 和 MEDIUM 映射中危。CVE List 与 NVD 各自依次选 3.1、3.0、4.0 中的首条支持值，其他支持值仍进入 ratings.csv。精简旧索引只有分值时保留版本未知。NVD 收录的数据也可能由 CNA 提供。未核实的会议缩写不归入任何评级来源。

数值映射参考 [FIRST CVSS 3.1](https://www.first.org/cvss/v3.1/specification-document)。致命 9.0 至 10.0，高危 7.0 至 8.9，中危 4.0 至 6.9，低危 0.1 至 3.9。0 分在平台现有展示中随未评级处理，原始 0 分仍保留。两个有效分值不同或标准化等级不同就标注差异，含跨版本或跨期差异，不直接判定数据错误。不从描述重新计算 CVSS。

| 工具 | 可借鉴内容 | 与本系统的关系 |
|---|---|---|
| [openEuler CVE Manager](https://gitcode.com/openeuler/cve-manager/tree/master/cve-vulner-manager) | 包仓关联、社区跟踪、状态流转 | 独立调研对象，未使用其数据库或机器人。可在后续对接状态字段，不能据此推断 OpenHarmony 官方使用相同系统 |
| [Dependency-Track](https://docs.dependencytrack.org/) | CycloneDX 管理与组合分析 | 可后续试导入各分支清单。需核对标识、构建范围和去重方式，本次未接入 |
| [DefectDojo](https://docs.defectdojo.com/triage_findings/finding_deduplication/) | 去重与复核流程 | 借鉴显式去重依据和重复导入审计，本次未部署 |
| [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) | BOM 元数据和组件标识 | 本平台自行导出。记录生成时间、来源、未映射数和缺版本数，未从源码声明推测实际构建依赖关系 |
