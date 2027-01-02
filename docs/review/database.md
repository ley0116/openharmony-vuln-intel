# 证据库和字段字典

SQLite 位于 `state/monitor.sqlite3`。由 [storage.py](../../storage.py) 管理现有表，[ledger.py](../../ledger.py) 在建库或正式写库时补建历史表和索引。旧库升级前先备份。旧记录缺少的历史来源无法事后恢复，历史版本从新表首次写入时计起。既有列没有删除。

## 13 张核心数据表

| 表与粒度 | 字段含义及数据用途 |
|---|---|
| vulnerabilities · 每个编号一行 | id 为规范编号。category、priority 为最近分类和分流结果。published_at 是可确认的公开时间。first_seen_at、screened_at、last_seen_at、notified_at 是首次观察、分类或优先级变化、最后观察、通知时间。fingerprint、record 保存最近序列化结果。累计编号数可大于当期集合 |
| inventory_snapshots · 每份清单 | digest 去重，fetched_at 为该内容首次记录时间，declarations 为声明数，snapshot 保存完整 JSON。组件声明含 branch、repo、name、version、normalized、source、manifest、ref、path、fetched、origin 和 mapping_note。不同分支同名仓分别计数 |
| evidence · 当前规则证据 | id、branch、repo、component、version、baseline 定位对象。method、result、rule、url 记录来源、结果和依据。affected_files、affected_functions、modules、platforms 是上游披露范围提示。本表每次整体替换，历史修订只保留情报中的证据摘要 |
| builds · 每次入库 | seq 单调增加，finished 使用 UTC，mode 区分 seed、full、fast。total 为当期编号数，coverage 保存覆盖窗口，source_state 保存 references、sources、source_catalog 及告警，branches 保存生命周期，delta 保存增加、变化、未见及分支变化。v2.3 发布后源码还在 delta 中记录 batch 和 inventory_digest，标识写库批次及实际使用的清单 |
| revisions · 编号与写库轮次 | (id, build) 组成主键。digest 基于键排序 JSON，payload 保存当时情报。只有内容变化才追加。当前轮次未见的编号以空 payload 标识，后续再次出现可追溯。不能将字段变化次数当成新漏洞数 |
| publications · 原文与结构化公告 | (kind, ref, digest) 为唯一键。content 保存公开月报、发布索引、路线图、生命周期策略和专项通知或结构化公告。observed 为获取时间或条目月份，build 为首次保存的轮次。相同内容不重复存储 |
| assessments · 人工复核事件 | seq、id、branch、repo、version、decision、author、recorded、basis、revision。绑定复核时的情报修订，按编号、分支和仓库取最后一条。输入修订变化时提示重新复核。仅输出简短结论，作者和详细依据不进入看板 |
| source_runs · 每轮每来源 | seq、started_at、finished_at、mode、source、status、details。每轮在一个事务内写入来源记录，最后写入 overall。按相邻 overall 序号划分轮次并核对起止时间和模式，同一时间戳的不同轮次不会混算。失败和延后在来源维度分开统计 |
| channels、routing、open_alerts、digest_queue | 渠道初始基线、分流指纹、已确认即时预警和待汇总编号。不能按“重复字段”清除，清除会破坏去重或后续更正 |
| delivery_logs · 投递明细 | channel、batch、event_id、kind、requested_at、notified_at、outcome、detail 及三种时延。一个批次可以含多个编号。接口成功和群成员确认分开验收，本次未接入真实渠道 |

数据库的内层时间戳以列类型或 JSON 字段为准。历史表时间为 ISO 8601，旧表的 REAL 时间为 Unix 秒。使用时先统一时区。不要把采集时间当作公告发布日期。

## 单条情报字段

| 字段 | 依据与解释 |
|---|---|
| id、aliases、months、versions、links | 规范标识、别名、涉及的全部公告月、原文版本和引用。无编号公告使用 SA 或本地标识 |
| branches、possible、matched_repos | 公告受影响版本与本期跟踪分支交集、上游规则命中的分支、命中仓库。分支与仓库的精确组合应回查 evidence，不能做笛卡尔积 |
| active_branches、passive_branches、unknown_branches | possible 减去公告列明的分支后按阶段分组。阶段推算来自独立生命周期表 |
| status、nvd、kind、group、section | CVE 状态、数据库状态、来源类别、互斥主类、看板展示分组。Chromium 专项从上游初筛中拆出 |
| level、score、score_source、cvss、ratings、rating_conflict | 展示等级、分数、机构入口、标准版本、原始值列表及差异标记。ratings 还保留 publisher、vector、raw_level、url、selected 等字段，旧缓存无此信息时保持未知 |
| hints、assessments | 文件、函数、模块提示每类最多 8 项。复核为分支、仓库、版本、公开状态、时间拼成的脱敏列表，仅在导出时附加，不进入 revisions 的指纹 |
| version_hits、ranges、uncertain、question | 命中摘要、规则、最多八条可疑规则示例和当前首要疑点。完整当前证据查 evidence.csv |
| priority、reason、chromium_only、chromium_broad | 规则计算的行动等级、原因、仅涉及 Chromium 及匹配宽泛的标志。宽泛标记可以与待复核交叉 |
| related_issues、fixes、fix_prs、stage、patch_verified | 相关社区记录和修复引用。自动筛选阶段保留 screening 和空补丁验证值，人工结论单独存放 |

## 复核与隐私

`summary.json` 的 `source_catalog` 与 `source_status.csv` 按来源标识一一对应。`ratings.csv` 保留所选和备选评级，缺失的 CVSS 版本和分值为空。历史 revisions 采用首次采集时的字段，不从后来的样本反推历史。v2.3 正式版的 `source_runs` 主要保存辅助来源和 overall，主源统计可在 `builds.source_state` 核对。后续源码把两类来源的实际观测都按轮次写入 `source_runs`，包括无变化快流及异常退出前已采到的计数。历史行不回填。初始化与离线复算不生成联网轮次。

上游编号补查沿用 `source_runs` 中 `source='CVE-upstream'` 的 `details.queue`，与同批 `summary.json` 中 `sources.CVE-upstream.queue` 一致。未改表结构。旧记录和离线快照没有对应计数时不补零。看板接口只返回聚合计数和采集时间、模式。

| 字段 | 计数口径 |
|---|---|
| total | 本次补查范围内的上游编号，等于 confirmed + absent + pending |
| confirmed / absent | 有效期内已核实状态 / 服务未返回公开记录。均含仍有效的缓存 |
| pending | 仍需补查的编号，等于 budget_wait + backoff + limited + failed。旧缓存回退仍计入待查 |
| budget_wait / backoff | 等待下一批 / 先前失败尚未到重试时间 |
| limited / failed | 因来源限流未发起 / 本轮已尝试但失败 |
| next_due | 最早可再次处理的 Unix 秒数，0 表示无积压。由调度器读取，实际处理时间由轮询决定 |

在已建库的实例中，先用 `template` 查询一组实际证据。默认优先选择版本命中的分支仓库组合，其次查看公告分支与清单中同名仓库。可用 `--branch` 和 `--repo` 限定，未匹配时拒绝输出。省略 `-o` 时打印到终端，指定文件时拒绝覆盖。以下示例在公开快照中得到声明版本 4.3.5。请在有权限的私有目录保存草稿，核对版本、来源和作者后再录入。

```bash
python -X utf8 operations.py template CVE-2026-160841 --branch OpenHarmony-6.1-LTS --repo third_party_libcoap -o /private/review.json
```

也可使用 [复核模板](review.sample.json) 建立仓库外的本地文件。将编号、仓库、分支和核对的实际版本替换为相应值。backport 记录修复回迁情况，adopted 记录代码是否采用，configuration、environment 是构建与环境，official 是官方处理结论，reference、reason 为来源及判断理由。仅有版本命中时保持“待确认”。

```bash
python -X utf8 operations.py review /private/review.json
python -X utf8 operations.py history CVE-2026-160841
python -X utf8 operations.py reviews
python -X utf8 operations.py reviews --stale-only
python -X utf8 monitor.py --offline
```

可用结论为待确认、受影响、不受影响、已修复。作者须核查证据归属和使用权限，字段校验无法代替人工判断。新结论通过本机 API 可见，导出文件在下一次联网重算或离线复算时更新。`reviews` 按编号、分支和仓库取最新一条，`decisions` 统计原始决定，`current` 将已失效的记录单列为“证据已变化，需复核”。`--stale-only` 仅过滤 items，total 和两种分布仍按全库统计。更正通过追加事件完成，不改动已有记录和自动优先级。非公开邮件、未披露材料和个人数据不得进入公共采集目录。权限未明确时留在独立受控存储。

### v2.3 发布后源码的复核规则

- `official_targets` 只保留同一条公告行中的跟踪分支与仓库组合。第三方声明还要能在该批清单中找到，或有同编号、分支和仓库的上游命中证据。自身项目可能没有第三方声明，此时版本预填“待确认”，录入明确结论前需补充实际版本。
- 清单可能从 1.1 变为 1.7 后又恢复到 1.1。查询按最近写库记录指向的清单读取，保留各快照首次出现的时间。旧库缺少指向且有多个快照时，不猜测当前版本。先备份并完成一次联网重算，再重新生成模板。旧公告记录的多个仓库如果无法还原行级对应关系，同样需要重新采集。
- 新模板保留 13 个业务字段，自动增加 `_basis`。它绑定情报修订、分支、仓库、声明版本与命中规则。保留该字段原值，证据变化时重新生成模板，核实后再录入。旧的 13 字段表单仍接受有证据的组合，填写版本须匹配已知声明。旧表单缺少生成时的依据，无法追溯当时的全部规则。
- `_basis` 只用于检测草稿过期，不验证作者身份。复核人、理由和草稿标记不出现在公开导出及历史接口。复算期间若本地证据与入库复核不同，离线导出单独提示重核，数据库原值仍可用 `reviews` 核对。新增的公告对应关系可能在首次升级时产生字段修订，不能按新增漏洞计数。

### 上游补查明细

沿用 `source_runs`，无需迁移。来源为 `CVE-upstream` 的 `details.items` 按编号保存五项数组，依次为编号、本轮结果、查询方式、已知状态和最近有效响应时间。查询入口由编号生成。历史查询绑定该行之后第一条 overall 记录，并核对起止时间和模式，避免同一时间戳下串轮。读取时检查编号唯一性、字段组合和 `details.queue` 各项计数。缺少明细的历史轮次不使用当前缓存回填。详见[运行说明中的“按编号核对上游补查进度”](operations.md)。
