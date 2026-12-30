# OpenHarmony 漏洞情报 Linux 服务器版 v2.2 验收记录

**2026 年 12 月 30 日，Debian 12 x86_64 离线验收通过。** 从 GitHub Releases 重新下载正式附件，校验、安装及复算成功。Linux 的 161 项测试全部通过，普通账号和服务账号分别通过 7 项数据校验。

[正式发布页](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.2) · [Linux 发布包](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.2/oh-intel-linux.tar.gz) · [SHA-256 文件](https://github.com/ley0116/openharmony-vuln-intel/releases/download/v2.2/oh-intel-linux.tar.gz.sha256) · [使用说明](../../README.md#linux) · [Linux 部署手册](../../LINUX.md) · [验收指标](metrics.json)

## 正式附件与复现条件

| 项目 | 核对结果 |
|---|---|
| 版本和源码 | 标签 `v2.2` 指向 [a87a032](https://github.com/ley0116/openharmony-vuln-intel/commit/a87a03252e0d70fe72a4ed484847276fdb3a6386)，包含 [#15](https://github.com/ley0116/openharmony-vuln-intel/pull/15) 和 [#16](https://github.com/ley0116/openharmony-vuln-intel/pull/16) |
| 发布包 | `oh-intel-linux.tar.gz`，10,858,468 字节，外层 59 个文件，内含 2,558 个公开快照文件 |
| 发布包 SHA-256 | `61863b66d5bca769535e6097db01177fd9bd5eb5ac3c1d917f9fc54cde094c3e` |
| 一致性 | 下载包、发布时验收的副本和全新检出后重建的包逐字节一致。校验文件也与发布时副本一致 |
| 复验环境 | Debian GNU/Linux 12，Linux 6.1.0-59-amd64，Python 3.11.2，systemd 252。虚拟机仅连接宿主机网络，无默认路由 |
| 快照 | 来自 [v2.1 公开附件](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.1) 的缓存，数据截止 2026-12-29。截图中的时间是复算时间 |

将两个附件放在同一新目录，在准备好[系统依赖](../../LINUX.md)后，以普通账号依次执行以下命令。校验不通过时请重新下载。

```bash
sha256sum -c oh-intel-linux.tar.gz.sha256 &&
tar -xzf oh-intel-linux.tar.gz &&
cd oh-intel &&
./oh-intel init &&
./oh-intel test -v &&
./oh-intel offline &&
./oh-intel verify
```

## 离线数据与跨平台对照

| 指标 | 实测结果 |
|---|---:|
| 维护分支 / 组件声明 | 4 / 748 |
| 官方公告月份 / NVD 年份 | 59 / 12 |
| 去重情报 | 17,507 |
| 维护分支公告 / 上游初筛 / 内核初筛 | 687 / 4,017 / 9,196 |
| 三类互斥初筛合计 | 13,900 |
| 待复核 / 历史公告 / 已拒绝 | 2,668 / 909 / 30 |
| P0 / P1 / P2 / P3 | 687 / 1,307 / 9,065 / 6,448 |
| 版本证据 | 211,320 |

同一快照在普通账号目录和 `/opt/oh-intel` 中分别复算，摘要均无告警。Windows 11 使用 Python 3.13.4 运行同一 v2.2 包的 Python 代码和离线依赖，156 项测试通过，5 项 Linux 专用测试跳过，7 项数据校验通过。这里的 Windows 结果用于比较同一份代码的输出。

三次复算采用 UTC+08:00。对比 `records.json`、`inventory.csv`、`evidence.csv`、`advisories.csv`、`mail.csv`、`cve_status.csv` 和 `reserved.csv`，7 份文件的 SHA-256 均一致。时区不同时，`cve_status.csv` 中的“核查时间”可能改变。本次 UTC 与 UTC+08:00 对照中，2,121 行有 523 行的时间字符串不同，换算后均为同一时刻，其余字段一致。

[Linux 测试日志](tests.txt) · [复算、文件哈希与 HTTP 校验](offline.txt) · [Windows 对照](windows.txt)

## 安装、服务与看板

| 检查 | 结果 |
|---|---|
| 初始化与并发 | 截断快照后 `init` 返回 2，无残留数据。恢复快照后重试成功，重复初始化保留输出。已有写入任务时，冲突命令返回 75 |
| 安装失败恢复 | 分别损坏依赖包、截断快照、移走 `dashboard.html`。在创建服务账号前失败时，安装器将现场保存到权限为 `0700` 的目录，修复后可重装。已有配置保留，重复安装不会覆盖原部署 |
| 服务账号与权限 | 两个单元通过 `systemd-analyze verify`。服务由 `oh-intel` 账号运行，环境文件归 root 所有、权限为 `0600`，四个运行数据目录权限为 `0700` |
| 服务控制 | 看板重启后仍可读取同一快照。两个服务均可启用和停用。默认采集器以 `--watch 15` 启动，持锁期间并发初始化返回 75 |
| HTTP 访问 | 看板只监听 `127.0.0.1:8765`。首页、摘要、41 对 JSON 与 JS 分片、4 份 CycloneDX 1.6 清单及初筛 CSV 全部通过校验 |
| 页面交互 | 通过 SSH 转发访问 Debian 看板。Chrome 在 [1366 × 880](linux-1366.png) 和 [390 × 844](linux-390.png) 两种视口下通过分页、详情、组件检索、P1 筛选、RESERVED、无 CVE 公告、社区动态及按编号查找，未记录页面错误 |
| 通知模拟 | 飞书和 QQ 均使用本地模拟，重复轮询新增投递均为 0 批。未向真实群发送消息 |

[安装及故障重试](install.txt) · [systemd 服务](services.txt) · [浏览器与通知模拟](dashboard.txt)

日志中 `v2.2` 表示下载正式包后的复验，`Release build` 表示发布前对同一 SHA-256 包进行的补充测试。后者包括故障注入和临时将 systemd 采集入口改为 `offline` 的验证，随后已恢复默认入口。请使用服务账号可执行且父目录可访问的系统 Python。创建账号后的失败需先核对已有目录、账号和服务。

## 验收范围

本次验证覆盖离线复算、本机看板、服务控制和模拟推送。未复测正式包的外网刷新、系统重启后自启或长期轮询，未核验真实群回执。版本初筛结果仍需结合补丁和产品配置确认实际影响。

[发布前构建的历史记录](pre-v2.2/README.md) 单独保留了早期构建的联网采集、系统重启、8 轮轮询及截图。该目录内的文件哈希和测试数量只适用于历史构建。
