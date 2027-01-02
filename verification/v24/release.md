# v2.4 Linux 正式版验收

[发布与下载](https://github.com/ley0116/openharmony-vuln-intel/releases/tag/v2.4) · [安装手册](../../LINUX.md) · [历史 v2.3 验收](../v23/release.md) · [v2.3 发布后源码验证](../continuity/README.md)

本页记录 `v2.4` 正式附件的确定性构建校验、隔离实包离线验收、跨平台 CI 结果与双基线对照。下列日期按 UTC 记录。

## 复现基线

- 源码提交：`003a2be50648a1d137d2a3013704e14d15db9766`（合并 [PR #32](https://github.com/ley0116/openharmony-vuln-intel/pull/32)，tree `0e9931f2c87c6d2ed18426c76b1420aaa374a54e`）。
- 完整包含 PR #24–#32 改进：批次一致性（`publication.json` 与 `--consistent`）、行级复核依据 `_basis` 绑定、按来源轮询历史（`/api/sources`）、公告月初 `waiting` 窗口与跨年保护、滞后索引/缺失正文自愈、上游队列逐号对账（`queue_audit.py`）、双端 `oh-intel` / `oh_intel.py` 24 项命令完全对称、残留分片与停维 SBOM 自动清理、`verify.py --consistent` 第 9 组校验及 `ruff.toml`。
- `oh-intel-linux.tar.gz`：`10,935,207` 字节（`10.43 MiB`），共 `74` 个文件（67 应用 + 6 离线 wheel + 1 公开快照；`oh-intel` 与 `deploy/install-linux.sh` 权限 `0755`，其余 `0644`）。
- `oh-intel-linux.tar.gz` SHA-256：`ecdabc917d13eba38cb3ec0e0a93f1803ae9c3d89643e002128decf581c0e720`。
- `oh-intel-linux.tar.gz.sha256`：`88` 字节，SHA-256：`893940eca367097e0e7419126241f51497cad5c6baf530101e654531b680be41`。
- 内层 `oh-intel/deploy/snapshot.tar.gz` SHA-256：`dff3502a8e92bcf3d6e8544cc4afeba3767c702a4ec79e796e584c9dcbe1ac15`（与 v2.3 同源历史快照）。
- 种子输入 `OpenHarmony.zip`（v2.1）SHA-256：`11eb1ba24633e1716cee140b8183febce5bc0c2d366990317d54e26684e807f5`。

## CI 与隔离实包验收

- GitHub Actions `Repository CI` 全部 6 项必需检查通过：
  - PR #32 CI Run ID：[`53272097767`](https://github.com/ley0116/openharmony-vuln-intel/actions/runs/53272097767)（含 Linux `bash -n oh-intel`、`ruff`、Linux Python 3.11 / 3.13 全量测试、Windows Python 3.13 测试、v2.2 兼容性快照重放与 `Required CI`）。
  - `main` 合并 CI Run ID：[`53272254114`](https://github.com/ley0116/openharmony-vuln-intel/actions/runs/53272254114)（6/6 job 均 `success`）。
- 隔离临时目录实包离线验收（Windows Python 3.13，直接解压发布包与内层快照）：
  - `unittest discover`：运行 **238** 项测试（232 通过 / 6 跳过 `test_linux.LinuxLauncher`；Linux CI 执行完整 238 项）。
  - `monitor.py --initialize` → `verify.py --consistent`：**9/9 PASS**（含 `Database and published view alignment`）。
  - `operations.py status`：`builds=1`, `revisions=17,507`, `publications=2,279`, `vulnerabilities=17,507`, `inventory_snapshots=1`, `evidence=211,320`, `assessments=0`, `delivery_logs=0`。
  - `monitor.py --offline` → `verify.py`：**8/8 PASS**。
  - `replay.py`：**7/7 阶段通过**（合成数据、无真实外发）。
- 发布后公开下载回读：从 GitHub Release `v2.4` 公开 URL 实拉两个附件均返回 HTTP `200`，精确字节数与 SHA-256 与本地构建一致。

## 双基线对照

| 取样阶段 | 当前情报 | 维护分支 | 组件清单条目 | 关联证据 | 公告窗口 / 告警 | 上游队列 |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| 2026-12-29 离线公开快照初始化 | 17,507 | 4 | 748 | 211,320 | 59 期，历史快照 | — |
| 2027-01-02 本地在线实测（`builds` seq=12） | 17,049 | 2 | 386 | 106,232 | 59 期，`2027-01` `waiting`，`warnings=[]` | 87/87 已确认，余 0 |

快照包含 `OpenHarmony-7.0-Release`、`OpenHarmony-6.1-LTS`、`OpenHarmony-6.0-Release` 与 `OpenHarmony-5.1.0-Release`；在线实测按 `2026-11-24` Release SIG 联合停止维护公告收窄为 `7.0-Release` 与 `6.1-LTS` 两条主动维护分支，`output/sbom/` 仅保留 2 份在维清单，`output/data/` 40 对分片与 `shard_sha256` 精确 1:1 匹配。

## 诚实未验边界

- 本次未重复 Debian 12.15 重启长测（短时重启与 systemd/Docker 互换见[历史 v2.3 验收](../v23/release.md)与[后续源码验证](../continuity/README.md)）。
- 真实飞书 / QQ 群投递回执（`delivery_logs=0`）与连续 7 天无人值守挂机观测（`regular_observations=false`）仍未验收。
