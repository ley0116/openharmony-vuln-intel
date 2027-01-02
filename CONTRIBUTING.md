# 贡献与审查指南

本仓库处理公开的 OpenHarmony 安全公告、版本声明和初筛证据。涉及未公开漏洞、企业数据或群凭据时，请勿在公开 Issue、日志、AI 工具或 PR 中粘贴内容。未获授权的邮件不进入公共归档。

## 一个改动，一个可复核的 PR

从最新 main 创建短分支，写清问题、改动范围、数据影响、复现步骤、预期结果和回滚办法。修复缺陷时先写能复现旧行为的测试。涉及规则变更时提供命中、未命中、证据不足三个样例。涉及界面时提供桌面与窄屏效果。涉及数据库时说明升级、备份和兼容性。

```bash
git fetch origin main
git switch -c fix/short-description origin/main
python -m pip install --only-binary=:all: --require-hashes -r deploy/linux.lock
python .github/run_tests.py
python -m pip install --only-binary=:all: --require-hashes -r .github/docs.lock
python .github/check_repo.py
```

使用 Python 3.11 或 3.13。静态检查还需 Node.js。可在 Linux x86_64 安装 .github/quality.lock 中固定的 Ruff，并按 [CI 工作流](.github/workflows/ci.yml) 运行检查。Windows 本地仅允许跳过专属 Linux 启动器用例，Linux 在 CI 中执行完整套件。完整重放使用正式附件内经过校验的公开快照、当前分支的程序和 verify.py，禁用外发。另在空目录运行 --initialize，检查数据库完整性、回执隔离和拒绝重复导入。

## 文档与 CI

编辑根目录的 README、首轮报告、增量核验或演进报告后，需要同步生成 HTML。请在项目的 Python 虚拟环境运行以下命令，并只暂存本次改动涉及的文件。

```bash
python -m pip install --only-binary=:all: --require-hashes -r .github/docs.lock
python -X utf8 docs/build.py
python -X utf8 docs/build.py --check
python -X utf8 .github/check_docs.py
```

`--check` 只比较生成结果，不会改写文件。链接检查仅检查受 Git 管理的 Markdown 与静态 HTML，核对相对路径和显式锚点。新增文件要先用 `git add 文件路径` 暂存。跨章节跳转使用稳定的 `<a name="..."></a>` 或 `id`。指向动态导出目录的链接由 `verify.py` 在重放时核对。历史记录保留原版本、时间和计数，新增功能标明是当前源码还是已发布附件。

静态检查同时运行页面一致性检查和内部链接检查。CI 保留 v2.2 快照的兼容性重放。另按[本地验收流程](docs/review/operations.md)依次核对 v2.3 发布包与内层快照的 SHA-256，仅解出公开缓存和快照摘要，使用 PR 中的程序验证，不执行附件里的代码。更新固定版本时同时核对包和快照摘要、部署手册及验收记录。

## AI 辅助代码

可以用 AI 编程。作者应在 PR 中说明辅助范围，亲自检查每个变更及其依赖来源，解释业务依据，核对许可证、数据保密性和异常路径。对模型建议的接口、默认值、时间边界和测试断言逐项对照原始资料。审查者需要独立复现关键行为，检查是否放宽校验、隐去失败、伪造验证数据或修改审查门槛。模型生成的审查结论不能替代人的批准。

## 合入条件

协作者面向 main 的 PR 必须基于最新目标分支，所有必需检查成功、讨论解决，并由至少一名具备相应权限的独立审查者批准。推送新变更后重新审查。仓库所有者可使用管理员豁免。代为执行合并须遵守本次明确授权范围，并记录检查结果。AI 不能代签人工批准。禁止直接推送、强推或删除 main。遇到平台故障时重跑检查并附上原因，禁止跳过失败项。邀请新协作者之前先验证 GitHub 规则及必需检查已经生效。

CI 覆盖静态检查、Linux 和 Windows 单元测试、正式快照重放及汇总检查。工作流仅授予读取源码权限，固定 Actions 提交和依赖哈希，不向 PR 暴露服务密钥。修改工作流、依赖锁、发布和权限配置时，审查者应比对实际权限、来源与预期检查集合，确认失败能传递到合并限制。
