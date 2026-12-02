# 待办与后续工作

本文是 `v0.1.0` 之后尚未完成事项的清单，按优先级分组。每一条都可以直接开成 GitHub Issue（已有 [#3](https://github.com/Ryllis-y/vuln-aggregator/issues/3)–[#7](https://github.com/Ryllis-y/vuln-aggregator/issues/7) 五个模块/联调 Issue），建议把下面的编号写进 Issue 标题，PR 里用 `Closes #N` 关联。

优先级含义：**P0** 阻塞验收或交付，**P1** 协作与合规，**P2** 功能增强，**P3** 工程化优化。

| 组 | 数量 | 说明 |
| --- | --- | --- |
| P0 | 1 | 合并 PR #2 |
| P1 | 1 | 申请访问凭据 |
| P2 | 7 | CNNVD、CPE、CVSS 4.0、导出范围、EPSS、多生态、报告消费 |
| P3 | 4 | 性能、数据质量、日志、备份与迁移 |

---

## P0 阻塞验收

### B1. 合并 PR #2

- **现状**：PR [#2](https://github.com/Ryllis-y/vuln-aggregator/pull/2) CI 通过（3.11/3.12 矩阵）、`mergeable_state=clean`，已请求 `Ryllis-y`、`matt387735` 审查，尚未合并。
- **影响**：`main` 还没有五源适配器、评分、CLI 与自动化，课程验收入口不完整。
- **验收**：至少一位队友 approve 并合并；`main` 上能看到 `docs/RELEASE.md`；删除 `feat/v0.1.0` 与 `feat/c-scoring-cli` 两个已合并分支。
- **负责**：队友审查，C 收尾。

---

## P1 协作与合规

### C4. 申请并配置访问凭据

- **现状**：GitHub 匿名 60 次/小时、NVD 匿名 5 次/30 秒；仓库只支持环境变量注入，没有配置 CI Secrets。
- **影响**：真实同步慢，NVD 阶段尤其明显（25 个 CVE 约 3–6 分钟）。
- **验收**：`NVD_API_KEY` 加入仓库 Secrets；`GITHUB_TOKEN` 在 CI 中自动可用；文档写明申请方式。
- **负责**：A + C。

---

## P2 功能增强

### D1. CNNVD 完整覆盖

- **现状**：匿名接口只有最新 20 条 + 按编号详情，分页检索返回 `4030`。
- **影响**：五源中 CNNVD 的覆盖率最低，只能作为 CVE 映射与补丁链接的补充。
- **验收**：取得官方 OpenAPI（`/cnnvdweb/2.0/openapiManger/*`）或数据合作授权；适配器支持分页检索与按 CVE 查询；`DATA_SOURCES.md` 更新覆盖范围。
- **负责**：A（接口）+ 小组（申请）。
- **依赖**：官方授权。

### D2. NVD CPE 并入 `affected`

- **现状**：NVD 只贡献 CVE、CVSS 与引用，CPE 产品坐标没有进 `affected`。
- **影响**：包级查询看不到 NVD 的 CPE 命中；某些只有 NVD 记录的漏洞在包维度不可见。
- **验收**：设计 CPE 厂商/产品到归一化字段的映射（新增生态名或独立字段），走接口 Issue [#3](https://github.com/Ryllis-y/vuln-aggregator/issues/3) 由 B 更新契约与样本，补测试。
- **负责**：B（契约）+ A（映射）。
- **依赖**：契约变更。

### D3. CVSS 4.0 支持

- **现状**：4.0 只作为证据保留，不参与计分；上游已开始大量发布 4.0。
- **影响**：`needs_review` 比例上升。
- **验收**：实现 4.0 基准分计算或明确“由来源给分则采用”的规则；`docs/API.md` 与 `scoring.py` 同步；补测试与样本。
- **负责**：C。
- **依赖**：契约变更。

### D4. 导出范围策略

- **现状**：`export` 默认导出全部条目，包含 1.8k 条只有 KEV/CNNVD 证据、没有包信息的记录。
- **影响**：默认报告噪音大，演示时要手动加 `--package`。
- **验收**：决定默认行为（全量 / 仅有包证据 / 增加 `--only-packages` 开关），更新 RUNBOOK 与测试。
- **负责**：C。

### D5. EPSS 或利用信号

- **现状**：评分只综合 CVSS 与 KEV。
- **影响**：题目只要求“CVSS 等风险评分”，EPSS 属加分项。
- **验收**：接入 EPSS API，评分模型扩展需契约变更与可解释说明。
- **负责**：C。

### D6. 多生态支持

- **现状**：OSV/GHSA 适配器只接受 PyPI 包（`pypi_packages`），其他生态直接报“Configure at least one PyPI package”。
- **影响**：题目要求覆盖“编程语言生态”，目前只有 Python 实证。
- **验收**：放开生态参数，补 npm/Go/Maven 的样本与测试；CLI 的 `--ecosystem` 真正生效。
- **负责**：A + C。

### D7. 报告消费形态

- **现状**：只有 JSON 报告与终端列表。
- **影响**：验收展示不够直观。
- **验收**：可选增加 Markdown/CSV 摘要（Top N、按 KEV/分数分布）。
- **负责**：C。

---

## P3 工程化优化

### E1. 增量聚合与性能

- **现状**：每次成功导入都全量重建聚合结果；当前 <2k 条无感。
- **影响**：数据量到十万级时同步会明显变慢。
- **验收**：只重算受影响条目；提供 1e5 条量级的基准数据与耗时对比。
- **负责**：B。

### E4. 数据质量规则复核

- **现状**：同一 CVE 的 GHSA 与 PYSEC 两条 OSV 记录都会保留，报告 `sources` 里可能出现两个 `osv`。
- **影响**：报告可读性，可能被误读为重复。
- **验收**：明确展示规则（按 `source:source_id` 去重展示名，或聚合摘要）；补一条真实样本测试。
- **负责**：B + C。

### E5. 结构化日志与可观测性

- **现状**：同步只在终端打印结果，`--json` 输出摘要；计划任务的输出不进日志文件。
- **影响**：定时任务排障依赖人工看输出。
- **验收**：可选增加 `--log-file` 或 JSON Lines 日志，包含来源、耗时、错误分类。
- **负责**：C。

### E6. 备份与 schema 迁移

- **现状**：SQLite 单文件，没有备份脚本，也没有 schema 版本记录。
- **影响**：数据损坏或表结构升级时缺少恢复手段。
- **验收**：备份脚本 + `PRAGMA user_version` 迁移约定；文档写明恢复步骤。
- **负责**：B + C。

---

## 刻意不做（避免重复讨论）

| 事项 | 原因 |
| --- | --- |
| 在 GitHub Actions 里跑真实定时同步并长期保存 SQLite | Actions 缓存 7 天过期，不能作为持久存储；定时同步放在本机计划任务，见 RUNBOOK |
| 用 CVSS 4.0/3.0 换算成 3.1 | 不同版本不可比，无权威换算规则；3.0 只作为 3.1 缺失时的同族回退 |
| 用包名或文本相似度合并漏洞 | 会误合并且不可解释，见 `DECISIONS.md` |
| 把 CNNVD 文本等级映射成分数 | 没有公开量化口径，等于伪造 CVSS |
| 把 KEV 未知当成未收录 | 风险方向错误，宁可 `needs_review` |

## 如何更新本文档

- 新增事项：按 `B/C/D/E` 编号续写，写清现状、影响、验收、负责人、依赖。
- 完成事项：不要直接删除，移动到文末“已完成（归档）”并注明 PR/Release。
- 每次发布前复核 P0/P1 是否清零。

## 已完成（归档）

2026-12-02 这一轮完成：

| 原编号 | 事项 | 证据 |
| --- | --- | --- |
| B2 | 添加 LICENSE | `LICENSE`（MIT）、README“许可证”段、`pyproject.toml` 的 `license` 字段 |
| B3 | 版本号与标签对齐 | `pyproject.toml` 与 `cli.py --version` 均为 `0.1.0`，与标签 `v0.1.0` 一致 |
| B4 | 计划任务实测 | 注册 `VulnAggregatorDailySync`，手动触发两次，退出码 0，生成 `vulnerabilities.sqlite3` 与 `report.json`；顺带修复 `-File` 传参把包名并成单个字符串的问题 |
| C1 | 补齐 Issue | [#3](https://github.com/Ryllis-y/vuln-aggregator/issues/3) 接口、[#4](https://github.com/Ryllis-y/vuln-aggregator/issues/4) A、[#5](https://github.com/Ryllis-y/vuln-aggregator/issues/5) B、[#6](https://github.com/Ryllis-y/vuln-aggregator/issues/6) C、[#7](https://github.com/Ryllis-y/vuln-aggregator/issues/7) 联调 |
| C2 | PR 拆分决策 | 保持 `feat/v0.1.0` 集成 PR；`feat/c-scoring-cli` 已推送备用，需要时再开模块 PR |
| C3 | robots/条款核对 | `DATA_SOURCES.md` 增加 2026-12-02 的逐站核对表 |
| C5 | Release 资产 | `report-sample.json`（222 KB）已上传到 v0.1.0 Release |
| E2 | 可安装分发包 | `[project.scripts]` 增加 `vuln-aggregator`；在独立 venv 中 `pip install -e .` 后 `vuln-aggregator --version` 输出 `0.1.0` |
| E3 | CI 扩展 | 矩阵改为 Python 3.11/3.12，PR #2 两次运行均通过 |

更早完成的内容：

| 事项 | 证据 |
| --- | --- |
| 五源适配器（OSV、GHSA、NVD、KEV、CNNVD） | `src/vuln_aggregator/adapters/`，99 个测试 |
| 归一化、去重合并、SQLite 存储 | `models.py`、`merge.py`、`storage.py` |
| 评分（3.1 优先、3.0 回退） | `scoring.py`、`docs/DECISIONS.md` |
| CLI 与 JSON 报告 | `cli.py`，退出码 0/1/2 |
| CI 与 Windows 定时任务脚本 | `.github/workflows/ci.yml`、`scripts/` |
| v0.1.0 标签与 Release | <https://github.com/Ryllis-y/vuln-aggregator/releases/tag/v0.1.0> |
