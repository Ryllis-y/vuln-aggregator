# 多源开源漏洞数据聚合

《开源软件开发导论》课程项目，实践题目 5-1。项目目标是聚合五个来源的漏洞公告，保留各来源证据，并为修复工作提供可解释的优先级。

## 当前进展

五个来源的适配器、SQLite 存储、别名合并、优先级评分、CLI 与同步编排均已实现：同一 CVE 在两个来源中的不同编号会合并成一条，并保留各自的版本范围、CVSS 与参考链接；缺少完整 KEV 快照或 可用 CVSS 基准分时报告会把评分标为待核验。

## 运行和验证

在仓库根目录使用 Python 3.11 或以上版本。离线演示和测试仅用标准库。

```bash
PYTHONPATH=src python3 -m vuln_aggregator demo --output report.json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

运行结果是一条归一化漏洞记录。可对照 [预期报告](tests/fixtures/expected-report.json)，其中的 `generated_at` 是测试固定时间。输入为 [两条单源记录](tests/fixtures/source-records.json)，编号及包为合成示例。

## 命令行

```bash
PYTHONPATH=src python3 -m vuln_aggregator sync --package requests --package urllib3
PYTHONPATH=src python3 -m vuln_aggregator query --ecosystem PyPI --package requests
PYTHONPATH=src python3 -m vuln_aggregator export --output report.json
```

`sync` 逐来源输出 `ok / failed / unavailable / skipped`，退出码 `0` 全部成功、`1` 有来源失败或不可用、`2` 命令行参数错误。评分规则、Windows 定时任务与排障见 [运行手册](docs/RUNBOOK.md)。

## 从漏洞查询结果查看修复 PR

查询时，每条漏洞下方的 `fix_pr=` 链接可直接打开上游修复代码。默认收录公告明确标为修复的 GitHub PR。若公告只给出了修复提交，在 `sync` 或 `daily` 时加入 `--resolve-fix-prs`，程序会向 GitHub 核对该提交对应的合并记录。

```bash
export PYTHONPATH="$PWD/src"
python3 -m vuln_aggregator sync --db data/prs.sqlite3 --package requests --package urllib3 \
  --source osv --source ghsa --source cisa_kev --source nvd --cve CVE-2020-26137 \
  --nvd-limit 0 --resolve-fix-prs
python3 -m vuln_aggregator query --db data/prs.sqlite3 --only-fix-prs
python3 -m vuln_aggregator export --db data/prs.sqlite3 --only-fix-prs --output data/prs.json
```

这个示例仅让 NVD 补查一个指定编号。可以对照 [CVE-2020-26137 的补丁标记](https://nvd.nist.gov/vuln/detail/CVE-2020-26137) 与 [urllib3 的修复 PR #1800](https://github.com/urllib3/urllib3/pull/1800)。上游数据会变化。

`query` 和 `export` 可离线运行。去掉 `--only-fix-prs` 即可查看其他记录。空的 `fix_prs` 表示尚未找到符合条件的 PR，仍可查看修复版本和 `fix_commits`。[查看核验规则与限制](docs/DATA_SOURCES.md#修复-pr-的核验规则)。

## 安装（可选）

不安装也可以直接用 `PYTHONPATH=src` 运行。想让 `vuln-aggregator` 成为命令，装进本地环境即可：

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows；Linux/macOS 用 source .venv/bin/activate
pip install -e .
vuln-aggregator --version
```

`pyproject.toml` 只声明标准库依赖；首次安装时 pip 会从包源获取 `setuptools` 构建后端，之后运行不需要联网安装依赖。

## 小组入口

- [API 契约](docs/API.md) 提供共享数据类型、目标接口和输出字段。
- [数据来源与覆盖范围](docs/DATA_SOURCES.md)：五个来源的实际接口、字段映射与限制。
- [运行手册](docs/RUNBOOK.md) 说明评分规则、CLI、定时同步与排障。
- [设计决策](docs/DECISIONS.md) 记录去重口径与缺失评分的处理方式。
- [v0.1.0 发布说明](docs/RELEASE.md) 含验收实测数据与已知限制。
- [交接文档](docs/HANDOVER.md) 汇总代码地图、验证入口与未完成事项。
- [待办清单](docs/BACKLOG.md) 按优先级列出尚未完成的工作与验收标准。
- [三人分工与开源协作计划](docs/TEAM_PLAN.md) 说明责任、验收与两次交接。
- [贡献指南](CONTRIBUTING.md) 列出各成员的第一个可交付任务。




## 许可证

[MIT](LICENSE)。测试样本为公开接口响应的裁剪结构，引用与再分发时请遵守各数据源条款，见 [数据来源与覆盖范围](docs/DATA_SOURCES.md)。
- [数据来源说明](docs/DATA_SOURCES.md) 记录适配器的输入范围、上游文档和样本来源。
