# 多源开源漏洞数据聚合

《开源软件开发导论》课程项目，实践题目 5-1。项目目标是聚合五个来源的漏洞公告，保留各来源证据，并为修复工作提供可解释的优先级。

## 当前进展

离线基线已实现。两条带相同 CVE 别名的合成公告合并为一条，输出保留两个来源及各自的版本范围。缺少完整 KEV 快照时，演示报告会把评分标为待核验。OSV 与 GitHub Advisory 的 PyPI 适配器已实现，端到端联网同步、其余数据源和 SQLite 在后续开发中完成。

## 运行和验证

在仓库根目录使用 Python 3.11 或以上版本。离线演示和测试仅用标准库。

```bash
PYTHONPATH=src python3 -m vuln_aggregator demo --output report.json
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

运行结果是一条归一化漏洞记录。可对照 [预期报告](tests/fixtures/expected-report.json)，其中的 `generated_at` 是测试固定时间。输入为 [两条单源记录](tests/fixtures/source-records.json)，编号及包为合成示例。

## 小组入口

- [API 契约](docs/API.md) 提供共享数据类型、目标接口和输出字段。
- [三人分工与开源协作计划](docs/TEAM_PLAN.md) 说明责任、验收与两次交接。
- [贡献指南](CONTRIBUTING.md) 列出各成员的第一个可交付任务。
- [数据来源说明](docs/DATA_SOURCES.md) 记录适配器的输入范围、上游文档和样本来源。
