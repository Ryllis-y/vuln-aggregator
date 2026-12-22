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

## C：每日同步、按包报告与验收

在干净的 Python 3.11+ 虚拟环境中安装并运行：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\vuln-aggregator.exe --version
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scripts/verify_c.py --output data/c-acceptance
```

上述离线验收使用合成数据，不依赖网络，不是实际 Windows 定时任务日志。必须使用新的输出目录。真实同步示例：

```powershell
.\.venv\Scripts\vuln-aggregator.exe daily --package requests --package urllib3 --source all
.\.venv\Scripts\vuln-aggregator.exe query --ecosystem PyPI --package requests
.\.venv\Scripts\vuln-aggregator.exe export --package requests --output data/requests.json
.\.venv\Scripts\vuln-aggregator.exe export --only-packages --output data/packages.json
```

默认日志 `data/sync-runs.jsonl`，每次运行追加一行，成功后按包导出到 `data/reports/`。部分来源失败则退出 1，并保留以前的报告；已经成功的来源照常入库。五源的访问限制见数据源说明，不保证所有来源均可匿名访问。

与 A 的 npm 适配器合入后，可用 `python scripts/verify_npm.py --output data/npm-integration` 离线联调真实 OSV/GHSA 解析器（模拟 HTTP），再执行 `daily --ecosystem npm --package lodash --source osv --source ghsa --source cisa_kev` 在线采集；它不会把 npm 与 PyPI 的同名包混为一谈。

Windows 计划任务先用 `-DryRun` 查看命令，再在要长期运行的设备显式注册（默认每日 03:30）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1 -DryRun -Python (Resolve-Path .\.venv\Scripts\python.exe).Path
# 确认路径及参数后移除 -DryRun 执行注册
```

参见 [C 验收记录](docs/C_ACCEPTANCE.md) 与 [运行手册](docs/RUNBOOK.md)：真实连续两个自然日自动触发、另一成员从干净环境复现及最终发布必须在合并后的实际设备上验收。

## 许可证

[MIT](LICENSE)。测试样本为公开接口响应的裁剪结构，引用与再分发时请遵守各数据源条款，见 [数据来源与覆盖范围](docs/DATA_SOURCES.md)。
- [数据来源说明](docs/DATA_SOURCES.md) 记录适配器的输入范围、上游文档和样本来源。
