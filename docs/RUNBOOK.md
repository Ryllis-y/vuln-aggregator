# 运行与交付说明（C 模块）

本文是 C 负责部分的运行手册：评分、CLI、JSON 导出、同步编排、CI 与定时任务。数据契约见 [API.md](API.md)，来源限制见 [DATA_SOURCES.md](DATA_SOURCES.md)。

## 环境

- Python 3.11 或以上，只用标准库。
- 在仓库根目录执行，`src` 布局需要 `PYTHONPATH=src`（PowerShell：`$env:PYTHONPATH = "src"`）。
- 离线测试不联网；`sync` 会访问五个来源。

## 三步验证

```powershell
$env:PYTHONPATH = "src"

# 1. 全部离线测试（含 C 的评分、同步、CLI 测试）
python -m unittest discover -s tests -v

# 2. 离线演示：合成样本 -> 一条合并记录
python -m vuln_aggregator demo --output demo-report.json

# 3. 真实同步（需要 A 的适配器已合并）
python -m vuln_aggregator sync --package requests --package urllib3
python -m vuln_aggregator export --output report.json
```

## CLI

| 命令 | 作用 | 主要参数 |
| --- | --- | --- |
| `demo` | 离线跑 `tests/fixtures/source-records.json` | `--input`, `--output` |
| `sync` | 采集来源并写入 SQLite | `--db`, `--source`, `--ecosystem`, `--package`, `--cve`, `--nvd-limit`, `--until`, `--json` |
| `query` | 按生态/包查询并按优先级排序 | `--db`, `--ecosystem`, `--package`, `--limit`, `--json` |
| `export` | 导出 JSON 报告 | `--db`, `--ecosystem`, `--package`, `--output` |

`--source` 可重复，取值 `osv`、`ghsa`、`nvd`、`cisa_kev`、`cnnvd` 或 `all`。默认数据库是仓库根目录的 `vulnerabilities.sqlite3`（已被 `.gitignore` 忽略）。

NVD 阶段默认先用库里**有包证据**的 CVE（按 `--nvd-limit` 截断），再补充其他 CVE；`--cve` 指定的编号会追加到列表最前，用于关心 KEV 中某个具体漏洞时定向补数据。`export` 默认导出库里全部条目，包含只来自 KEV/CNNVD、没有包信息的条目；按包出报告时加 `--package` 或 `--ecosystem`。

退出码：

| 码 | 含义 |
| --- | --- |
| `0` | 成功（查询结果为空也算成功） |
| `1` | 有来源失败或不可用，或运行参数/文件错误 |
| `2` | 命令行参数错误 |

`sync` 逐来源打印 `ok / failed / unavailable / skipped`，`--json` 输出同样的摘要，便于定时任务解析。

## 评分规则

`priority_score = 8 × 选定 CVSS 基准分 + 20 × KEV`，保留一位小数。

- 来源只给向量时（OSV 的 `CVSS_V3` 只有 vector），C 用 CVSS 3.x 公式算出基准分；来源给了数字则以数字为准。
- 有多条有效 3.1 证据时按 NVD、GHSA、OSV、CNNVD 选来源，同来源取较高分，并记录所用向量。
- **CVSS 3.1 优先，其次 3.0，最后使用来源发布的 4.0 数字基准分**。记录实际版本，不折算；4.0 仅有向量及 v2 均不计分。
- 没有可用 CVSS 基准分或 KEV 状态未知时 `priority_score` 为 `null`、`status` 为 `needs_review`，排序时排在已评分项之后。**不会用 3.x 公式推算 4.0，也不会用 v2 或猜测值补分。**
- 报告排序：已评分在前（分数降序），同分按 `canonical_id`；未评分项在后。

## 定时同步（Windows）

课程要求“定时同步在能持久保存 SQLite 的设备上运行”，所以首版用本机计划任务，而不是 CI：

```powershell
# 手动跑一次，确认路径和解释器
powershell -ExecutionPolicy Bypass -File scripts/sync.ps1 -Package requests,urllib3

# 注册每日 03:30 的计划任务（当前用户，登录时运行）
powershell -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1

# 立即触发一次、查看结果、删除任务
Start-ScheduledTask -TaskName VulnAggregatorDailySync
Get-ScheduledTask -TaskName VulnAggregatorDailySync | Get-ScheduledTaskInfo
Unregister-ScheduledTask -TaskName VulnAggregatorDailySync -Confirm:$false
```

`sync.ps1` 调用 `daily`，在全部选定来源成功后按包导出到 `data/reports/`，并追加 `data/sync-runs.jsonl`。失败来源保留原检查点，成功来源独立提交；同步失败保留上次报告。

## CI

`.github/workflows/ci.yml` 在 push 到 `main` 和每个 PR 上运行：

1. `python -m unittest discover -s tests -v`（离线，不联网）；
2. 离线演示并上传 `demo-report.json` 构件。

真实同步不放 CI：Actions 的缓存不能可靠持久化 SQLite，课程验收要求的“定时同步能沿用旧检查点”由本机计划任务承担。

## 故障排查

| 现象 | 处理 |
| --- | --- |
| `sync` 全部 `unavailable` | A 的适配器分支还没合并，`vuln_aggregator.adapters.*` 导入不到；先合 `feat/a-source-adapters`。 |
| 某来源 `kind=rate_limited` | 等配额恢复；GitHub 匿名 60 次/小时，NVD 匿名 5 次/30 秒。配置 `GITHUB_TOKEN` / `NVD_API_KEY` 可提高。 |
| 某来源 `kind=auth` | 令牌失效，或上游改了访问条件（CNNVD 的游客签名会随站点改版失效）。 |
| `database is locked` | 另一个进程正在写同一个 SQLite 文件，等待上一次同步结束。 |
| 报告里大量 `needs_review` | 该批 CVE 缺 CVSS 3.1 分数或没有完整 KEV 快照；先跑 `--source cisa_kev` 再评估。 |
| 重复执行 `sync` 后条目变多 | 包清单或范围变了会生成新的 `scope_key`，属于预期；同范围重复同步不会增行。 |

## 已知限制

- NVD 只按 CVE 查询，需要先由其他来源产出 CVE；`--nvd-limit` 控制单次查询条数（默认 25）。
- CNNVD 匿名只开放“最新 20 条 + 按编号详情”，无法枚举；它贡献 CVE 映射与补丁链接，不贡献 CVSS。
- 只有 CVSS 4.0 向量（无来源基准分）或 v2 的公告不会猜测分数，保持 `needs_review`。
- 每次成功导入都会重建聚合结果，适合课程规模的样本；更大规模需要增量聚合。

## 最终验收：计划任务、日志和 npm

1. 在专门长期运行的 Windows 设备安装 Python 3.11+，在合并 A/B/C 后的干净克隆创建虚拟环境并执行 README 的安装与测试步骤。
2. 先运行 `scripts/schedule-sync.ps1 -DryRun`，检查 Python 的**绝对路径**、时间、工作目录、来源和包。如果已有同名任务，只有明确传入 `-Force` 才会替换。
3. 使用绝对路径注册：`powershell -NoProfile -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1 -Python C:\path\to\python.exe -At 03:30`。任务在当前用户登录时执行，错过触发时间可补跑，但同一任务不会并发执行。
4. 保持设备和账号可用，等待两个连续自然日自动触发。运行 `Get-ScheduledTask -TaskName VulnAggregatorDailySync | Get-ScheduledTaskInfo` 查看运行记录，及 `Get-Content data/sync-runs.jsonl | ForEach-Object { $_ | ConvertFrom-Json }` 核对两行真实 `mode=live`、`trigger=scheduled`，含 UTC 实际启动/结束、退出码、每个来源状态及检查点（失败不推进）。必要时与 Windows Task Scheduler 历史比对，手工启动和 `--until` 不计入跨日验收。
5. npm 联调：`python -m vuln_aggregator daily --ecosystem npm --package lodash --source osv --source ghsa --source cisa_kev --db data/npm.sqlite3 --log-file data/npm-runs.jsonl --report-dir data/npm-reports`。需 A npm 适配器合入；使用独立数据库和日志可避免两任务竞争。再执行 `query --db data/npm.sqlite3 --ecosystem npm --package lodash`。
6. 故障恢复：不要删除数据库或检查点；查看日志错误分类及来源状态。修复访问条件后同参数重试。只在所有选定来源 OK 时生成新的逐包报告，部分成功仍保存成功来源数据。
7. 另一位成员用干净环境独立复现并在 PR 记录 Python 版本、命令、实际输出、真实两日自动日志和报告；最终发布由项目维护者在全部合并且验收完成后执行，现有 v0.1.0 不覆盖。

CI 检查 editable install、Python 3.11/3.12、覆盖率、离线验收和 Windows dry-run；可在 Actions 手工选择 live smoke（只检查有限的 OSV/GHSA，不代表五源覆盖，也不代替持久化计划任务）。
