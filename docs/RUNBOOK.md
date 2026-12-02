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

退出码：

| 码 | 含义 |
| --- | --- |
| `0` | 成功（查询结果为空也算成功） |
| `1` | 部分来源失败/不可用，或运行参数或文件错误 |
| `2` | 全部来源失败、适配器都不可用，或命令行参数错误 |

`sync` 逐来源打印 `ok / failed / unavailable / skipped`，`--json` 输出同样的摘要，便于定时任务解析。

## 评分规则

`priority_score = 8 × CVSS 3.1 基准分 + 20 × KEV`，保留一位小数。

- 来源只给向量时（OSV 的 `CVSS_V3` 只有 vector），C 用 CVSS 3.x 公式算出基准分；来源给了数字则以数字为准。
- 多条有效 3.1 证据时按 NVD、GHSA、OSV、CNNVD 选来源，同来源取较高分，并记录所用向量。
- 缺少 CVSS 3.1 分数或 KEV 状态未知时 `priority_score` 为 `null`、`status` 为 `needs_review`，排序时排在已评分项之后。**不会用 CVSS v4/v2 或猜测值补分。**
- 契约只把 CVSS 3.1 视为有效分数。GitHub 已开始给部分公告发 CVSS 4.0，NVD 也有只给 3.0 的历史记录；这些证据会保留在报告里但不参与计分，条目保持 `needs_review`。要把 3.0 作为缺 3.1 时的回退，需要走接口 Issue 由 B 更新契约和样本，C 不单方面改语义。
- 报告排序：已评分在前（分数降序），同分按 `canonical_id`；未评分项在后。

## 定时同步（Windows）

课程要求“定时同步在能持久保存 SQLite 的设备上运行”，所以首版用本机计划任务，而不是 CI：

```powershell
# 手动跑一次，确认路径和解释器
powershell -ExecutionPolicy Bypass -File scripts/sync.ps1 -Package requests -Package urllib3

# 注册每日 03:30 的计划任务（当前用户，登录时运行）
powershell -ExecutionPolicy Bypass -File scripts/schedule-sync.ps1

# 立即触发一次、查看结果、删除任务
Start-ScheduledTask -TaskName VulnAggregatorDailySync
Get-ScheduledTask -TaskName VulnAggregatorDailySync | Get-ScheduledTaskInfo
Unregister-ScheduledTask -TaskName VulnAggregatorDailySync -Confirm:$false
```

`sync.ps1` 会先同步再导出 `report.json`，退出码与 CLI 一致；任务失败会保留上一次的 SQLite 数据与检查点，下一次同步从原检查点继续。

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
- 只带 CVSS 3.0 或 4.0 分数的公告无法按 3.1 计分，保持 `needs_review`（见上节）。
- 每次成功导入都会重建聚合结果，适合课程规模的样本；更大规模需要增量聚合。
