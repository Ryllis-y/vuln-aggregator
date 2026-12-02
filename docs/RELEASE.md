# v0.1.0 发布说明

首版覆盖实践题目 5-1 的六项要求：五个来源的采集、归一化 schema、按别名去重合并、优先级评分、JSON 报告与 CLI、自动更新。本版在 `feat/v0.1.0` 集成分支上完成，可直接作为课程验收版本。

## 包含内容

| 要求 | 实现 | 位置 |
| --- | --- | --- |
| 1. 调用五源 API | OSV、GHSA、NVD、CISA KEV、CNNVD 各一个适配器，处理分页、限速与失败分类 | `src/vuln_aggregator/adapters/` |
| 2. 归一化 schema | `SourceRecord` / `Vulnerability` / `Cvss` / 版本事件与表达式，时间统一 UTC | `models.py`、`docs/API.md` |
| 3. 去重合并 | 显式别名连通分量；同一 CVE 保留各来源证据；冲突单独成组并告警 | `merge.py` |
| 4. 优先级评分 | `8 × CVSS 3.1 + 20 × KEV`，缺 3.1 时回退 3.0；缺分或缺 KEV 为 `needs_review` | `scoring.py` |
| 5. JSON 报告 + CLI | `demo` / `sync` / `query` / `export`，退出码 0/1/2 | `cli.py`、文档 |
| 6. 自动化更新 | 幂等同步、检查点续跑、Windows 计划任务、GitHub Actions | `sync.py`、`scripts/`、`.github/workflows/` |

## 快速开始

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v          # 99 个离线测试
python -m vuln_aggregator demo                    # 离线演示
python -m vuln_aggregator sync --package requests --package urllib3
python -m vuln_aggregator query --ecosystem PyPI --package requests
python -m vuln_aggregator export --package requests --output report.json
```

## 验收实测

2026-12-02 在本机用真实接口跑通五源同步：

```
osv       ok   inserted=60
ghsa      ok   inserted=30
cnnvd     ok   inserted=20
cisa_kev  ok   inserted=1810
nvd       ok   inserted=12
sync until 2026-12-02T09:39:31Z: 5 ok, 0 failed, 0 unavailable, 0 skipped
```

聚合结果：

- 30 条包级漏洞全部由 OSV + GHSA 合并，其中 10 条同时获得 NVD 的权威 CVSS（三来源）；
- 包级条目 23 条可计分，最高 `CVE-2018-18074` 60.0；`CVE-2021-44228`（Log4Shell）因在 KEV 中且 NVD 给出 10.0，得 100.0；
- 1810 条 KEV 记录用于标记 `kev` 三态，不参与包级查询；
- 只有 3.0 证据的 4 条经回退计分，报告记录 `cvss_version=3.0` 以便追溯。

## 覆盖范围与已知限制

| 来源 | 实测能力 | 限制 |
| --- | --- | --- |
| OSV | 按包全量快照、版本事件、修复版本、CVSS 向量 | 丢弃 GIT 提交范围；只发 4.0 的公告无法计分 |
| GHSA | 按包全量快照、版本表达式、修复版本、CVSS 3.1 | 匿名每小时 60 次；部分公告改发 4.0 |
| NVD | 按 CVE 补权威 CVSS 与引用，`--nvd-limit` 控制条数 | 无包坐标；匿名 30 秒 5 次 |
| CISA KEV | 完整目录快照，标记在野利用 | 只有 CVE 与加入日期 |
| CNNVD | 最新 20 条 + 按编号详情，贡献 CVE 映射与补丁链接 | 分页检索需登录，无 CVSS，游客签名随站点改版失效 |

## 设计取舍

见 [`docs/DECISIONS.md`](DECISIONS.md)：按显式别名去重、缺失评分不猜（3.1 优先、3.0 回退、4.0 不参与）。

## 升级与兼容

- SQLite 表结构未变，`v0.1.0` 之前产生的库可直接复用；评分新增 3.0 回退后，部分原 `needs_review` 条目会得到分数。
- CLI 退出码按 `docs/API.md`：`0` 成功、`1` 有来源失败或不可用、`2` 命令行参数错误。

## 尚未完成

- CNNVD 完整数据需要官方数据合作或 OpenAPI 授权，本版只覆盖匿名可见范围。
- NVD 的 CPE 产品坐标没有并入 `affected`，包级查询不含 CPE 命中。
- PR #2 尚未合并；完整待办见 [`BACKLOG.md`](BACKLOG.md)。
