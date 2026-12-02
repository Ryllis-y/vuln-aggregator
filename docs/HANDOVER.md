# 项目交接文档

- 仓库：<https://github.com/Ryllis-y/vuln-aggregator>
- 交接版本：`v0.1.0`（2026-12-02）
- `main` 当前为 `b476b4f`（B 的聚合与存储 PR #1）
- 待合并：PR [#2](https://github.com/Ryllis-y/vuln-aggregator/pull/2)，来源分支 `feat/v0.1.0`
- 已发布：<https://github.com/Ryllis-y/vuln-aggregator/releases/tag/v0.1.0>

## 1. 一页速览

| 项目 | 状态 |
| --- | --- |
| 题目要求的六项功能 | 全部实现，见 `docs/RELEASE.md` 的验收对照 |
| 离线测试 | 99 个，全绿，约 3 秒，不联网 |
| 真实五源联调 | 2026-12-02 通过：OSV 60 / GHSA 30 / CNNVD 20 / KEV 1810 / NVD 12–25 条源记录 |
| CLI | `demo` / `sync` / `query` / `export`，退出码 0/1/2 |
| 自动化 | GitHub Actions（PR 离线测试，3.11/3.12）+ Windows 计划任务（真实同步，已注册并跑通） |
| 文档 | README、API、数据来源、运行手册、设计决策、发布说明、待办清单、本交接文档 |
| 待办 | PR #2 评审合并、CNNVD 完整数据授权、NVD CPE 映射（详见第 7 节与 [`BACKLOG.md`](BACKLOG.md)） |

## 2. 代码地图

```
src/vuln_aggregator/
  adapters/
    _common.py     JsonClient、批次构造、UTC 归一化（A 维护）
    osv.py         OSV：按包查询，事件范围（A）
    ghsa.py        GitHub Advisory：按包查询，版本表达式（A）
    nvd.py         NVD：按 CVE 查询，CVSS 指标（集成阶段补齐）
    cisa_kev.py    CISA KEV：完整目录快照（集成阶段补齐）
    cnnvd.py       CNNVD：游客签名网关 + 最新 20 条（集成阶段补齐）
  models.py        共享 TypedDict 与规范化函数（B）
  merge.py         别名连通、证据合并、KEV 三态（B）
  storage.py       SQLite 仓储、事务检查点（B）
  scoring.py       优先级评分、CVSS 向量算分（C）
  sync.py          同步编排、范围与失败隔离（C）
  cli.py           命令行与 JSON 报告（C）
  __main__.py      模块入口，保留 demo 用的 build_report（C）
tests/             99 个离线测试 + 真实响应裁剪样本
docs/              契约、来源、手册、决策、发布、交接
scripts/           Windows 一次同步与计划任务注册
.github/workflows/ci.yml
```

各人接手范围：A 维护 `adapters/`（含集成阶段补齐的三个适配器），B 维护 `models.py`、`merge.py`、`storage.py`，C 维护 `scoring.py`、`sync.py`、`cli.py` 和 `.github/workflows/`。

## 3. 运行与验证

```powershell
$env:PYTHONPATH = "src"

# 1. 离线测试（CI 也跑这一条）
python -m unittest discover -s tests -v

# 2. 离线演示：合成样本 -> 一条合并记录
python -m vuln_aggregator demo

# 3. 真实同步：五源，首次约 2-3 分钟（NVD 限速最慢）
python -m vuln_aggregator sync --package requests --package urllib3

# 4. 查询与导出
python -m vuln_aggregator query --ecosystem PyPI --package requests
python -m vuln_aggregator export --package requests --output report.json
```

预期：测试 `Ran 99 tests ... OK`；演示输出一条 `CVE-2099-9001`、`needs_review`（样例无 KEV 快照）；真实同步退出码 0，五个来源都打印 `ok`。

一次性验证脚本（Windows）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\sync.ps1 -Package requests,urllib3
```

## 4. 数据源现状

| 来源 | 接口 | 认证 | 实测限制 |
| --- | --- | --- | --- |
| OSV | `POST api.osv.dev/v1/query` | 无 | 按包全量；GIT 范围丢弃；部分公告只有 CVSS 4.0 |
| GHSA | `GET api.github.com/advisories` | 可选 `GITHUB_TOKEN` | 匿名 60 次/小时；部分公告改发 4.0 |
| NVD | `GET services.nvd.nist.gov/rest/json/cves/2.0` | 可选 `NVD_API_KEY` | 只按 CVE；匿名 5 次/30 秒；无包坐标 |
| CISA KEV | CISA 官方 JSON | 无 | 只有 CVE 与加入日期；必须整目录快照 |
| CNNVD | `POST cnnvd.org.cn/cnnvdweb/**` | 前端游客 appid + `/tourist/sign` | 匿名只有最新 20 条，分页检索需登录，无 CVSS |

细节、字段映射和样本来源见 [`DATA_SOURCES.md`](DATA_SOURCES.md)。CNNVD 的签名串是 `POST + "/cnnvdweb" + path + 时间戳 + 随机数`，请求体不参与；`Referer` 必填；服务端对“签名错”和“路径不存在”都返回 `5111`，排障时先用 `hotVulNewList` 做健康检查。

## 5. 关键设计决策

1. **按显式别名去重**：只用来源给出的 `source_id`/`aliases` 做连通分量，包名相同不算同一漏洞；CVE 冲突时分组并打 `warnings`。
2. **缺失评分不猜**：`8 × CVSS 3.1 + 20 × KEV`；完全没有 3.1 时回退 3.0；4.0/v2 不参与；缺分或缺 KEV 状态为 `needs_review`。
3. **三级范围**：包级（OSV/GHSA）、目录级（CNNVD/KEV）、CVE 级（NVD），由 `sync.py` 统一编排，单源失败不影响其他来源。

完整理由见 [`DECISIONS.md`](DECISIONS.md)。

## 6. 发布与协作

- 分支：`main`（稳定）、`feat/a-source-adapters`（A 的历史分支）、`feat/c-scoring-cli`（C 模块）、`feat/v0.1.0`（集成，对应 PR #2）。
- PR #2 已通过 CI（run 46854378535），`mergeable_state=clean`，审查人已请求 `Ryllis-y`、`matt387735`。
- 合并后建议：删除已合并的 `feat/v0.1.0`、`feat/c-scoring-cli`，`main` 上确认 `v0.1.0` 标签指向合并提交，Release 自动保留。
- 新增改动的流程仍按 `CONTRIBUTING.md`：Issue → 分支 → PR → CI → 队友审查 → 合入。

## 7. 未完成事项

完整清单（含验收标准、建议负责人、依赖关系）见 [`BACKLOG.md`](BACKLOG.md)；下面只列最关键的几项。

| 事项 | 影响 | 建议 |
| --- | --- | --- |
| PR #2 尚未合并 | `main` 上还没有五源与 CLI | 请一位队友审查后合并，再删临时分支 |
| CNNVD 只有最新 20 条 | 无法枚举全库，覆盖率受限 | 申请官方 OpenAPI（`/cnnvdweb/2.0/openapiManger/*`）或走数据合作 |
| NVD CPE 未并入 `affected` | 包级查询不含 CPE 产品命中 | 若课程要求，再设计 CPE→生态的映射，属接口变更 |
| 只发 CVSS 4.0 的公告不计分 | 部分条目停在 `needs_review` | 需要 4.0 计算器或等来源补 3.x，属契约变更 |
| 每次同步全量重建聚合 | 数据量大时变慢 | 改为增量聚合；现有规模（<2k 条）无感 |
| KEV/CNNVD 全目录条目进入导出 | 默认报告噪音大 | 按包导出，或按 BACKLOG D4 增加 `--only-packages` |

已完成的基础设施（本轮补齐）：MIT `LICENSE`、`0.1.0` 版本号、console script、3.11/3.12 CI 矩阵、五个 GitHub Issue（#3–#7）、Release 报告样例、已注册并跑通的本机计划任务。

## 8. 接手第一天

- [ ] `git clone` 后跑 `python -m unittest discover -s tests -v`，确认 99 个测试通过
- [ ] 跑一次 `demo`，对照 `tests/fixtures/expected-report.json` 理解输出结构
- [ ] 读 [`API.md`](API.md) 的 `SourceRecord` / `Vulnerability` / 评分三节
- [ ] 用两个包跑一次真实 `sync`，看五个来源的 `ok/failed` 输出
- [ ] 用 `query --package` 与 `export --package` 检查报告排序
- [ ] 读 [`RUNBOOK.md`](RUNBOOK.md) 的退出码与排障表
- [ ] 确认 PR #2 状态与审查意见，处理合并

## 9. 排障索引

| 现象 | 处理 |
| --- | --- |
| `ModuleNotFoundError: vuln_aggregator` | 没设 `PYTHONPATH=src`，或不在仓库根目录 |
| `sync` 全部 `unavailable` | 适配器模块缺失（分支未合并）或 `PYTHONPATH` 不对 |
| 某来源 `kind=rate_limited` | 等配额；配 `GITHUB_TOKEN` / `NVD_API_KEY` |
| 某来源 `kind=auth` | 令牌失效，或 CNNVD 游客签名被站点调整 |
| `database is locked` | 另一个进程在写同一个 SQLite |
| 报告里大量 `needs_review` | 缺 CVSS 3.x 或没有完整 KEV 快照；先跑 `--source cisa_kev` |
| `export` 出现大量无包条目 | KEV/CNNVD 的全目录条目；按包导出加 `--package` |

## 10. 合规与凭据

- 仓库不保存任何令牌；`GITHUB_TOKEN`、`NVD_API_KEY` 从环境变量或 CI Secrets 注入。
- 测试样本是公开接口响应裁剪后的结构样本，不含个人信息。
- 批量抓取前确认各站点 robots 与服务条款；CNNVD 正式使用建议申请官方授权。
- 发布 Release 或公开数据快照前，先落实许可证与来源署名要求。
