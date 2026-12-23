# 多源开源漏洞数据聚合 API

《开源软件开发导论》课程项目，实践题目 5-1。本文定义首版开发契约，适用于 Python 模块接口、CLI 和 JSON 报告。状态为设计草案，命令和函数签名是团队要实现的目标。

## 首版范围

使用 Python 3.11+ 和 SQLite。先用少量 PyPI 包及约定的 CVE 样本验证整个流程，交付时覆盖 OSV、GitHub Advisory、NVD、CISA KEV、CNNVD 五个来源。版本范围首版保留原始语义，CLI 可以按包查询相关公告。项目暂定以本地 CLI 为用户入口。

## 模块接口

| 接口 | 实现方与调用方 | 约定 |
| --- | --- | --- |
| `fetch(scope: SyncScope) -> SourceBatch` | A 实现，C 调用 | 每个来源独立采集，返回完整的一批归一化记录。适配器内部处理分页及有界重试。 |
| `apply_batch(batch: SourceBatch) -> ImportSummary` | B 实现，C 调用 | 在一个 SQLite 事务中写入来源记录、更新聚合结果及该范围的成功检查点。重复导入同一批不会产生重复记录。 |
| `query(ecosystem: str \| None = None, package: str \| None = None) -> list[Vulnerability]` | B 实现，C 调用 | 返回聚合结果。若同时传入生态与包名，两个条件须匹配同一条受影响包记录。 |
| `get_sync_state(source: str, scope_key: str) -> SyncState \| None` | B 实现，C 调用 | 返回对应来源及采集范围的最后一次成功检查点。首次运行返回 `None`。 |
| `score(vuln: Vulnerability) -> PriorityScore` | C 实现 | 按首版规则评分并给出依据。只读取聚合对象，便于直接用样本测试。 |

### 同步请求与返回

- `SyncScope` 包含 `scope_key`、`ecosystem`、`packages`、`cve_ids`、`since`、`until`。`scope_key` 由采集范围配置稳定生成，范围变更时使用新键。时间统一为 UTC，`since` 可为空，`until` 在本次同步开始时固定。包名与 CVE 清单按适配器的采集范围指定。
- `SourceBatch` 包含 `source`、`scope_key`、`mode`、`through`、`records`。`through` 表示此次成功覆盖至何时。`mode` 为 `incremental`（写入变更记录）或 `snapshot`（替换相同来源和范围的旧快照）。两种模式由适配器声明。CISA KEV 使用完整目录快照。快照移除旧记录前，检查该来源记录是否仍属于另一个采集范围。
- `ImportSummary` 返回 `inserted`、`updated`、`removed`、`unchanged`，均统计来源记录。`SyncState` 返回 `through` 与 `last_success_at`。首次同步后，由 C 读取检查点发起下一次同步。快照来源继续拉取完整快照，增量来源可回读少量重叠时间，由入库幂等消化重复记录。
- 采集失败抛出 `SourceFetchError`，包含 `source`、`kind`、`retryable`，以及适合日志的 `message`。建议类型 `timeout`、`rate_limited`、`auth`、`invalid_response`、`unavailable`。分页中断视为本批失败。来源失败时继续处理其他来源，保留失败来源此前的数据和检查点。

## 数据模型

### 单源记录 SourceRecord

| 字段 | 类型 | 约定 |
| --- | --- | --- |
| `source` | 字符串 | `osv`、`ghsa`、`nvd`、`cisa_kev` 或 `cnnvd`。 |
| `source_id` | 字符串 | 来源内公告编号。与 `source` 组成记录键。 |
| `aliases` | 字符串数组 | 来源明确提供的等价编号，例如 CVE、GHSA 或 OSV ID。 |
| `affected` | 对象数组 | 每项包含 `ecosystem`、`package`、`ranges`、`fixed_versions`。`ranges` 用 `kind: events` 保存原始版本事件，或用 `kind: expression` 保存版本表达式。 |
| `cvss` | 对象数组 | 每项含 `version`、`vector`、`score`。缺失字段可用 `null`，保留各来源给出的评分信息。 |
| `references` | 字符串数组 | 上游公告与参考链接。 |
| `fix_references` | 可选字符串数组 | 上游明确标注的修复链接，必须来自同一条记录的 `references`。旧记录可以省略。 |
| `updated_at` | UTC 时间字符串或 `null` | 上游更新时间。 |
| `withdrawn_at` | UTC 时间字符串或 `null` | 上游明确撤回时填写。撤回记录保留用于追溯，从有效聚合结果排除。 |

未知或不可适用的列表字段用 `[]`。包级采集支持 `PyPI` 和 `npm`。A 规范化包名和 ID，B 使用相同规则处理 CLI 过滤值。KEV 条目通过 `source = cisa_kev` 和 CVE 关联，`affected` 可为空。报告保留来源和引用，运行时取得的原始数据按各上游条款处理。

### 聚合结果 Vulnerability

- `canonical_id` 采用明确关联的 CVE。没有 CVE 时，使用稳定的 `来源:原始编号` 作内部 ID。`aliases` 保留其他确认等价的编号。
- `sources` 按规范化后的 `(source, source_id)` 列出公告证据，不按来源名称单独去重。同一 CVE 可以同时包含 OSV 中的 GHSA 编号、PYSEC 编号及 GitHub Advisory 中的 GHSA 编号；这表示三份公告证据，不是三条漏洞。重复导入相同公告只保留最新有效记录。展示时使用 `source:source_id` 区分证据；按来源统计时可另行统计不同的 `source` 值。
- `affected` 保留各公告和各包的版本证据，每项增加 `source` 和 `source_id`，便于看见冲突。即使修复版本相同也不得丢失证据归属。
- `cvss` 保留所有可用的版本、分数和向量，每项同样带来源。`references` 为去重后的引用列表。`warnings` 记录字段冲突或别名归属不明确的问题。
- `fix_prs` 与 `fix_commits` 是排序、去重后的 GitHub 修复 PR 和修复提交 URL 数组，缺失时为 `[]`。聚合只使用当前有效公告明确标记的证据。仓储查询还会加入按修复提交核验并缓存的 PR。原始 `references`、风险分数和排序均不受影响。
- `kev` 为 `true`、`false` 或 `null`。有 CVE 命中最新成功的完整 KEV 快照时为 `true`，确认完整快照且所有匹配 CVE 均未收录时为 `false`。缺少可匹配的 CVE 或完整快照时为 `null`。`kev_as_of` 记录采用的快照时间。

### 合并规则

1. 相同 CVE 或可信的显式别名用于识别同一漏洞。同一漏洞涉及多个包时，各包分别保留版本范围。
2. 包名用来校验和组织受影响项。仅包名相同的两条记录继续独立。遇到互相矛盾的 CVE 归属时，保留各自记录并加冲突标记，未确认归属的记录单独保留。
3. 保存每条来源记录的身份。同一来源对同一记录的后续更新替换旧版本。跨来源对版本范围或修复版本的不同说法并存，避免将冲突版本表示成一致结论。

## 评分与排序

`priority_score = 8 × 选定 CVSS 基准分 + 20 × KEV`。首版评分区间为 0 至 100，保留一位小数。KEV 为 `true` 时取 1，为 `false` 时取 0。有多条有效 CVSS 3.1 分数时，按 NVD、GHSA、OSV、CNNVD 选择来源，同一来源取较高分并记录向量。两项输入齐全时，`status` 为 `scored`。没有可用基准分或 KEV 缺失时，`priority_score` 为 `null`，`status` 为 `needs_review`。同分按 `canonical_id` 排序，待核验项排在有分项之后。

优先有效的 CVSS 3.1，其次 3.0，最后采用来源明确发布的 CVSS 4.0 数字基准分（0–10）。4.0 仅有向量时不使用 3.x 公式推算；v2 与 CNNVD 文本等级同样不补分。报告记录实际选用的 `cvss_version`、来源和向量，不做版本间折算。

例如 CVSS 3.1 基准分为 `7.6`，且 KEV 已收录，优先级为 `80.8`。JSON 报告记录采用的 CVSS 来源与 KEV 状态。

### 每日同步、结构化日志和导出

- `sync --log-file PATH` 可追加 JSON Lines 日志；`daily` 默认启用日志（`data/sync-runs.jsonl`）且要求至少一个 `--package`。`daily` 接收与 `sync` 相同的来源、生态、包和 NVD 上限参数，并在全部选定来源成功后向 `--report-dir` 逐包写入报告。
- 每行 JSON 包含 `schema_version`、`command`、`mode`、`trigger`、真实 UTC `started_at` / `finished_at`、`duration_seconds`、`exit_code`、逻辑批次截止时间 `until`、`ecosystem`、`packages`、`requested_sources`、`sources`、`reports`、`error`。日志中的 `mode=offline_fixture` 表示通过测试注入适配器而非在线请求。
- 每个来源状态（`ok`、`failed`、`unavailable`、`skipped`）附 `scope_key`、同步前的 `since`、写入后实际保存的 `through`、耗时、导入摘要/错误分类；未访问的来源检查点为 null。下次同范围请求使用上一次成功的 `through`，失败不推进；快照型适配器仍可全量采集。检查点不意味着该来源的完整全球覆盖。
- 出口码 0 为选定来源成功或有理由跳过，1 为运行失败/不可访问，2 为参数用法错误。不可启动（无解释器、日志目录不可写）须查看 Windows 任务历史及退出码；不伪造日志。
- `export --only-packages` 仅排除没有受影响包证据的记录，默认行为仍导出全部条目；`--ecosystem`、`--package` 可组合筛选。报告 schema 1.0 不变，每个文件以原子替换方式更新。日志、数据库和报告文件必须不同。

## CLI 与 JSON 报告

### 修复 PR

- `sync` 和 `daily` 默认采集公告标明的修复链接。加上 `--resolve-fix-prs` 后，所选来源同步成功时，再尝试核对已知修复提交。按指定包和显式 CVE 的并集筛选，无筛选条件时使用库内全部有效记录。核验限额、缓存和异常处理见[数据来源说明](DATA_SOURCES.md#修复-pr-的核验规则)。
- `query` 按行显示 `fix_pr=<URL>`。`query --json`、`export`、`daily` 和离线 `demo` 都输出 `fix_prs` 与 `fix_commits`。`query` 和 `export` 可加 `--only-fix-prs`，在应用 `--limit` 之前排除没有修复 PR 的记录。
- 旧库缺少链接类型时两个数组均为空。按原包名和生态重新同步可补齐来源标记，无需清库。可选表 `fix_pr_cache` 在首次保存查找结果时创建，数据库版本仍为 1。报告沿用 1.0，读取早期报告时可将两个新增字段的缺省值设为 `[]`。

### 基本命令

项目配置指定 SQLite 路径、包与 CVE 样本范围。以下命令名为首版契约。

```bash
python -m vuln_aggregator sync --source all
python -m vuln_aggregator query --ecosystem PyPI --package demo-package
python -m vuln_aggregator export --ecosystem PyPI --output report.json
```

`sync --source` 可指定一个来源或 `all`。`query` 和 `export` 使用当前 SQLite 数据，按优先级排序。`export` 写 UTF-8 JSON，包含 `schema_version`、`generated_at` 和 `items`。退出码 `0` 为成功（含查询结果为空），`1` 为运行失败或同步部分失败，`2` 为 CLI 参数错误。同步部分失败时，终端逐个来源打印结果。

## 开工样本

以下编号、包名、时间和链接均为合成样本。A 可用前两条验证映射，B 用它们验证合并，C 用聚合结果验证排序和导出。

### A 输出的两条单源记录

```json
[
  {
    "source": "osv",
    "source_id": "PYSEC-2099-1",
    "aliases": ["CVE-2099-9001"],
    "affected": [{"ecosystem": "PyPI", "package": "demo-package", "ranges": [{"kind": "events", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}], "fixed_versions": ["1.2.0"]}],
    "cvss": [],
    "references": ["https://example.com/osv/demo-1"],
    "updated_at": "2099-01-01T00:00:00Z",
    "withdrawn_at": null
  },
  {
    "source": "ghsa",
    "source_id": "GHSA-2222-3333-4444",
    "aliases": ["CVE-2099-9001"],
    "affected": [{"ecosystem": "PyPI", "package": "demo-package", "ranges": [{"kind": "expression", "expression": ">=1.0.0,<1.2.0"}], "fixed_versions": ["1.2.0"]}],
    "cvss": [{"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "score": 7.5}],
    "references": ["https://example.com/ghsa/demo-1"],
    "updated_at": "2099-01-01T00:00:00Z",
    "withdrawn_at": null
  }
]
```

### C 输出的报告示例

B 向 C 提供除 `priority` 外的条目字段。C 加入评分后形成以下报告示例。此时两条公告合并为一项，尚无成功的 KEV 快照，评分标记为待核验。

```json
{
  "schema_version": "1.0",
  "generated_at": "2099-01-02T00:00:00Z",
  "items": [
    {
      "canonical_id": "CVE-2099-9001",
      "aliases": ["GHSA-2222-3333-4444", "PYSEC-2099-1"],
      "sources": [{"source": "ghsa", "source_id": "GHSA-2222-3333-4444"}, {"source": "osv", "source_id": "PYSEC-2099-1"}],
      "affected": [
        {"source": "ghsa", "source_id": "GHSA-2222-3333-4444", "ecosystem": "PyPI", "package": "demo-package", "ranges": [{"kind": "expression", "expression": ">=1.0.0,<1.2.0"}], "fixed_versions": ["1.2.0"]},
        {"source": "osv", "source_id": "PYSEC-2099-1", "ecosystem": "PyPI", "package": "demo-package", "ranges": [{"kind": "events", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]}], "fixed_versions": ["1.2.0"]}
      ],
      "cvss": [{"source": "ghsa", "source_id": "GHSA-2222-3333-4444", "version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "score": 7.5}],
      "references": ["https://example.com/ghsa/demo-1", "https://example.com/osv/demo-1"],
      "fix_prs": [],
      "fix_commits": [],
      "kev": null,
      "kev_as_of": null,
      "warnings": [],
      "priority": {"priority_score": null, "status": "needs_review", "cvss_version": "3.1", "cvss_score": 7.5, "cvss_source": "ghsa", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "kev": null}
    }
  ]
}
```


## B 模块实现与交接

共享数据仍采用 `TypedDict` 和普通 JSON 对象，字段保持兼容 A 的适配器与 C 的评分、CLI。具体实现为 `vuln_aggregator.storage.Repository`；`models.Repository` 继续作为调用方可使用的协议类型。

```python
from vuln_aggregator.storage import Repository

with Repository("vulnerabilities.sqlite3") as repository:
    summary = repository.apply_batch(batch)
    items = repository.query(ecosystem="pypi", package="Demo_Package")
    state = repository.get_sync_state("osv", batch["scope_key"])
```

- `Repository(path=":memory:")` 支持内存库或文件路径；文件的父目录须已存在。上下文退出时关闭连接，也可显式调用 `close()`。
- `normalize_identifier` 去除编号首尾空白并转大写。`normalize_ecosystem` 忽略 PyPI 和 npm 的大小写，并统一为 `PyPI` 和 `npm`。`normalize_package` 对 PyPI 使用小写，并把连续 `-`、`_`、`.` 归一为 `-`。npm 等其他生态的包名只去除首尾空白。写入、合并和查询使用相同规则，版本表达式及版本事件保持原文。
- 时间接受带时区的 ISO 8601 字符串，统一输出 UTC 的 `Z` 形式；无时区时间拒绝写入。同一来源记录的较旧 `updated_at` 不覆盖较新版本，已有更新时间时也不被未知时间覆盖。重复记录按规范化后的 `(source, source_id)` 计数。
- `inserted`、`updated`、`unchanged` 统计本批去重后的来源记录。快照取消一个范围的引用、但记录仍属于其他范围时，`removed` 为 0；最后一个范围移除、实际删除来源记录时才计为 1。增量空批保留旧记录，快照空批清空本范围。
- 混合来源的批次、非法模式、重复编号且内容互相矛盾的批次，以及会使本来源/范围检查点回退的批次均抛出 `ValueError`。其他无效结构也可能抛出 `KeyError` 或 `TypeError`。数据库错误原样抛出供同步编排记录。失败不会推进任何成功检查点。
- SQLite 保存来源记录、范围引用、聚合结果、检查点和最新完整 KEV 快照。`BEGIN IMMEDIATE` 串行化写入；来源增删改、派生索引及聚合结果更新、KEV 快照及成功检查点在一个事务内提交或全部回滚。写入异常解除后可以用同一批数据重试，检查点从上一次成功值继续。
- 普通批次按变更记录在更新前、更新后所涉及的显式别名连通分量增量重算，包含别名连接、分裂、撤回与删除；不改变未受影响的条目。重复输入不重算。首次导入、旧库迁移或有效 KEV 目录变化时全量重建，因为完整目录的时间及否定证据可能影响全部条目。
- 撤回记录仍保存于来源表及其范围引用中，但不用于有效聚合、别名连通或评分证据。后续更高版本可恢复有效状态。快照删除时按范围生命周期清理记录。
- `query()` 返回按 `canonical_id` 排序的独立 JSON 对象；两个筛选条件必须命中同一个受影响包。它不执行优先级评分，C 可对结果调用 `score` 后排序。只含 KEV 证据、没有包信息的条目不会命中包筛选。

### 冲突与 KEV 约定

`warnings` 是稳定、可用于展示的代码列表：

| 代码 | 含义 |
| --- | --- |
| `conflicting_cve_aliases` | 别名连通分量涉及多个 CVE；按明确 CVE 分组，未确认归属的记录独立，歧义别名不输出为已确认等价编号。 |
| `conflicting_fixed_versions` | 同包的非空修复版本集合不同。 |
| `differing_version_ranges` | 同包、同种表示方式的版本范围不同，须人工比较；不表示已证明语义互斥。 |
| `conflicting_cvss_scores` | 同一 CVSS 版本给出了不同分数。 |
| `conflicting_cvss_vectors` | 同一 CVSS 版本给出了不同向量。 |

不会尝试把版本事件换算成表达式，或证明两个范围等价；各项证据及来源并存。一个记录同时声称多个 CVE 时，使用内部 ID，避免随机选取 CVE。

CISA KEV 批次必须声明 `snapshot`，由适配器保证它是完整目录。仓储不能仅凭批次字段验证上游分页完整性。采用所有成功 KEV 批次中 `through` 最新的目录；较旧的其他范围快照不会覆盖它，也不会把旧 KEV 来源证据带回有效结果。空完整目录能够确认未收录。目录中的多 CVE 歧义记录不能用于证明这些 CVE 已收录或未收录，匹配结果保持未知并保留快照时间。

离线调用 `aggregate(records, kev_snapshot=complete_batch)` 可使用同样的 KEV 规则；未提供完整快照时不推断 KEV 的否定状态。

### 合成样本与验证

[来源批次](../tests/fixtures/source-batches.json) 包含原有 OSV、GHSA 两条输入及空的完整 KEV 目录；[聚合结果](../tests/fixtures/expected-vulnerabilities.json) 不含 C 的 `priority`，可直接用于评分与查询联调。两条输入合并为一个 CVE，保留两个来源及两份版本证据，KEV 为 `false`。这些编号、包、链接和时间均为合成数据。

在仓库根目录执行 README 测试命令。`tests/test_merge.py`、`tests/test_storage.py` 与 `tests/test_b_acceptance.py` 覆盖 SQLite 写入异常、原检查点不变、重新打开旧库和同批重试成功，以及增量结果与全量聚合一致。`tests/test_fix_links.py` 和 `tests/test_github_pr.py` 覆盖修复证据、旧库读取、缓存及离线导出。

### SQLite 版本与备份

- `PRAGMA user_version = 0` 为旧版库。打开时在一个事务中建立并回填派生别名索引及成员索引，保留所有来源记录、范围引用和成功检查点，完成后设为 `1`。
- `user_version = 1` 为当前库。未知的未来版本直接拒绝打开，不进行降级或自动覆盖。数据库版本与报告的 JSON `schema_version` 独立演进。
- 升级前使用 SQLite 在线备份工具保存原库：`python -m vuln_aggregator.backup_db vulnerabilities.sqlite3 backup.sqlite3`（按 README 设置 `PYTHONPATH`）。目标必须是不存在的文件，备份完成后执行完整性检查。
- 恢复时先停止同步及计划任务并保留当前数据库，使用备份工具把原始备份复制到不存在的恢复路径，再运行 `query --db restored.sqlite3`；确认数据和检查点后再切换配置。旧版本程序不得写入已迁移的库；需要回退时使用迁移前备份。

完整验收步骤、真实公告裁剪样本和性能记录见 [B 模块验收](B_ACCEPTANCE.md)。
