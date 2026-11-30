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
| `updated_at` | UTC 时间字符串或 `null` | 上游更新时间。 |
| `withdrawn_at` | UTC 时间字符串或 `null` | 上游明确撤回时填写。撤回记录保留用于追溯，从有效聚合结果排除。 |

未知或不可适用的列表字段用 `[]`。生态首版用 `PyPI`。A 规范化包名和 ID，B 使用相同规则处理 CLI 过滤值。KEV 条目通过 `source = cisa_kev` 和 CVE 关联，`affected` 可为空。报告保留来源和引用，运行时取得的原始数据按各上游条款处理。

### 聚合结果 Vulnerability

- `canonical_id` 采用明确关联的 CVE。没有 CVE 时，使用稳定的 `来源:原始编号` 作内部 ID。`aliases` 保留其他确认等价的编号。
- `sources` 列出来源及原始编号。`affected` 保留各来源和各包的版本证据，每项增加 `source` 和 `source_id`，便于看见冲突。
- `cvss` 保留所有可用的版本、分数和向量，每项同样带来源。`references` 为去重后的引用列表。`warnings` 记录字段冲突或别名归属不明确的问题。
- `kev` 为 `true`、`false` 或 `null`。有 CVE 命中最新成功的完整 KEV 快照时为 `true`，确认完整快照且所有匹配 CVE 均未收录时为 `false`。缺少可匹配的 CVE 或完整快照时为 `null`。`kev_as_of` 记录采用的快照时间。

### 合并规则

1. 相同 CVE 或可信的显式别名用于识别同一漏洞。同一漏洞涉及多个包时，各包分别保留版本范围。
2. 包名用来校验和组织受影响项。仅包名相同的两条记录继续独立。遇到互相矛盾的 CVE 归属时，保留各自记录并加冲突标记，未确认归属的记录单独保留。
3. 保存每条来源记录的身份。同一来源对同一记录的后续更新替换旧版本。跨来源对版本范围或修复版本的不同说法并存，避免将冲突版本表示成一致结论。

## 评分与排序

`priority_score = 8 × CVSS 3.1 基准分 + 20 × KEV`。首版评分区间为 0 至 100，保留一位小数。KEV 为 `true` 时取 1，为 `false` 时取 0。有多条有效 CVSS 3.1 分数时，按 NVD、GHSA、OSV、CNNVD 选择来源，同一来源取较高分并记录向量。两项输入齐全时，`status` 为 `scored`。CVSS 3.1 或 KEV 缺失时，`priority_score` 为 `null`，`status` 为 `needs_review`。同分按 `canonical_id` 排序，待核验项排在有分项之后。

例如 CVSS 3.1 基准分为 `7.6`，且 KEV 已收录，优先级为 `80.8`。JSON 报告记录采用的 CVSS 来源与 KEV 状态。

## CLI 与 JSON 报告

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
      "kev": null,
      "kev_as_of": null,
      "warnings": [],
      "priority": {"priority_score": null, "status": "needs_review", "cvss_version": "3.1", "cvss_score": 7.5, "cvss_source": "ghsa", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "kev": null}
    }
  ]
}
```
