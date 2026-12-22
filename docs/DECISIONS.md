# 设计决策记录

记录两个影响实现取舍的真实决策，便于答辩和后续维护追溯。契约字段见 [API.md](API.md)。

## 1. 按“显式别名”去重，而不是按包名或文本相似度

**背景**：同一个漏洞在 OSV 里叫 `PYSEC-…`、在 GitHub Advisory 里叫 `GHSA-…`，只有 CVE 编号相同；反过来，同一个包的不同漏洞包名完全相同。两条记录包名相同，既不能证明是同一个漏洞，也不能证明不是。

**选择**：只用来源明确给出的标识符（`source_id` 与 `aliases`）做连通分量合并；一个连通分量里出现多个 CVE 时按 CVE 分组，未确认归属的记录单独保留，有歧义的别名不输出为“已确认等价”。同一来源的重复修订按 `updated_at` 取最新。

**放弃的方案**：
- 用包名 + 版本范围推断同一性——会把同一包的不同漏洞误合，且冲突时无法回溯；
- 用描述文本相似度——结果不可解释，换一批样本结论就变。

**代价**：没有别名的记录不会合并，可能留下重复项；冲突时保守分开，需要人工看 `warnings`（`conflicting_cve_aliases`、`conflicting_fixed_versions`、`differing_version_ranges`、`conflicting_cvss_scores`、`conflicting_cvss_vectors`）。

**证据**：`merge.py`、`tests/test_merge.py`、API.md 的“合并规则”。

## 2. 缺失评分不猜：缺可用 CVSS 基准分或 KEV 状态即 `needs_review`

**背景**：五个来源的评分信息并不齐整。OSV 的 `severity` 常常只有向量没有分数；GitHub 已开始发 CVSS 4.0；NVD 历史记录里有 3.0；CNNVD 只有“超危/高危”这类文本等级；KEV 只有在拿到完整目录时才能证明“未收录”。

**选择**：CVSS 3.1 优先，其次 3.0；均无有效分数时采用来源公布的 4.0 数字基准分，报告中标注 `cvss_version`。只有 4.0 向量、v2 或 CNNVD 文本等级时保持 `needs_review`。KEV 状态必须是已知的 true/false，否则同样不计分：`priority_score = 8 × 基准分 + 20 × KEV`，否则 `priority_score = null`、`status = needs_review`，排序时排在已评分项之后。4.0 向量不使用 3.x 公式推算，v2 不参与计分。

**放弃的方案**：
- 把 4.0/3.0 换算成 3.1——不同版本不可比，换算规则也没有权威依据；3.0 只作为 3.1 缺失时的同族回退，不做折算；
- 把 CNNVD 等级映射成分数——文本等级没有公开的量化口径，属于伪造 CVSS；
- KEV 未知按 `false` 处理——会把“可能已被在野利用”的漏洞排到后面，风险方向错误。

**代价**：一部分条目没有排序分，需要人工复核；上游只发 4.0 向量而没有数字分数时，`needs_review` 比例会上升。3.0 回退让“只发 3.0 的老公告”重新可排序，代价是同一批报告里可能同时出现 3.1、3.0 与 4.0 三种口径，因此必须记录 `cvss_version` 以便追溯。

**证据**：`scoring.py`、`tests/test_scoring.py`、`docs/RUNBOOK.md` 的“评分规则”。
