# B 模块最终验收：聚合正确性与数据恢复

对应 [Issue #5](https://github.com/Ryllis-y/vuln-aggregator/issues/5) 的 E1、E4、E6。基于上游 `main`（`211f505`）增量修改 B 模块，保持 A 的适配器接口及 C 的 CLI、评分、报告结构不变。

## 1. 实现与边界

- 数据质量：以显式编号/别名而非包名识别漏洞。报告的 `sources` 采用规范化后的 `(source, source_id)` 作为证据键；同一来源的不同公告保留，重复导入相同公告不增行。版本范围、修复版本、引用均可追溯到对应公告。
- 增量聚合：在事务内维护 `aggregation_inputs`、`aggregation_identifiers`、`aggregation_members` 三张派生表。先求变更节点在旧别名图中的闭包，再替换节点、寻求新图闭包，删除受影响的旧聚合结果，将交叠闭包交给原聚合器重算。这同时处理新连接、旧连接断开、冲突分组、撤回和快照删除。
- 普通重复导入不重算，未受影响的结果不改写。首次导入、旧库迁移以及有效 KEV 全量快照变化时仍做全量重建；KEV 的完整目录时间与否定证据可能影响所有 CVE。
- 库版本使用独立的 `PRAGMA user_version`。旧库 0 自动迁移到 1，回填派生表，不修改来源记录或检查点。拒绝打开未知未来版本。报告 `schema_version` 保持 `1.0`。
- 数据库备份使用 SQLite backup API，复制过程中即使原库正在使用，也不会直接拷贝未提交的数据或漏掉 WAL 中已提交的页。备份目标不得已存在，结束后验证完整性。

## 2. 固定样本验收结果

2026-12-22，Windows / Python 3.11.9 / SQLite 3.45.1，空白临时数据库，全部离线。

| 验收项 | 观察结果 | 结果 |
| --- | --- | --- |
| 同一 CVE 的多源公告合并 | CVE-2024-35195 合并为 1 条，保留 OSV 两份公告及 GHSA 一份公告 | 通过 |
| 同一包的不同漏洞独立 | 加入同包合成对照漏洞后，包级查询为 2 条 | 通过 |
| 版本、来源追溯 | 三个原始公告键、三个引用、三份修复版本 2.32.0 证据保留 | 通过 |
| 相同批次导入两次 | 两轮后均为 4 条来源记录、2 条聚合记录；第二轮 unchanged 共 4 条 | 通过 |
| 在检查点写入时模拟故障 | SQLite 触发器中止事务，旧查询、来源表、范围表、派生表、聚合表均保持原值 | 通过 |
| 重新打开数据库查询 | 故障后重新连接仍得到旧结果，失败来源 through 保持 2099-01-01，其他来源检查点不变 | 通过 |
| 删除故障触发器后同批重试 | inserted=1、updated=1；成功后来源记录 3 条、聚合记录 2 条，through 推进至 2099-01-02；再次重试不增加记录 | 通过 |
| 别名图更新及 KEV 快照更新 | 连接、分裂、冲突、撤回以及 KEV 三态更新均与全量聚合逐条相同 | 通过 |
| 旧库迁移、备份恢复 | 迁移及备份恢复后原记录和检查点一致，备份不被覆盖，未知未来版本被拒绝 | 通过 |

验收覆盖见 `tests/test_b_acceptance.py`。其中 `b-real-source-records.json` 是根据下列公开公告在 2026-12-22 手工裁剪并归一化的最小证据集（非完整 API 响应）；保留明确的编号、版本边界、证据链接，省略无关正文及 CVSS。对照漏洞、失败日期均为合成测试数据，不是新增真实漏洞。

- [OSV: GHSA-9wx4-h78v-vm56](https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56)
- [OSV: PYSEC-2026-1873](https://osv.dev/vulnerability/PYSEC-2026-1873)
- [GitHub Advisory: GHSA-9wx4-h78v-vm56](https://github.com/advisories/GHSA-9wx4-h78v-vm56)

全库测试实测：`Ran 106 tests in 3.770s — OK`（包含原有 99 项与新增 7 项）。

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
python -m unittest discover -s tests -p test_b_acceptance.py -v
python -m vuln_aggregator demo
```

## 3. 十万条记录性能实验（E1）

同一台 Windows 机器，Python 3.11.9、SQLite 3.45.1，两个独立临时 SQLite 文件。生成 100,000 条独立 CVE 的合成来源记录，首次导入后更新其中 100 条，再重复导入同一更新批次。基线使用首版每次成功导入全表读取、聚合并重写的实现；增量版本使用本次派生索引。只计 `apply_batch` 的墙钟耗时，测试数据构造不计入更新及重放耗时。

| 操作 | 全量基线 | 增量版本 |
| --- | ---: | ---: |
| 首次导入 100,000 条（含初始样本构造） | 40.7985 s | 16.1399 s |
| 更新 100 条 | 16.6756 s | 0.0371 s |
| 重复导入 100 条 | 8.9380 s | 0.0108 s |
| 最终来源记录数、聚合记录数 | 100,000 / 100,000 | 100,000 / 100,000 |

两者按 canonical_id 排序后的全部聚合行 SHA-256 完全一致：
`f903809758474706fa705ca88bbf675b4a67a8d59d3437b68d39addd5d069bc8`。
这是一次合成、稀疏更新场景实测，不是线上吞吐保证；首次导入与全量 KEV 更新不属于增量加速目标，运行时间受缓存和机器负载影响。新增索引占用额外磁盘空间。

复现：

```powershell
$env:PYTHONPATH = "src"
python scripts/benchmark-storage.py --size 100000 --updates 100
```

## 4. 备份、恢复及版本迁移（E6）

在仓库根目录设置 `PYTHONPATH=src` 后执行：

```powershell
$env:PYTHONPATH = "src"
python -m vuln_aggregator.backup_db vulnerabilities.sqlite3 backup-before-upgrade.sqlite3
python -m vuln_aggregator.backup_db backup-before-upgrade.sqlite3 restored.sqlite3
python -m vuln_aggregator query --db restored.sqlite3 --package requests
```

查询会打开并可能自动迁移恢复副本，原始备份不受影响。恢复时停止定时任务与同步进程，保留现有数据库并切换 `--db` 到确认过的备份副本，不覆盖正在使用的库。重试同步应复用原范围键，以便沿用恢复的检查点。

API 约定见 [API.md](API.md)。最终联调可直接消费既有的 `query`、`export`；不需要 A、C 调整接口。
