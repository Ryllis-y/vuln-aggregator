# 数据来源与采集范围

目前实现 OSV 和 GitHub Advisory 的 PyPI 包集合快照。调用者为两个适配器提供相同的 `SyncScope`，两份 `SourceBatch` 可直接交给聚合模块。两个适配器各自翻页，任一页失败会报告整批失败，以便同步模块保留上一版结果。

| 来源 | 输入与输出 | 上游资料 |
| --- | --- | --- |
| OSV | 每个配置的 PyPI 包调用 `POST /v1/query`。保留上游公告 ID、等价 ID、版本事件、显式版本、撤回时间及引用。上游仅给 CVSS 向量时，数值保留为空。 | [查询接口](https://google.github.io/osv.dev/post-v1-query/) · [OSV 数据结构](https://ossf.github.io/osv-schema/) |
| GitHub Advisory | 每个配置的 PyPI 包查询全局已审查公告。保留 GHSA、CVE 别名、受影响版本表达式和修复版本。调用者可以按需传入只用于公开公告查询的 `token`。 | [全球安全公告接口](https://docs.github.com/en/rest/security-advisories/global-advisories) |

下一阶段接入 NVD 的 CVSS、CISA KEV 快照，以及 CNNVD 官方渠道。CNNVD 的首批实际数据范围和获取权限以小组确认结果为准。

仓库的离线样本使用合成记录。公开发布真实样本或下载快照前，逐一核对上游授权和署名要求。访问凭据由调用者从本地环境传入。
