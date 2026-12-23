# 数据来源与采集范围

五个来源各有一个适配器，调用者提供 `SyncScope`，适配器返回 `SourceBatch`。任一页/任一请求失败会报告整批失败，同步模块保留上一版结果与检查点。

| 来源 | 接口 | 认证 | 范围含义 | 模式 |
| --- | --- | --- | --- | --- |
| OSV | `POST https://api.osv.dev/v1/query` | 无 | 指定的 PyPI 或 npm 包的公告 | 快照 |
| GitHub Advisory | `GET https://api.github.com/advisories` | 可选 `GITHUB_TOKEN` | 指定的 PyPI 或 npm 包的 GitHub 审阅公告 | 快照 |
| NVD | `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=` | 可选 `NVD_API_KEY` | 一个 CVE | 增量 |
| CISA KEV | `GET https://www.cisa.gov/.../known_exploited_vulnerabilities.json` | 无 | 完整目录 | 快照 |
| CNNVD | `POST https://www.cnnvd.org.cn/cnnvdweb/**` | 站点前端游客签名 | 最新 20 条公告 | 增量 |

## 修复 PR 的核验规则

1. 保留 [OSV 的 FIX 引用](https://ossf.github.io/osv-schema/#references-field)、[NVD 的 Patch 标记](https://nvd.nist.gov/vuln/detail/CVE-2020-26137) 和 CNNVD 的 `officialPatchLink`。普通引用、讨论和公告库自身的修订只保留在 `references` 中。
2. 从带修复标记的引用中识别 GitHub 的 PR 链接和完整 40 位提交链接。直接来自公告的修复 PR 按来源标注收录，程序不单独核验这类 PR 的合并状态。其他代码托管平台暂不单列。
3. 可选的 `--resolve-fix-prs` 通过 [GitHub 的提交关联 PR 接口](https://docs.github.com/en/rest/commits/commits#list-pull-requests-associated-with-a-commit) 匿名查询。只接受同一仓库、已有合并时间且 `merge_commit_sha` 与修复提交完全相同的唯一 PR。一次最多核查 20 个提交。仅有分支内提交、仓库改名、返回多项匹配或无权访问时可能找不到对应 PR。
4. 首次核验优先于复查。命中结果在该 SQLite 库中复用，未命中可在 24 小时后重试。GitHub 限流、超时或连接中断时打印警告，保留已匹配的结果并继续生成报告。来源撤回或移除修复提交后，缓存中的关联随即停止显示。

## 五源验收记录

2026-12-21 19:55（UTC+8）从空库复核。OSV 和 GitHub Advisory 使用 PyPI 的 `requests`、`urllib3` 和 npm 的 `lodash`。NVD 按 CVE 补查两条，CISA KEV 验证完整目录，CNNVD 单独核验一条官网访客公告及详情。以下数量是当天快照。

| 来源 | 实测取得 | 字段与覆盖范围 |
| --- | --- | --- |
| OSV | PyPI 60 条，npm 10 条 | 包、受影响版本事件、修复版本、别名和引用。按包查询。 |
| GitHub Advisory | PyPI 30 条，npm 10 条 | 包、受影响版本表达式、首个修复版本和引用。按包查询审阅公告。 |
| NVD | 2 条 | 按 CVE 补充 CVSS 和引用。本次以 `--nvd-limit 2` 限定样本。 |
| CISA KEV | 完整目录 1,861 条 | CVE 编号、加入日期和 KEV 状态证据。 |
| CNNVD | 1 条，含 CVE 别名和补丁链接 | 仅复核访客可见范围的单条样本。站点提供 [漏洞 XML 信息获取接口说明](https://www.cnnvd.org.cn/)，完整历史覆盖需通过官方权限渠道。 |

导出的聚合结果为 `requests` 8 条、`urllib3` 22 条、`lodash` 10 条。`lodash` 报告包含 OSV 和 GitHub Advisory 两方证据，10 条都有来源明确给出的修复版本。

使用现有 CLI 复核 npm：

```bash
export PYTHONPATH=src
python3 -m vuln_aggregator sync --db npm-demo.sqlite3 --ecosystem npm --package lodash --source osv --source ghsa
python3 -m vuln_aggregator query --db npm-demo.sqlite3 --ecosystem npm --package lodash
python3 -m vuln_aggregator export --db npm-demo.sqlite3 --ecosystem npm --package lodash --output lodash-report.json
```

OSV 和 GitHub Advisory 对 npm 都使用 `npm` 生态标记。GitHub Advisory 对 PyPI 使用 `pip`，入库时统一为 `PyPI`。npm 的作用域、斜杠和包名中的符号按原样保留。[OSV 查询接口](https://google.github.io/osv.dev/post-v1-query/) · [GitHub 全局安全公告接口](https://docs.github.com/en/rest/security-advisories/global-advisories)

## 字段映射

| 归一化字段 | OSV | GHSA | NVD | CISA KEV | CNNVD |
| --- | --- | --- | --- | --- | --- |
| `source_id` | `id` | `ghsa_id` | `id`（CVE） | `cveID` | `cnnvdId` |
| `aliases` | `aliases` | `identifiers[].value` + `cve_id` | 空（自身即 CVE） | 空 | `cveId` |
| `affected` | 每个 `affected[]` 的生态、包、`ECOSYSTEM`/`SEMVER` 事件、修复版本 | 每个 `vulnerabilities[]` 的包、版本表达式、首个修复版本 | 空（NVD 是 CPE 产品坐标，不是包坐标） | 空 | 空（厂商/产品不是生态坐标） |
| `cvss` | `severity[]` 向量（数值由评分模块按 3.x 公式计算） | `cvss.vector_string` / `score` | `cvssMetricV31` / `V30` / `V2` 的首选指标 | 空 | 空（只有“超危/高危”文本等级） |
| `references` | `references[].url` | `references[]` | `references[].url` | 空 | `officialPatchLink` |
| `updated_at` | `modified` | `updated_at` | `lastModified` | `dateAdded` | `updateTime` / `publishDate` |
| `withdrawn_at` | `withdrawn` | `withdrawn_at` | `vulnStatus == Rejected` 时取 `lastModified` | 无 | 无 |

时间统一为带时区的 UTC：NVD 的无时区小数秒、KEV 的纯日期、CNNVD 的 `YYYY-MM-DD HH:MM:SS` 都在适配器里归一化后入库。`fixed_versions` 只收录来源明确给出的修复版本，不从范围反推。

## 各来源的限制

### OSV

- 按包查询，返回该包的完整公告集合，因此是快照：上游删除的公告会随之消失。
- 只保留 `ECOSYSTEM` 与 `SEMVER` 版本范围。`GIT` 范围里是提交号而不是版本号，换算会失真，故丢弃；这类公告仍按 CVE 与其他来源合并。
- OSV 的 CVSS 3.x 向量可用于计算基准分。仅有 4.0 向量时保留原始证据，评分规则见 [API 契约](API.md)。

### GitHub Advisory

- 使用公开 REST 全局公告接口，匿名每小时 60 次；配置 `GITHUB_TOKEN` 后提升到每小时 5000 次。只传公开公告查询所需的只读凭据。
- 采集支持 `PyPI` 和 `npm`。在返回的公告中同时匹配生态和包名，避免两个生态中的同名包误入查询范围。
- `vulnerable_version_range` 原样保留为 `kind: expression`，不与 OSV 的事件序列互相换算。
- 缺少可用的 CVSS 3.1 和 3.0 分数时，评分模块可以使用来源明确提供的 CVSS 4.0 数字基准分。

### NVD

- 只按 CVE 查询，没有包坐标；同步流程先跑其他来源与 KEV，再用库里已有的 CVE 查 NVD（`--nvd-limit` 控制数量，显式 `--cve` 会追加）。
- 匿名 30 秒 5 次，适配器默认间隔 6 秒；`NVD_API_KEY` 下 0.6 秒。
- `Rejected` 状态视为撤回，`withdrawn_at` 取 `lastModified`。
- CPE 配置没有并入 `affected`：厂商/产品不是编程语言生态坐标，混入会让“按包查询”产生大量无关命中。这是已知且有意的覆盖缺口。

### CISA KEV

- 目录是完整快照，`count` 与实际条数不一致时整批拒绝，避免把截断的下载当成“完整目录”而误判所有 CVE 未收录。
- 快照时间取目录的 `dateReleased`；重复同步不推进检查点。
- 只提供“是否已被在野利用”，没有版本与包信息。

### CNNVD

官网是 Vue 单页应用，`/cnnvdweb/**` 全部走签名网关：

1. `POST /cnnvdweb/tourist/sign`，请求头带前端 bundle 中的游客 `X-Appid`、毫秒时间戳、32 位随机数；
2. 签名串为 `"POST" + "/cnnvdweb" + path + 时间戳 + 随机数`（请求体不参与）；
3. 用同一组头加 `X-Sign` 调用业务接口，`Referer` 必填，否则返回 `5101`。

匿名可用能力只有两项：

- `POST /cnnvdweb/homePage/hotVulNewList`：最新 20 条，忽略分页参数，无总数；
- `POST /cnnvdweb/homePage/searchVulByCnnvdCode`：按 CNNVD 编号取详情，含 CVE 编号、厂商/产品、等级、补丁链接。

分页检索 `/homePage/searchVul` 匿名返回 `4030 非法访问`（需要登录），也没有按 CVE 检索的接口。因此：

- 采集模式是**增量**：只能看到最新 20 条，不能据此判断旧公告是否消失；
- 覆盖范围仅限“每次同步的最新 20 条 + 详情”，不是完整漏洞库；
- 详情没有 CVSS 分数字段，`vulLevel` 是文本等级，不做分数换算；
- 游客 `X-Appid` 硬编码在前端 bundle 中，站点改版后适配器会失效，错误以 `auth` 类型显式上报。

如需完整 CNNVD 数据，应走官方数据合作或 OpenAPI（`/cnnvdweb/2.0/openapiManger/*`，需要申请 appId/secret）。

## 五源贡献对比

| 能力 | OSV | GHSA | NVD | KEV | CNNVD |
| --- | --- | --- | --- | --- | --- |
| 包级受影响范围 | ✅ | ✅ | — | — | — |
| 修复版本 | ✅ | ✅ | — | — | 仅补丁链接 |
| 权威 CVE 编号 | 部分 | 部分 | ✅ | ✅ | 部分 |
| CVSS 分数/向量 | 向量 | 分数+向量 | 分数+向量 | — | — |
| 在野利用标记 | — | — | — | ✅ | — |
| 中文描述/等级 | — | — | — | — | ✅ |

课程验收口径见 [TEAM_PLAN](TEAM_PLAN.md)：受访问条件限制的来源按实际能力验收，并在本文与 README 如实标注覆盖范围。

## 合规与凭据

2026-12-02 逐站核对了 `robots.txt`：

| 来源 | robots.txt | 核对结论 |
| --- | --- | --- |
| OSV | `api.osv.dev/robots.txt` 404 | 无 robots 规则；按公开 API 文档与合理频率调用 |
| GitHub | `api.github.com/robots.txt` 404 | 无 robots 规则；遵守 REST API 配额（匿名 60 次/小时，token 5000 次/小时） |
| NVD | `services.nvd.nist.gov/robots.txt` 404 | 无 robots 规则；遵守 NVD API 使用条款，匿名 5 次/30 秒（key 50 次/30 秒），适配器已按此退避 |
| CISA | `www.cisa.gov/robots.txt` 200 | 禁止 `/core/`、`/profiles/`、`/admin/` 等路径，未禁止 `/sites/default/files/feeds/`；KEV JSON 为官方公开下载 |
| CNNVD | `www.cnnvd.org.cn/robots.txt` 返回 SPA 页面（903 字节） | 没有实际 robots 规则；匿名签名接口是站点前端自用，批量采集前应先确认站点条款，正式使用建议申请官方数据合作 |

其它要求：

- 请求带项目 User-Agent，遵守各站点配额；NVD 与 GitHub 的间隔在适配器里显式退避。
- 仓库不保存任何令牌。`GITHUB_TOKEN`、`NVD_API_KEY` 从环境变量读取，可放本地 `.env`（已被 `.gitignore` 忽略）或 CI Secrets。
- 公开仓库中的测试样本是**真实响应裁剪后**的结构样本，不含个人信息或凭据；再分发时请注明来源与抓取日期。

## 测试样本来源

`tests/fixtures/` 下的 API 样本是 2026-12-02 实际抓取后裁剪的：只保留 1–3 条记录、去掉无关长列表，字段名与嵌套结构未改动。

| 文件 | 来源 |
| --- | --- |
| `osv-query-page.json` | `POST /v1/query`（PyPI 包） |
| `ghsa-advisories-page.json` | `GET /advisories` |
| `nvd-cve-page.json` | `GET /cves/2.0?cveId=CVE-2024-35195` |
| `kev-catalog-page.json` | CISA KEV 目录，前 2 条 |
| `cnnvd-hot-page.json` | `POST /cnnvdweb/homePage/hotVulNewList`，前 3 条 |
| `cnnvd-detail-page.json` | `POST /cnnvdweb/homePage/searchVulByCnnvdCode` |

适配器测试注入假的请求函数。新增的 npm 用例使用合成公告，覆盖带作用域的包名、修复版本和跨生态同名过滤。全部测试均可离线运行。
