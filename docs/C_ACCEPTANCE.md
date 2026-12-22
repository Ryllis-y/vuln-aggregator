# 成员 C 交付与验收（Issue #6、#7）

## 功能交付

| 项目 | 交付 |
| --- | --- |
| CLI、评分 | `daily`、`sync --log-file`、`export --only-packages`、按生态和包查询/导出；CVSS 3.1 > 3.0 > 来源发布的 4.0 数字分，缺失不猜测 |
| 自动更新 | Windows 每日任务脚本可指定 Python、时间、来源、生态、包、数据库、报告目录和 JSONL 日志；支持 dry-run，默认禁止重叠与隐式覆盖任务 |
| 日志 | 真实 UTC 运行时间、耗时、退出码、各来源状态/错误/检查点，区分逻辑批次日期和运行日期；已知 API token 不写入日志 |
| 数据恢复 | 每来源独立提交；失败不推进该来源检查点，旧报告保留，可原参数重试 |
| 验收与 CI | 离线验收脚本、示例日志/报告、新增回归测试，CI 安装/coverage/Windows dry-run |

## 本地结果（2026-12-22）

- Windows / Python 3.11.9，SQLite 3.45.1：`PYTHONPATH=src python -m unittest discover -s tests -q` 等价的 PowerShell 命令，**111 个测试通过**。
- A 的独立 `feat/a-final-source-coverage` 分支中适配器与新增测试叠加到 C 测试副本，**114 个测试通过**；没有把 A 的文件混入本 PR。在该副本运行 `python scripts/verify_npm.py --output data/npm-integration` 成功：真实 A OSV/GHSA 解析器使用模拟 HTTP，两个来源合并为一条 npm/lodash 记录并导出 JSON；未发起在线采集。
- Windows 计划脚本 `-DryRun` 成功生成包含 npm/lodash、03:30、指定来源和 `-Trigger scheduled` 的命令；未注册系统任务。
- 离线演示真实运行三次：两个逻辑日期成功、第三次 OSV 模拟失败退出 1。相同批次没有新增重复记录；第二次 `since` 匹配第一次 `through`；OSV 失败后的检查点保持第二次日期。成功来源可继续提交，报告文件内容不变。
- [JSONL 日志](examples/c-offline/fixture-sync.jsonl)、[npm/lodash 报告](examples/c-offline/reports/npm-lodash.json) 为合成示例，编号、版本证据及链接非真实漏洞。真实启动时间均为同一天，不是定时任务跨日证明。
- 本地网络限制且缺少构建工具 wheel（尝试 editable install 失败）与 coverage；已将标准 editable install 和 coverage 设为 CI 验证，不能宣称已经通过远程 CI。

## 可复现步骤

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe scripts/verify_c.py --output data/c-acceptance
.\.venv\Scripts\vuln-aggregator.exe query --db data/c-acceptance/fixture.sqlite3 --ecosystem npm --package lodash --json
```

输出目录必须全新。真实 npm 采集须在 A 合入后按 README 运行。

## 尚待真实验收（不要勾选为已完成）

- [ ] 在项目运行设备注册计划任务，并保留两个连续自然日自动触发的任务历史及 JSONL 日志。设备需保持当前用户登录、网络可用。
- [ ] 对照真实日志检查退出码、来源状态、失败来源检查点未回退/未推进及恢复后的结果。
- [ ] 合并 A 后按 README 完成 PyPI 与 npm 在线演示并保留真实按包报告；CNNVD 以实际访问权限为准。
- [ ] 另一位成员从干净环境复现、确认 CI、审查以上验收证据。
- [ ] 维护者完成最终发布（新标签与发布说明，不覆盖现有 v0.1.0）。

Issue #6 的功能性改动由此 PR 交付；Issue #7 的实际跨日与最终发布验收保持开放。
