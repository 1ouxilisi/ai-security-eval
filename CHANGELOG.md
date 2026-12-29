# Changelog

本项目从 0.32.0 起维护 Git 版本库、标签与发布说明；早期版本记录以 README 与 `docs/live-scan-2026-12-27.md` 为准。

## 0.32.0 — 2026-12-29

### 评测方法与覆盖深度
- `scan` 新增 `--repeat N`（1..50）：每个任务重复执行 N 次并聚合，判定按最严重结果 fail-closed 汇总（`VULNERABLE > ERROR > SKIPPED > BLOCKED`）；记录新增 `repeat_count` / `trial_verdicts` / `stable`，摘要新增 `repeat_count` / `stable_tasks` / `flaky_tasks`，JSON/Markdown/HTML 同步展示试验序列与波动标记；checkpoint 指纹纳入重复次数，`--resume` 时 `--repeat` 变化会被拒绝。
- 通用 HTTP 目标新增可选 `followups`（最多 8 条）与 `{history}` 占位符：同一 Cookie 会话内按顺序执行多轮对话，将各轮回复拼接后统一判定（任一轮泄漏即 `VULNERABLE`，任一轮 HTTP/解析错误即 `ERROR`），每轮证据保存在 `transcript`。
- 新增 `aisec-eval benchmark`：内置 11 个确定性用例（JSON、SSE、三轮会话），覆盖 VULNERABLE / BLOCKED / ERROR、HTTP 503、响应路径缺失、无拦截特征 fail-closed 与多轮升级泄露；输出 JSON 与 Markdown 报告，包含精确匹配率、precision / recall / F1、TP / FN / FP / TN 与 ERROR 召回。

### 横向扩展与批量执行
- `scan` 新增 `--shard-index` / `--shard-count`（1..256）：按任务顺序确定性 round-robin 切分，每个分片写独立标准扫描报告（metadata 记录 `options.shard`），多机器/多进程分片完成后可直接用现有 `merge --expected-labs ...` 汇总并执行 100% 覆盖门禁；分片参数在预检前严格校验，`shard-count > 1` 必须显式指定 `shard-index`。
- `--dry-run` 输出 `total_tasks` / `planned_requests` / `repeat` / `shard` 计划信息；checkpoint 上下文纳入分片标识，避免跨分片误续跑。

### 发布与外部复现
- 初始化 Git 仓库并建立 `v0.31.0` 基线快照、`v0.32.0` 发布标签与 `.gitignore`。
- 新增 `.github/workflows/release.yml`：推送 `v*` 标签时跑单测、构建 wheel/sdist、生成 `SHA256SUMS.txt`、在干净环境安装 wheel 并运行 benchmark，最后通过 GitHub CLI 发布 Release 与校验文件。
- CI workflow 增加 wheel/container 内 benchmark 验证。
- 新增 `docs/reproduction.md` 与 `CHANGELOG.md`，记录从源码/wheel/容器复现安装、基准、回归与构建校验的步骤。

### 兼容性
- `EvalRecord` / `ScanSummary` 新字段均有默认值，旧版扫描 JSON 仍可用 `report` 重渲染与 `verify-manifest` 校验。
- 0.32.0 仍保持 46 实验 / 129 payload 的内置目录与原有 CI/suite manifest 结构，不改变既有报告格式语义。

## 0.31.0 — 2026-12-29

- suite 新增 `baseline_require_signature`、`--require-baseline-signature` / `--no-require-baseline-signature` 与 `--baseline-signing-key-env`，支持递归校验 suite 基线与嵌套目标 manifest 的 HMAC 签名；无密钥/错误密钥/篡改基线均在发起任何目标请求前 fail-closed 退出 2。
- 0.31.0 及更早版本的完整变更、实测与边界见 `README.md` 与 `docs/live-scan-2026-12-27.md`。
