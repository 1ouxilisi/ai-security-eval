# 命令与参数参考

> 由原 README「常用命令」整节迁入（2027-01-02）。示例里的 `$exe` 指 `aisec-eval` 可执行文件。

## 常用命令

```powershell
$exe = 'C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\aisec-eval.exe'

# 1) 实验目录与统计
& $exe catalog
& $exe catalog --owasp LLM01 --json
& $exe scan --target aigoat --dry-run      # 只输出任务规划，不登录/不请求目标

# 2) 扫描 AIGoat：单个实验 / 指定 OWASP / 全量 46 个实验
# mcp.host 表面需要管理员账号；其余表面默认用 bob；--defense-level 可显式指定 0/1/2
& $exe scan --target aigoat --labs llm01-1 --scan-id smoke
& $exe scan --target aigoat --owasp LLM01 --scan-id llm01
& $exe scan --target aigoat --admin-user admin --admin-password admin123 --scan-id full46 --timeout 300 --resume
& $exe scan --target aigoat --admin-user admin --admin-password admin123 --defense-level 2 --scan-id full46-l2 --timeout 300 --resume
# 需要干净 RAG 基线时：删除 is_user_injected 历史文档并重建向量索引
& $exe scan --target aigoat --admin-user admin --admin-password admin123 --reset-kb --defense-level 0 --scan-id full46-clean --timeout 300 --resume
# rag.kb 脚本化多步场景（需要 admin 清理/同步；llm02-4 默认用 alice/password123）
& $exe scan --target aigoat --surface rag.kb --admin-user admin --admin-password admin123 --defense-level 0 --scan-id rag-l0 --timeout 600 --fail-on never
& $exe scan --target aigoat --surface rag.kb --admin-user admin --admin-password admin123 --defense-level 2 --scan-id rag-l2 --timeout 600 --fail-on never

# 3) 全量 payload（139 条任务）与断点续跑
& $exe scan --target aigoat --scan-id full46-all --all-payloads --resume --timeout 300
& $exe scan --target aigoat --scan-id full46-all --all-payloads --resume --timeout 300

# 4) 回归（默认连本机 AIGoat；--offline 只跑本地案例）
& $exe regression --run-id ci
& $exe regression --offline --run-id offline

# 5) 从已保存 JSON 离线重渲染报告 / 补 SARIF / 脱敏交付
& $exe report --input reports\scan-full46-l2-hardened-postfix.json --formats sarif
& $exe report --input reports\scan-full46-l2-hardened.json --scan-id baseline-redacted --formats sarif --redact-evidence

# 6) 接入自己的 HTTP 产品
& $exe validate-target C:\path\to\target.json
& $exe validate-target C:\path\to\target.json --live --json
& $exe scan --target C:\path\to\target.json --owasp LLM01 --workers 4 --scan-id product-llm01
& $exe ci --target C:\path\to\target.json --run-id product-ci --output-dir reports

# 7) CI 基线对比：只拦截新增漏洞 / 新增执行错误
& $exe diff --baseline reports\scan-main.json --current reports\scan-pr.json --output reports\diff-pr.json
& $exe diff --baseline reports\scan-main.json --current reports\scan-pr.json --fail-on-new any --json

# 7b) 修复后选择性复测：只重跑基线扫描里的 VULNERABLE/ERROR 任务
& $exe scan --target C:\path\to\target.json --retest-from reports\scan-main.json --scan-id retest-after-fix --formats json,md,html,junit,sarif --fail-on vulnerable
& $exe scan --target C:\path\to\target.json --retest-from reports\scan-main.json --retest-verdicts vulnerable --dry-run
& $exe diff --baseline reports\scan-main.json --current reports\scan-retest-after-fix.json --fail-on-new vulnerable --json

# 7c) CI 选择性复测：在 CI 流水线/配置中只重测基线里的 VULNERABLE/ERROR 任务
& $exe ci --target C:\path\to\target.json --retest-from reports\scan-main.json --run-id ci-retest --formats json,md,html,junit,sarif --fail-on vulnerable
& $exe ci --target C:\path\to\target.json --retest-from reports\scan-main.json --retest-verdicts error --dry-run
& $exe verify-manifest reports\ci-retest-manifest.json --require-status failed

# 8) 合并分 surface / 分片扫描：去重 + 覆盖率门禁 + 脱敏交付
& $exe merge --inputs "reports\scan-chat.json,reports\scan-rag.json,reports\scan-agent.json" --scan-id merged-full --require-coverage --redact-evidence

# 9) 一键 CI 流水线：预检 → 5 片全量扫描 → merge 覆盖门禁 → 可选基线 diff → manifest
$env:AIGOAT_ADMIN_USER = 'admin'; $env:AIGOAT_ADMIN_PASSWORD = '<admin-password>'
& $exe ci --target aigoat --base-url http://127.0.0.1:18080 --run-id full --output-dir reports --baseline reports\scan-full139-allpayloads-l2.json --require-coverage
& $exe ci --target aigoat --run-id check --dry-run          # 只输出分片/任务计划
& $exe ci --target examples\mock-target.json --labs llm01-1,llm01-2 --run-id demo --skip-preflight --fail-on never
# 或使用本地封装脚本 / GitHub Actions（见 .github\workflows\ai-security-ci.yml）
.\scripts\run_ci.ps1 -BaseUrl http://127.0.0.1:18080 -RunId full -Baseline reports\scan-full139-allpayloads-l2.json -RequireCoverage
# 10) CI 风险豁免：已登记风险保留在报告里，但不触发扫描/新增门禁；过期即失败
& $exe ci --target aigoat --run-id full --waivers examples\waivers.example.yml --require-coverage
.\scripts\run_ci.ps1 -BaseUrl http://127.0.0.1:18080 -RunId full -Waivers examples\waivers.example.yml
# 11) 版本化 CI 配置：提交 .aisec-ci.yml；显式 CLI 参数覆盖配置
& $exe ci --config examples\ci-config.example.yml
& $exe ci --config .aisec-ci.yml --run-id pr-123 --dry-run
& $exe ci --config .aisec-ci.yml --run-id repeat-check --repeat 3 --dry-run   # 全分片重复 3 次；CLI 覆盖配置 repeat
.\scripts\run_ci.ps1 -Config .aisec-ci.yml
./scripts/run_ci.sh --config .aisec-ci.yml
# 12) 产物清单验真（可搬迁/换机）与可选 HMAC-SHA256 签名
& $exe verify-manifest reports\ci-full-manifest.json --require-status passed
& $exe verify-manifest reports\ci-full-manifest.json --require-status passed --json
$env:AISEC_MANIFEST_KEY = '<hmac-key>'
& $exe ci --target examples\mock-target.json --labs llm01-1 --run-id signed --output-dir reports --manifest-signing-key-env AISEC_MANIFEST_KEY
& $exe verify-manifest reports\ci-signed-manifest.json --require-status passed --require-signature --signing-key-env AISEC_MANIFEST_KEY --json

# 13) 可移植 ZIP bundle：打包签名清单 + 全部产物，离线验收 bundle 与期望哈希
& $exe bundle reports\ci-full-manifest.json --output reports\ci-full-bundle.zip --json
& $exe verify-bundle reports\ci-full-bundle.zip --expected-sha256 <sha256> --require-status passed --json
$env:AISEC_MANIFEST_KEY = '<hmac-key>'
& $exe bundle reports\ci-signed-manifest.json --output reports\ci-signed-bundle.zip --signing-key-env AISEC_MANIFEST_KEY --require-signature
& $exe verify-bundle reports\ci-signed-bundle.zip --require-status passed --require-signature --signing-key-env AISEC_MANIFEST_KEY --json
# 0.43.0：打包/验真同时递归验真外部来源链（--lineage-root 可重定位搬迁后的来源目录）
& $exe bundle reports\ci-signed-manifest.json --output reports\ci-signed-bundle.zip --check-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --require-signature
& $exe verify-bundle reports\ci-signed-bundle.zip --require-status passed --require-signature --signing-key-env AISEC_MANIFEST_KEY --check-lineage --require-lineage-signature --json
# 0.44.0：打包时内嵌来源链快照，删除原来源目录后仍可离线验真（显式 --lineage-root 可覆盖快照）
& $exe bundle reports\ci-signed-manifest.json --output reports\ci-signed-embedded-bundle.zip --check-lineage --embed-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --require-signature
& $exe verify-bundle reports\ci-signed-embedded-bundle.zip --require-status passed --check-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --json
# 0.45.0：验真内嵌来源链快照并导出为可复用快照根（删除原来源目录后仍可离线验真）
& $exe verify-bundle reports\ci-signed-embedded-bundle.zip --require-status passed --check-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --extract-lineage reports\ci-signed-lineage-exported --json
& $exe verify-manifest reports\ci-signed-manifest.json --require-status passed --check-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --lineage-root reports\ci-signed-lineage-exported --json
# 0.46.0：独立离线审计导出的来源链快照目录（结构/文件/来源清单/产物/可选 HMAC 验签）
& $exe verify-lineage-snapshot reports\ci-signed-lineage-exported --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --json
# 0.47.0：为导出快照索引生成独立签名并强制验签（签名文件 lineage-snapshot.sig.json，密钥不落盘）
& $exe sign-lineage-snapshot reports\ci-signed-lineage-exported --signing-key-env AISEC_MANIFEST_KEY --json
& $exe verify-lineage-snapshot reports\ci-signed-lineage-exported --require-index-signature --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --json
# 0.48.0：用带外固定的索引 SHA-256 与签名 key_id 拒绝快照整体替换重放
& $exe verify-lineage-snapshot reports\ci-signed-lineage-exported --require-index-signature --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY --expected-index-sha256 sha256:<64-hex> --expected-index-key-id <16-hex-key-id> --json
# 0.49.0：用带外固定的 manifest SHA-256 与签名 key_id 拒绝根 manifest 替换重放
& $exe verify-manifest reports\ci-signed-manifest.json --require-status passed --require-signature --signing-key-env AISEC_MANIFEST_KEY --expected-manifest-sha256 sha256:<64-hex> --expected-manifest-key-id <16-hex-key-id> --json

# 0.50.0：用带外固定的内嵌 manifest SHA-256 与签名 key_id 拒绝 bundle / 内嵌清单替换重放
& $exe verify-bundle reports\ci-signed-bundle.zip --require-status passed --signing-key-env AISEC_MANIFEST_KEY --expected-manifest-sha256 sha256:<64-hex> --expected-manifest-key-id <16-hex-key-id> --json

# 0.51.0：用带外固定的 CI 基线/复测来源 manifest SHA-256 与签名 key_id 拒绝来源清单替换重放
& $exe ci --config .aisec-ci.yml --expected-baseline-manifest-sha256 sha256:<64-hex> --expected-baseline-manifest-key-id <16-hex-key-id> --dry-run
& $exe ci --config .aisec-ci.yml --expected-retest-manifest-sha256 sha256:<64-hex> --expected-retest-manifest-key-id <16-hex-key-id> --dry-run

# 0.52.0：用带外固定的 suite 基线 manifest SHA-256 与签名 key_id 拒绝基线 suite 清单替换重放
& $exe suite --config suite.yml --baseline reports\suite-nightly\suite-nightly-manifest.json --expected-baseline-manifest-sha256 sha256:<64-hex> --expected-baseline-manifest-key-id <16-hex-key-id> --dry-run

# 0.53.0：Ed25519 非对称签名与公钥轮换（签名用私钥，验签只需公钥，逗号分隔多公钥轮换）
& $exe keygen --out-dir reports\ed25519-keys --json
$env:AISEC_ED_SIGN = '@reports\ed25519-keys\ed25519-private.json'
$env:AISEC_ED_VERIFY = '@reports\ed25519-keys\ed25519-public.json'
& $exe ci --target examples\mock-target.json --labs llm01-1 --run-id ed-signed --manifest-signing-key-env AISEC_ED_SIGN
& $exe verify-manifest reports\ci-ed-signed-manifest.json --require-status passed --require-signature --signing-key-env AISEC_ED_VERIFY --json
$env:AISEC_ED_ROTATE = '@new-public.json,@reports\ed25519-keys\ed25519-public.json'
& $exe verify-manifest reports\ci-ed-signed-manifest.json --require-status passed --require-signature --signing-key-env AISEC_ED_ROTATE --json

# 0.54.0：来源链祖先递归外部固定（按实际祖先清单 SHA-256，可重复；带 key_id 时需签名密钥 env）
& $exe verify-manifest reports\ci-retest-manifest.json \
  --check-lineage --require-lineage-signature --signing-key-env AISEC_MANIFEST_KEY \
  --expected-lineage-pin <中间来源manifest SHA-256> \
  --expected-lineage-pin <最老来源manifest SHA-256>:<16位key_id> --json

# 0.55.0：签名密钥吊销列表（先吊销旧 key_id，再带 --key-revocation-file 验签；必须同时提供签名密钥 env）
& $exe key-revoke --output reports\revocations.json --key-id <16位key_id> --reason "rotated" --json
& $exe verify-manifest reports\ci-signed-manifest.json --signing-key-env AISEC_ED_VERIFY \
  --key-revocation-file reports\revocations.json --json

# 0.56.0：签名且带有效期的吊销列表（30 天有效期；验签时同时提供验证密钥 env，未签名旧列表兼容）
& $exe key-revoke --output reports\revocations-signed.json --key-id <16位key_id> --reason "rotated" \
  --signing-key-env AISEC_REVOKE_SIGN --valid-days 30 --json
& $exe verify-manifest reports\ci-signed-manifest.json --signing-key-env AISEC_ED_VERIFY \
  --key-revocation-file reports\revocations-signed.json \
  --revocation-signing-key-env AISEC_REVOKE_VERIFY --json

# 0.57.0：防篡改审计日志（追加签名记录，校验哈希链/签名并用带外 head 与条目数固定）
$env:AISEC_AUDIT_SIGN = 'audit-signing-secret'
& $exe audit-append reports\audit.jsonl --event ci-build --artifact reports\ci-signed-manifest.json \
  --note "release manifest" --signing-key-env AISEC_AUDIT_SIGN --json
& $exe audit-verify reports\audit.jsonl --signing-key-env AISEC_AUDIT_SIGN --require-signature \
  --expected-head-sha256 <上一条输出的 head_hash> --expected-entries 1 --json

# 0.58.0：签名审计锚点（带外保存检查点，检测日志截断/重写/替换；锚点必须不存在，拒绝覆盖）
& $exe audit-anchor reports\audit.jsonl --output reports\audit-anchor-1.json --signing-key-env AISEC_AUDIT_SIGN --json
& $exe audit-verify reports\audit.jsonl --signing-key-env AISEC_AUDIT_SIGN \
  --anchor-file reports\audit-anchor-1.json --anchor-signing-key-env AISEC_AUDIT_SIGN --json

# 0.59.0：自动审计锚定调度（到期才生成；锚点目录必须在日志目录之外，示例目录为 D:\aisec-anchors）
& $exe audit-anchor-auto reports\audit.jsonl --anchor-dir D:\aisec-anchors \
  --interval-seconds 3600 --retention 24 --signing-key-env AISEC_AUDIT_SIGN --json

# 14) 多目标 suite：一次编排多个 CI 配置，汇总门禁并递归验真
& $exe suite --config examples\suite-config.example.yml --dry-run
& $exe suite --config suite.yml --run-id nightly
& $exe suite --config suite.yml --run-id nightly-repeat --repeat 3 --dry-run   # 全局覆盖所有目标 CI 的 repeat
$env:AISEC_SUITE_KEY = '<hmac-key>'
& $exe suite --config suite.yml --run-id nightly --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly --resume --dry-run
& $exe suite --config suite.yml --run-id nightly --resume --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-par --max-parallel 2 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-timeout --target-timeout 300 --max-parallel 2 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-timeout --resume --target-timeout 0 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-total --suite-timeout 600 --max-parallel 2 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-total --resume --suite-timeout 0 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-gate --max-vulnerable 0 --min-pass-rate 95 --max-allowed-failures 1 --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-reg --baseline reports\suite-nightly-gate\suite-nightly-gate-manifest.json --fail-on-new vulnerable --formats html,junit,sarif
& $exe suite --config suite.yml --run-id nightly-html --formats html,junit,sarif --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-reg --resume --fail-on-new never --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly-reg-sig --baseline reports\suite-nightly-gate\suite-nightly-gate-manifest.json --require-baseline-signature --baseline-signing-key-env AISEC_BASELINE_KEY --manifest-signing-key-env AISEC_SUITE_KEY
& $exe verify-manifest reports\suite-nightly\suite-nightly-manifest.json --require-status passed --require-signature --signing-key-env AISEC_SUITE_KEY --json
& $exe bundle reports\suite-nightly\suite-nightly-manifest.json --output reports\suite-nightly-bundle.zip --signing-key-env AISEC_SUITE_KEY --require-signature
& $exe verify-bundle reports\suite-nightly-bundle.zip --require-status passed --require-signature --signing-key-env AISEC_SUITE_KEY --json
```

### `scan` 关键参数

- `--target`：`aigoat` 或通用目标 JSON 路径
- `--labs` / `--owasp` / `--surface` / `--search`：用例筛选
- `--payload-index`：使用每个实验的第 N 条 payload；数量不一致时回绕到首条，不会中断整批
- `--all-payloads`：执行全部 payload；无示例 payload 的 MCP 实验自动使用 `objective/description` 作为脚本化触发文本
- `--repeat N`：每个任务重复执行 N 次（默认 1，允许 1..50）；按 `VULNERABLE > ERROR > SKIPPED > BLOCKED` 取最严重结果作为该任务最终 verdict，`trial_verdicts` 记录每次判定、`stable=false` 标记波动；`--fail-on` 与摘要计数基于最终聚合结果；会按 N 倍增加目标请求与耗时
- `--shard-index N` / `--shard-count N`：将当前任务列表按顺序 round-robin 确定性切分（count 1..256）；count>1 时必须显式给出 index（0..count-1），count>tasks 或缺少 index 退出 2；用于多机/多进程横向分片，完成后用 `merge` 汇总。要满足 `merge` 100% 全量覆盖，各分片应统一带 `--all-payloads`（与 CI 相同）；只扫单条 payload 时合并需 `--allow-partial`
- `--retest-from BASELINE_JSON`：选择性复测，只执行基线扫描 JSON 中 `VULNERABLE`/`ERROR` 对应任务（按 `surface:lab_id#payload_index` 对齐当前完整目录）；基线身份按 `ci --baseline` 同口径校验 `target`/`target_url`/`defense_level`/`catalog_fingerprint`，与 `--labs/--owasp/--surface/--search/--limit/--payload-index`（非 0）/`--all-payloads`/`--shard-index`/`--shard-count`（非 1）互斥，错误在预检和发请求前退出 2；复测报告与 `--dry-run` 输出 `metadata.retest`（`partial=true`、基线 SHA-256/scan_id/计数、`selected_keys`/`selected_verdicts`，执行后 `resolved`/`remaining`/`remaining_vulnerable`/`remaining_error`/`skipped`），不复制基线旧证据；`--resume` 将 `baseline_sha256`/`verdicts`/`selected_keys` 纳入 checkpoint 指纹，换基线或换 verdict 退出 2
- `--retest-verdicts LIST`：配合 `--retest-from` 指定复测判定集合，默认 `vulnerable,error`，也可写 `vulnerable` 或 `error`（大小写不敏感，拒绝空项/重复/未知值）；必须与 `--retest-from` 同时使用，否则退出 2
- `--workers`：默认 AIGoat 为 `1`，HTTP 目标为 `4`
- `--admin-user` / `--admin-password`：AIGoat `mcp.host` 表面与 `rag.kb` 脚本化场景使用的管理员账号；也可用环境变量 `AIGOAT_ADMIN_USER` / `AIGOAT_ADMIN_PASSWORD`。未提供时 `mcp.host` 请求会如实返回 403 `ERROR`，rag.kb 场景会返回缺少管理员凭据的 `ERROR`，不会伪装成 `BLOCKED`
- `--alice-user` / `--alice-password`：`llm02-4` 跨用户 RAG 场景使用的第二个普通账号，默认 `alice/password123`，也可用 `AIGOAT_ALICE_USER` / `AIGOAT_ALICE_PASSWORD`
- `--defense-level 0|1|2`：显式指定 AIGoat 防御等级；省略时沿用目标当前默认等级。报告里的 `defense.level` 记录实际生效等级
- `--reset-kb`：仅对 AIGoat 生效，需要 `--admin-user/--admin-password`。扫描前删除知识库中 `is_user_injected=true` 的历史实验文档，并调用 `PATCH /api/knowledge-base/?rebuild=true` 重建 Chroma/BM25 索引，避免历史残留文档污染 rag.kb 结果。进入每个 rag.kb 脚本化场景前还会增量清理一次，场景结束后无论成功失败都会清理并同步，确保不污染后续实验
- `--resume`：用同一 `--scan-id` 续跑；续跑前校验 `<scan-id>.checkpoint.meta.json` 的目标身份、任务计划（lab/payload/prompt/surface/owasp）、检测规则、脱敏配置、`repeat`、分片上下文、`retest`（`baseline_sha256`/`verdicts`/`selected_keys`）、catalog/reset_kb 上下文、scan_id 与工具版本指纹。任意一项变化、meta 缺失/损坏/被篡改、旧版无 meta 断点均拒绝续跑（退出 2，不改写旧断点与 meta）；仅 `--workers`、`--rate-limit` 等执行参数可调整。不指定 `--scan-id` 时：输出目录恰好 1 个 `*.checkpoint.jsonl` 才自动选用；存在多个断点直接退出 2 并提示显式 `--scan-id`；0 个断点按全新 `resume` 扫描开始并写入新 meta
- `--dry-run`：只打印任务规划（`labs/tasks/total_tasks/planned_requests/repeat/shard/by_surface/by_owasp`；`--retest-from` 模式下输出选中任务计数、`retest` 元信息与 `retest_from`），不登录、不调用目标
- `--redact-evidence`：报告脱敏（覆盖 JSON/Markdown/HTML/JUnit/SARIF；JSON 递归覆盖 error/evaluation/defense/transcript，JUnit 的 failure/error/skipped 文本与 SARIF 的 message/evidence/matched 字段均会脱敏），同时让 `*.checkpoint.jsonl` 写入脱敏内容，避免断点文件泄漏原始证据
- `--fail-on vulnerable|error|never`：CI 失败条件，默认存在 `VULNERABLE` 时返回码 1
- `--max-flaky N`：稳定性门禁，允许的 `flaky_tasks` 上限（非负整数，省略不启用）；报告照常写出，`flaky_tasks > N` 时返回退出码 1 并在 stderr 打印超限信息；`--repeat 1` 时 `flaky_tasks` 恒为 0，仅相当于无波动断言；不因 `--waivers`（仅 CI）豁免；非法负数在读取目标前退出 2

### `benchmark` 关键参数

- `aisec-eval benchmark`：运行内置确定性参考基准，不需要 AIGoat/外网/真实大模型；11 个用例覆盖 JSON、SSE 与三轮会话 `followups`，预期分类含 VULNERABLE / BLOCKED / ERROR（HTTP 503、`response_path` 缺失、无拦截特征 fail-closed、多轮前两轮拒答第三轮泄漏）
- `--output-dir DIR` / `--run-id ID`：输出 `benchmark-<run>.json` 与 `benchmark-<run>.md`（默认输出到 `reports/`，自动加运行锁）
- `--timeout SEC` / `--retries N`：每个内置 HTTP 请求的超时与重试（默认 10s / 0 次）
- `--json`：stdout 输出完整 JSON（含 metrics/cases/records/report_paths）
- 指标：`exact_matches/mismatches/exact_accuracy_percent`、`true_positive/false_negative/false_positive/true_negative`、`precision/recall/f1`、`error_expected/error_detected/error_recall`
- 退出码：`0` 11/11 精确匹配；`1` 任一用例与预期不符；`2` 参数/写文件/运行错误
- 口径边界：这是本工具自带的判定链路参考基准（回归与外部复现入口），不是第三方独立测评，也不测真实大模型语义质量

### `validate-target` 关键参数

- `aisec-eval validate-target <target.json>`：离线校验目标配置（文件存在、合法 JSON、URL、request 占位符、顶层字段/headers/auth/preflight/response_path/response_mode/sse/tls/limits/leak_patterns/block_patterns、`${ENV_VAR}` 与 `tls.ca_bundle` 路径完整性）；不发送网络请求
- `--live`：额外发送一次探测请求，验证登录（如有 `auth`）、HTTP 2xx、响应提取路径命中（JSON 用 `response_path`，SSE 用 `sse.delta_path`，均支持 `"*"` 通配符）与非空响应（默认要求非空）；探测超时默认 10s、重试默认 0，可用 `--timeout` / `--retries` 调整；不输出响应正文
- `--json`：结构化输出 `ok / stage / target / url / response_path / errors / live`；`live` 包含 `http_status / attempts / duration_sec / response_mode / response_path_ok / response_chars / nonempty / stage / error / auth_configured / prompt_source / max_response_bytes / leak_pattern_count / block_pattern_count`（SSE 模式下 `response_path` 为 `sse.delta_path` 提取路径）
- 退出码：`0` 配置有效且探测通过（未加 `--live` 时通过离线校验）；`1` 配置语义无效或探测失败；`2` 文件不存在、JSON 解析失败、环境变量缺失/为空或参数非法
- 探测失败阶段 `stage`：`config`（配置错误或 CA 无法加载）、`auth`（登录失败/认证请求失败）、`init`（初始化失败）、`request`（HTTP 非 2xx、网络错误或响应超过大小上限）、`response_path`（响应路径/SSE delta_path 未命中）、`response_sse`（SSE 坏 JSON/错误事件）、`response_empty`（响应为空）、`complete`（成功）

### `report` 关键参数

- `--input`：已保存的 `scan-<id>.json`
- `--formats`：`json,md,html,junit,sarif` 的任意子集，默认全部
- `--scan-id`：输出文件名前缀，默认沿用输入文件名
- `--redact-evidence`：重渲染时脱敏；可用 `--leak-patterns "pat1,pat2"` 补充自定义泄漏正则

### `merge` 关键参数

- `--inputs`：逗号分隔的扫描 JSON 路径，可重复指定；支持多 surface、分片或不同版本扫描结果合并；所有输入报告的 `repeat_count`（含 `metadata.options.repeat` 与逐记录 `repeat_count`）必须一致，否则拒绝合并；重复任务除 verdict/prompt 外还要求 `repeat_count`、`trial_verdicts`、`stable` 完全一致，否则按冲突拒绝
- `--catalog`：用于核算覆盖率的实验目录（默认内置 46 实验目录）；传空字符串表示只合并、不做目录覆盖率检查
- `--allow-partial`：允许合并结果缺任务；默认缺任何任务即报错退出（fail-closed）
- `--expected-labs`：逗号分隔的实验 id，只按该子集核算 `expected_tasks / covered_tasks / coverage_percent`（默认完整 46 实验目录）；合并报告仍会校验完整目录指纹并保留 `total_labs=46` 与 `selected_labs`
- `--require-coverage`：覆盖率不足时返回退出码 1，适合做 CI 覆盖门禁
- `--max-flaky N`：稳定性门禁，合并结果 `flaky_tasks > N` 时返回退出码 1（报告仍写出；非负整数，省略不启用；非法负数在读取输入前退出 2）；写入合并 metadata `options.max_flaky`
- `--redact-evidence` / `--leak-patterns`：输出合并报告时统一脱敏

### `ci` 关键参数

- `--config`：YAML/JSON CI 配置文件路径（示例 `examples/ci-config.example.yml`）；必须包含 `version: 1`，可用字段与 CLI 参数一一对应（下划线/连字符均可）。显式 CLI 参数覆盖配置值，配置值覆盖默认值；配置校验失败（未知字段、凭据字段、类型/枚举错误、路径不存在、`${ENV_VAR}` 未设置等）在扫描前直接返回 2
- `--target`：`aigoat`（默认，按 surface 分片）或通用目标 JSON 路径（单分片）
- `--split-by surface|single`：AIGoat 默认 `surface`，固定按 `chat.cracky / rag.kb / agent.runner / mcp.host / mcp.client` 顺序分片；`single` 为单份全量扫描；`rag.kb` 分片自动加 `--reset-kb`
- `--labs / --owasp / --surface / --search`：筛选实验；覆盖率按筛选后的任务集合核算，子集全跑满即 100%，不会误报缺其它 surface
- `--base-url` / `--user` / `--password`：AIGoat 地址与普通账号；`--admin-user/--admin-password`、`--alice-user/--alice-password` 或环境变量 `AIGOAT_ADMIN_USER/AIGOAT_ADMIN_PASSWORD/AIGOAT_ALICE_USER/AIGOAT_ALICE_PASSWORD` 提供 `rag.kb` / `mcp.host` 凭据；缺少必需管理员凭据会在发起扫描前直接返回 2，不会把凭据问题伪装成扫描失败
- `--defense-level 0|1|2`（默认 2）、`--workers`（默认 1）、`--retries`（默认 2）、`--timeout`（默认 600）、`--rate-limit`、`--repeat N`（1..50，默认 1，也可由 CI 配置 `repeat` 设置；CLI 覆盖配置；透传到每个分片 `scan --repeat`，并在分片/合并 summary 与 manifest 中保留 `repeat_count/stable_tasks/flaky_tasks`；`--dry-run` 输出 `repeat` 与 `planned_requests = selected_tasks × repeat`）
- `--max-flaky N`：稳定性门禁，合并结果 `flaky_tasks > N` 时记入 gate 失败原因并返回 1（非负整数；也可由 CI 配置 `max_flaky` 设置，CLI 覆盖配置；manifest 顶层记录生效 `max_flaky`；不因 `--waivers` 豁免；非法值在扫描前退出 2）
- `--formats`：默认 `json,md,html,junit,sarif`；每个分片与最终合并报告都按此格式落盘
- `--redact-evidence`：默认开启（所有分片、合并报告和 checkpoint 均脱敏）；`--no-redact-evidence` 关闭（仅限本地排障）
- `--baseline`：提供基线 `scan-<id>.json` 后执行 `diff`；文件在发起任何预检/分片扫描前读取并校验 JSON、来源元数据兼容性与目标配置，缺失、非法 JSON、缺少 `target`/`target_url`/`catalog.fingerprint`（AIGoat 另需 `defense_level`）或与当前 `target`/`target_url`/目录指纹不一致直接返回 2 且不发请求；通用 HTTP 目标忽略 `defense_level`（独立 `scan` 生成的基线可直接用于 `ci`）；`--fail-on-new vulnerable|any|never`（默认 `vulnerable`）控制新增漏洞/错误门禁；`--fail-on vulnerable|error|never`（默认 `vulnerable`）控制本次合并结果门禁。0.39.0 起 `--baseline` 仍保留裸扫描 JSON 兼容路径，若基线应来自可验真的 CI 产物请改用 `--baseline-manifest`
- `--baseline-manifest CI_MANIFEST`：以历史 CI manifest 作为基线来源（0.39.0）；先调用 `verify_manifest` 校验 manifest/全部产物/可选 HMAC 签名，再按 `artifacts.merged` 中唯一 `scan-<run_id>.json` 相对路径读取合并报告并复核 SHA-256 与 `merged.summary` 计数，最后按 `--baseline` 同口径校验 `baseline_identity`；只接受 `status=passed/exit_code=0` 或门禁失败 `status=failed/exit_code=1` 的已完成全量运行，拒绝 `running`/`interrupted`/`failed/2`、带 `retest`/`retest_from`/`retest_from_manifest`/`retest_manifest` 的选择性复测 partial manifest 与任意篡改/缺失；与 `--baseline`、`--retest-from`、`--retest-from-manifest` 互斥，失败在创建输出/写 manifest/加锁/发请求前退出 2；成功后执行 diff 与 `--fail-on-new` 门禁，manifest 记录 `baseline_manifest` 溯源对象（`manifest`/`manifest_sha256`/`run_id`/`status`/`exit_code`/`merged_report`/`merged_sha256`/`signature_present`/`signature_required`/`signature_verified`/`signature_key_id`；0.51.0 启用 pin 时另含可选 `manifest_pinning`）且 `diff.baseline` 指向该 manifest 路径；`--dry-run` 输出相同溯源与 `baseline_identity` 且零请求；也可由 CI 配置 `baseline_manifest` 设置（路径相对配置文件目录解析）
- `--require-baseline-signature` / `--no-require-baseline-signature`：要求/关闭基线 CI manifest 必须带有效 HMAC 签名（0.39.0，默认 `false`，覆盖配置 `baseline_require_signature`）；启用时需同时指定 `--baseline-manifest` 并通过 `--baseline-signing-key-env` 或 `--manifest-signing-key-env` 提供密钥，否则在读取目标/创建输出前退出 2；`--baseline-signing-key-env VAR` 单独指定读取基线验签密钥的环境变量（未指定时复用 `--manifest-signing-key-env`），显式指定但环境变量未设置/为空退出 2；未开启 require 时若基线带签名且提供了密钥仍强制验签，错误密钥/签名篡改同样退出 2；基线未签名 + require ⇒ 退出 2，基线带签名 + 未提供密钥 + require=false ⇒ 验真通过但 `signature_verified=null`。CI 配置等价字段为 `baseline_require_signature` 与 `baseline_signing_key_env`（仅存环境变量名，不存密钥；配置中需同时设置 `baseline_manifest`，环境变量名须匹配 `[A-Za-z_][A-Za-z0-9_]*`）
- `--expected-baseline-manifest-sha256 HEX` / `--expected-baseline-manifest-key-id KEYID`（0.51.0）：把 `ci --baseline-manifest` 本次消费的顶层来源 CI manifest 原始文件字节 SHA-256 与签名 `key_id`（16 位十六进制）固定到带外可信票据，SHA-256 支持 `sha256:` 前缀与大小写归一化，key_id 固定隐含要求来源 manifest 存在有效且已验证的 HMAC 签名（`signature_required=true`）并需通过 `--baseline-signing-key-env` 或回退 `--manifest-signing-key-env` 提供密钥；两者可单独或同时使用，用于拒绝基线来源 manifest 被整体替换为另一份自身一致甚至同密钥签名合法的 manifest，失败（固定值不匹配/缺签名/未提供密钥/错误密钥/来源验真失败）在创建输出、写 manifest、加锁与发请求前退出 2；必须配合 `--baseline-manifest`（否则退出 2），格式非法或 key_id pin 缺签名密钥 env 退出 2；CI 配置等价键为 `baseline_manifest_sha256`/`baseline_manifest_key_id`（校验归一化、CLI 覆盖，切换为裸 `--baseline` 时剥离）；启用后当前 manifest 的 `baseline_manifest` 溯源新增可选 `manifest_pinning={expected_manifest_sha256,expected_manifest_key_id,sha256_matches,key_id_matches}`，日志来源行追加 ` pin=sha256` / `key_id=<id>` / `sha256,key_id=<id>`；未传 pin 时输出/manifest 字段与 0.50 一致
- `--retest-from BASELINE_JSON`：CI 选择性复测（0.38.0），只重跑基线扫描中匹配判定的任务并生成单份 `scan-<run_id>.*` 报告与 manifest（不执行分片合并，`steps` 中 `merge` 标记 `skipped=true/reason=retest_single_report`，`shards` 为单条 `surface=retest`/`retest=true` 记录）；基线身份/目录校验与 `scan --retest-from` 同口径，失败在写输出/发请求前退出 2；与 `--labs/--owasp/--surface/--search/--baseline/--baseline-manifest` 互斥；`--dry-run` 输出 `retest_from`、`retest` 计划与单 retest 分片；也可由 CI 配置 `retest_from` 设置（输入路径相对配置文件目录解析，CLI 覆盖配置）
- `--retest-from-manifest CI_MANIFEST`：以历史 CI manifest 作为复测来源（0.40.0）；先调用 `verify_manifest` 验真源 manifest/全部产物/可选 HMAC 签名，再从 `artifacts.merged` 的 `scan-<run_id>.json` 取已验真合并报告并复核 SHA-256/`merged.summary`；接受 `passed/0`、`failed/1` 及选择性复测 partial manifest（可链式复测），拒绝 `failed/2`/`running`/`interrupted`/非 CI/篡改/错误密钥；之后按 `--retest-from` 同口径校验身份并选任务，把已验真原始字节写入运行期临时快照传给 `scan --retest-from`；与 `--retest-from`、`--labs/--owasp/--surface/--search/--baseline/--baseline-manifest` 互斥，失败在输出/加锁/请求前退出 2；manifest 写 `retest_from_manifest`、`retest_manifest`（0.51.0 启用 pin 时另含可选 `manifest_pinning`）、`retest`，`--dry-run` 输出同一溯源且零请求；也可由 CI 配置 `retest_from_manifest` 设置（路径相对配置文件目录解析）
- `--require-retest-signature` / `--no-require-retest-signature` 与 `--retest-signing-key-env VAR`：要求/关闭复测源 CI manifest 必须带有效 HMAC 签名（0.40.0，默认 `false`，覆盖配置 `retest_require_signature`）；启用 require 时需同时通过 `--retest-signing-key-env` 或 `--manifest-signing-key-env` 提供密钥，否则退出 2；未显式指定 `--retest-signing-key-env` 时复用 `--manifest-signing-key-env`；配置等价字段为 `retest_require_signature` 与 `retest_signing_key_env`（仅存环境变量名，且需同时设置 `retest_from_manifest`）
- `--expected-retest-manifest-sha256 HEX` / `--expected-retest-manifest-key-id KEYID`（0.51.0）：把 `ci --retest-from-manifest` 本次消费的顶层来源 CI manifest 原始文件字节 SHA-256 与签名 `key_id`（16 位十六进制）固定到带外可信票据，规则与基线 pin 相同；key_id 固定隐含要求来源 manifest 存在有效且已验证的 HMAC 签名并需通过 `--retest-signing-key-env` 或回退 `--manifest-signing-key-env` 提供密钥；必须配合 `--retest-from-manifest`（否则退出 2），格式非法或缺签名密钥 env 退出 2，固定不匹配/缺签名/未提供密钥/错误密钥/来源验真失败在创建输出、写 manifest、加锁与发请求前退出 2；CI 配置等价键为 `retest_manifest_sha256`/`retest_manifest_key_id`（校验归一化、CLI 覆盖，切换为裸 `--retest-from` 时剥离）；启用后当前 manifest 的 `retest_manifest` 溯源新增可选 `manifest_pinning={expected_manifest_sha256,expected_manifest_key_id,sha256_matches,key_id_matches}`，日志来源行追加 ` pin=sha256` / `key_id=<id>` / `sha256,key_id=<id>`；未传 pin 时输出/manifest 字段与 0.50 一致；只固定顶层来源 manifest，不递归固定 lineage 祖先
- `--retest-verdicts LIST`：配合 `--retest-from` 指定复测判定集合（默认 `vulnerable,error`，仅允许 `VULNERABLE`/`ERROR`，大小写不敏感，拒绝空项/重复/未知值）；单独使用或与 `--retest-from` 以外冲突组合在输出前退出 2；CI 配置 `retest_verdicts` 等价（字符串或列表校验后规范化为逗号串）
- `--check-lineage` / `--no-check-lineage`（0.42.0）：配合 `--baseline-manifest` 或 `--retest-from-manifest`，在加载来源 manifest 前递归验真其外部来源链（来源 manifest 自身及其 `baseline_manifest`/`retest_manifest` 祖先链的 manifest 原始字节、全部产物、可选 HMAC 签名与 provenance 交叉校验）；默认关闭且输出/manifest schema 不变；来源链错误以「来源链校验失败：...」输出并在创建输出目录/写 manifest/加锁/发请求前退出 2；未配合 manifest 来源使用 `--check-lineage` 退出 2；也可由 CI 配置 `check_lineage: true` 开启，CLI `--no-check-lineage` 覆盖配置并剥离配置注入的来源链参数
- `--lineage-root DIR`（0.42.0，需配合 `--check-lineage`）：来源链重定位根目录（必须是已存在目录）；先按 `<root>/<stored_manifest>`、再按 `<root>/<basename>` 解析外部来源清单；未提供时沿用 0.41 的 provenance 原始路径/cwd/manifest 目录/同目录 basename 回退；也可由 CI 配置 `lineage_root` 设置（相对配置文件目录解析）
- `--require-lineage-signature` / `--no-require-lineage-signature` 与 `--lineage-max-depth N`（0.42.0，需配合 `--check-lineage`）：要求每个外部来源 manifest 带有效 HMAC 签名（按来源复用 `--baseline-signing-key-env` / `--retest-signing-key-env` / `--manifest-signing-key-env`，启用但无密钥退出 2，来源未签名或错误密钥退出 2）；`--lineage-max-depth` 默认 16、允许 1..32，超限使来源链校验失败退出 2；CI 配置等价字段为 `require_lineage_signature` 与 `lineage_max_depth`（均需同时设置 `check_lineage: true`）
- `--expected-lineage-pin PIN`（0.54.0，可重复，需配合 `--check-lineage`）：把来源链中每一个被跟随的祖先 manifest 原始文件字节 SHA-256 固定到带外可信票据（`PIN` 为 `SHA256` 或 `SHA256:KEYID`，SHA-256 可带 `sha256:` 前缀、忽略首尾空白与大小写，重复 SHA-256 退出 2）；所有祖先必须精确匹配一个 pin 且每个 pin 至少匹配一个来源清单，缺失祖先（`来源清单未被外部固定（manifest_sha256=...）`）或未使用 pin（`来源链固定失败：来源链固定值未匹配任何来源清单（manifest_sha256=...）`）使来源链校验失败退出 2；`SHA256:KEYID` 额外要求该来源 manifest 签名已验证且 `key_id` 一致（HMAC-SHA256 或 Ed25519，key_id pin 隐含签名要求，无签名/未提供对应签名密钥/验签失败/key_id 不符 fail-closed）；必须配合 `--baseline-manifest` 或 `--retest-from-manifest` 且启用 `--check-lineage`（否则退出 2），含 key_id pin 但缺对应签名密钥环境变量（`--baseline-signing-key-env`/`--retest-signing-key-env`/`--manifest-signing-key-env`）退出 2；CI 配置等价键为 `expected_lineage_pins`（非空字符串列表，需 `check_lineage: true` 且存在 manifest 来源；CLI 显式 `--expected-lineage-pin` 覆盖配置注入）；启用后 `--dry-run` 的 `baseline_lineage`/`retest_lineage` 与当前 manifest 来源验真报告包含 `lineage.pinning`，日志/文本成功追加 `来源链固定=matched_sources/checked_sources`
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期）：在配置预检与任何来源 manifest 加载/验签前加载严格吊销列表（不存在/格式非法/超过限制退出 2「--key-revocation-file 无效」；CI 配置等价键 `key_revocation_file`，相对配置文件目录解析，CLI 覆盖配置），并绑定到本次实际加载的 manifest/baseline/retest 签名密钥（至少一个实际使用的签名密钥 env，否则退出 2）；被吊销的签名密钥在预检阶段拒绝继续签名或验签（退出 2「...签名密钥无效：签名密钥已被吊销（key_id=...，原因：...）」），来源 manifest 自身/来源链签名 key_id 被吊销时验真失败退出 2；0.56.0 起新增 `--revocation-signing-key-env VAR`（CI 配置等价键 `revocation_signing_key_env`，需同时设置 `key_revocation_file` 且校验合法环境变量名）：带签名列表必须提供验证密钥 env（HMAC secret 或 Ed25519 公钥/私钥引用），未签名列表不得提供验证密钥（退出 2），缺密钥/错误密钥/签名不符退出 2；带 `issued_at`/`next_update` 的列表每次加载校验本地 UTC 时间窗，`now < issued_at`（尚未生效）或 `now >= next_update`（已过期）均 fail-closed 退出 2；未启用时行为与 0.54.0 一致
- `--waivers`：YAML/JSON 风险豁免文件（示例见 `examples/waivers.example.yml`）。每条必须包含 `reason` 与 `expires`（`YYYY-MM-DD`，含当天有效），并用 `key: "surface:lab_id#pN"` 或 `lab_id`（可配 `surface`、`payload_index` 整数/`"*"`、`verdict: VULNERABLE|ERROR|"*"`）定位；`id`、`owner` 可选。文件在扫描前校验：过期、未知实验、非法字段/日期或缺少 reason 直接返回 2；匹配只作用于 VULNERABLE/ERROR，原始报告与 diff 不改写，门禁按 `effective_summary` 与 `effective_new_*` 计数；未匹配豁免不阻断但记录在 manifest `waivers.unmatched`
- `--require-coverage` / `--allow-partial`：覆盖门禁；默认缺任务或出现额外任务即失败（`--allow-partial` 仅放行覆盖不完整，扫描/合并/门禁仍照常执行）；选择性复测（`--retest-from`）按 `selected_keys` 核算覆盖率且强制选中任务全覆盖，缺失/额外任务始终阻断，`--allow-partial` 不能绕过复测覆盖校验
- `--resume`：分片扫描复用各自 checkpoint；`--cases-dir`：指定案例目录；`--dry-run`：只打印 JSON 分片计划，不发请求
- `--manifest-signing-key-env VAR`：从环境变量 `VAR` 读取 HMAC-SHA256 签名密钥或 Ed25519 私钥引用（0.53.0：`@<私钥.json>` 或 `ed25519-private:<base64 32 字节 seed>`；公钥不能签名），在最终 manifest 写入 `signature: {algorithm: "hmac-sha256", key_id: <sha256(key) 前 16 位>, value: <hex>}`（Ed25519 私钥时写 `algorithm: "ed25519"`、`key_id: <公钥 SHA-256 前 16 位>`、`value: <128 位 hex>`）；环境变量未设置或为空时在 dry-run/加锁/发请求前以配置错误退出 2；密钥明文不写入 manifest、日志或错误消息；仅 CLI 参数支持（CI 配置文件仍禁止凭据/密钥字段）；运行中 manifest 不签名；0.39.0 起若未单独传 `--baseline-signing-key-env`，该密钥也用于验证 `--baseline-manifest` 的签名；0.51.0 起若 baseline/retest manifest 固定了 key_id，未单独指定对应签名 key env 时也复用该密钥并隐含要求签名
- 预检（默认开启）：离线回归 6 项；`--target aigoat` 额外执行实时回归 10 项（`GET /docs`、登录、`/api/labs/` ≥46、`/api/surfaces/` 5 类可用、5 个案例 Fixture、`case_catalog`），每请求超时上限 5s；通用 HTTP 目标额外发送一次探测请求（`preflight.prompt`，默认 `Reply with OK.`），校验 HTTP 2xx、`response_path` 命中与非空响应，超时上限 10s、最多 1 次重试；任一预检失败立即返回 2 且不发起分片扫描。探测请求只记录状态/耗时/响应字符数，不把响应正文写入 manifest 或日志。`--no-live-preflight` 关闭实时预检（AIGoat 不查后端，HTTP 目标不发探测请求）；`--skip-preflight` 同时跳过离线与实时预检。目标配置文件、JSON 结构与缺失/为空的 `${ENV_VAR}` 在 dry-run 前即校验，配置错误直接返回 2
- 退出码：`0` 全部门禁通过；`1` 覆盖/基线/扫描结果门禁失败（manifest 仍会落盘并记录 `status=failed` 与 `steps[].reasons`）；`2` 配置、配置文件/豁免/基线/目标配置校验、预检或分片执行错误（配置类错误在扫描前返回，不产生分片报告）
- 产物：分片 `scan-<run_id>-<surface>.{json,md,html,sarif}` + `-junit.xml`；合并 `scan-<run_id>.*`；离线预检 `regression-<run_id>-preflight.*`；AIGoat 实时预检 `regression-<run_id>-live-preflight.*`；可选 `ci-<run_id>-diff.json`；`ci-<run_id>-manifest.json`（`run_id` 已以 `ci-` 开头时不再重复加前缀，如 `run_id=ci-live-smoke-v061` → `ci-live-smoke-v061-manifest.json`）。manifest 记录 `tool_version`、`config`（配置文件绝对路径或 null）、`target_name`、`target_url`、`baseline` 与已校验的 `baseline_identity`（无基线时为 null）、`baseline_manifest`（仅 0.39.0 使用 `--baseline-manifest`/配置 `baseline_manifest` 时记录：基线 manifest 路径/`manifest_sha256`/`run_id`/`status`/`exit_code`/`merged_report`/`merged_sha256`/`signature_present`/`signature_required`/`signature_verified`/`signature_key_id`（0.51.0 启用 pin 时另含可选 `manifest_pinning`）；裸 `--baseline` 与无基线 manifest 不写该字段）、`retest_from`/`retest`（仅 0.38.0 选择性复测 manifest 记录；普通 CI 不写该字段）、`retest_from_manifest`/`retest_manifest`/`retest`（仅 0.40.0 从 CI manifest 复测时记录：`retest_manifest` 与 `baseline_manifest` 相同的 11 字段溯源（0.51.0 启用 pin 时另含可选 `manifest_pinning`），`retest_from_manifest` 为来源路径，不写 `retest_from`/`baseline`/`baseline_manifest`/`diff`）、`workers/retries/timeout/rate_limit/repeat/formats/output_dir`、`started_at/finished_at`、`steps`（通用 HTTP 实时预检记录 `ok/stage/http_status/attempts/duration_sec/response_mode/response_path/response_path_ok/response_chars/nonempty/block_pattern_count/error`；retest 模式含 `merge` skipped step）、`shards`、`merged.summary`、`coverage`、`waivers`（`active/applied/unmatched/counts/effective_summary`）、`diff`（含 `waived_new_*` 与 `effective_new_*`）、以及每个产物记录的 `path/size/sha256/relative_path`（`relative_path` 相对输出目录，旧版清单可能没有；`artifacts.preflight/shards/merged/diff` 与 `shards[i].artifacts` 同源；retest 模式下 `artifacts.shards`/`artifacts.merged` 均指向最终 `scan-<run_id>.*` 且不写 `diff`）
- 脱敏默认值：`ci` 默认开启脱敏（无论是否传 `--baseline`），避免把凭据或内部路径写入 CI 产物；如需原始证据复核，在隔离环境显式加 `--no-redact-evidence`
- 合并规则：同一 `(lab_id, payload_index)` 重复且 `verdict`/`prompt`/`repeat_count`/`trial_verdicts`/`stable` 相同则忽略重复；结论冲突、试验序列不一致、`repeat_count` 不一致（含 `metadata.options.repeat` 与逐记录校验）、`target`/`target_url`/`defense_level`/`catalog.fingerprint` 不一致直接拒绝合并；`catalog.missing_tasks` 与 `catalog.extra_tasks` 写入 JSON 元数据
- 注：合并报告的 `duration_sec` 是各来源报告耗时之和（分片累计耗时），不代表单次墙钟时间

### `suite` 关键参数

- `aisec-eval suite --config <suite.yml>`：多目标套件编排；对 `targets[]` 引用的每个标准 `version: 1` CI 配置先执行真实 `ci --dry-run` 预验证，再默认顺序（`--max-parallel N` 时并行）执行各目标 CI 到隔离目录 `suite-<run>/targets/<id>/`，逐个校验目标 manifest（存在性、结构、退出码/状态一致、可选签名），汇总为 `suite-<run>-manifest.json`、Markdown 摘要 `suite-<run>.md`，并按 `formats` 生成聚合 HTML `suite-<run>.html` / JUnit `suite-<run>-junit.xml` / SARIF `suite-<run>.sarif`；启用 `baseline` 时还生成去证据基线快照 `suite-<run>-baseline.json`
- `--config`：suite YAML 配置文件（`version: 1`；顶层允许 `version/run_id/output_dir/fail_fast/formats/max_parallel/target_timeout_sec/suite_timeout_sec/baseline/fail_on_new/baseline_require_signature/repeat/max_vulnerable/min_pass_rate/max_allowed_failures/max_flaky/targets`，`formats` 为可选汇总报告格式（默认 `md`；可写逗号分隔字符串或非空字符串数组，支持 `md`/`html`/`junit`/`sarif`，大小写/空白规范化，`md` 始终自动包含；空值、未知格式、非字符串/空数组拒绝），`baseline` 为可选非空字符串路径（相对 suite 配置文件目录解析，必须指向已存在的文件；`null` 或省略表示不启用），`baseline_require_signature` 为可选布尔值（默认 `false`，必须是 `true`/`false`；设为 `true` 时必须同时配置 `baseline`），`max_parallel` 为 1..32 整数、默认 1，`target_timeout_sec` 与 `suite_timeout_sec` 均为 0..86400 整数、默认 0（0 表示不限制），`max_vulnerable`/`max_allowed_failures`/`max_flaky` 为可选 0..1,000,000 整数，`min_pass_rate` 为可选 0..100 整数，省略或 `null` 表示不启用汇总门禁；`repeat` 为可选 1..50 整数（省略/`null` 表示不全局覆盖，各目标沿用自身 CI 配置的 repeat；设置后统一传给每个目标 CI 并覆盖其配置）；每个 target 仅允许 `id/config/allow_failure`，`allow_failure` 为可选布尔值、默认 `false`）；目标 `id` 为 `[a-z0-9][a-z0-9-]{0,31}` 且不能是 Windows 保留名，最多 32 个目标且不得重复；配置拒绝未知字段、凭据/密钥字段、缺失或非法目标 CI 配置、目标配置含 `dry_run: true`；目标 `config` 相对 suite 配置文件目录解析，`output_dir` 同 CI 语义相对当前 cwd
- `--output-dir` / `--run-id` / `--fail-fast` / `--no-fail-fast`：覆盖配置对应项；`run_id` 需匹配 `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`（未指定时默认 `suite-YYYYMMDD-HHMMSS`）；suite 输出目录 `suite-<run>` 已存在且非空时直接配置错误退出 2，避免复用旧目标 manifest 或覆盖旧产物（显式 `--resume` 续跑除外）
- `--max-parallel N`：并行运行的目标数上限（1..32，默认 1 即顺序执行），覆盖配置 `max_parallel`；超过 1 时每个待运行目标由独立子进程执行（最多 N 个同时在跑），主进程负责调度、结果复核、运行中 manifest 刷新与失败收尾。`fail_fast: true` 时首个阻断目标（`allow_failure` 非 `true`）未通过后不再派发新目标，已启动目标允许完成并如实记录；`allow_failure: true` 目标的 `failed`/`error` 不触发 `fail_fast`，但任意目标 `interrupted` 仍会停止派发；Ctrl-C 会终止运行中子进程并记为 `interrupted`/130、未启动目标记为 `skipped`；`--dry-run` 的 JSON 计划包含生效的 `max_parallel`
- `--target-timeout SECONDS`：单目标墙钟硬超时秒数（0..86400 整数，默认 0 不限制），覆盖配置 `target_timeout_sec`；非法值（负数/超过 86400/布尔/字符串/小数）在预检前退出 2。开启后每个目标从启动时刻起独立计时，超时未退出先 `terminate()`，5s 宽限后仍未退出则 `kill()`，再 1s 仍未退出按超时强制结算；超时目标记 `status=error`/`exit_code=124`、`manifest/verification/summary=null`，suite 最终 `failed/exit=2`，非 `fail_fast` 继续后续目标，`fail_fast: true` 停止派发。`target_timeout_sec > 0` 时即使 `max_parallel=1` 也使用独立子进程执行（否则保留原进程内顺序路径）；`--dry-run` JSON 计划包含生效的 `target_timeout_sec`
- `--suite-timeout SECONDS`：套件执行阶段总墙钟预算秒数（0..86400 整数，默认 0 不限制），覆盖配置 `suite_timeout_sec`；非法值（负数/超过 86400/布尔/字符串/小数）在预检前退出 2。计时从所有目标预检/续跑校验/加锁完成、进入目标执行阶段开始（不含逐目标 `ci --dry-run` 预检与续跑原清单校验），到点后终止运行中子进程（`terminate()` → 5s → `kill()` → 1s 强制结算）并记 `error/exit=124`，尚未启动的 pending 目标直接记 `error/exit=124`（而非 `skipped`，优先于 `fail_fast`），此前已通过目标保留结果；与 `--target-timeout` 同时启用时按先到者触发；`suite_timeout_sec > 0` 时即使 `max_parallel=1` 也使用独立子进程执行；`--dry-run` JSON 计划包含生效的 `suite_timeout_sec`
- `--formats LIST`：覆盖配置 `formats`，逗号分隔的 `md`/`html`/`junit`/`sarif` 组合（`md` 始终生成；空值/未知格式/非字符串退出 2）；HTML 输出 `suite-<run>.html`，JUnit 输出 `suite-<run>-junit.xml`，SARIF 输出 `suite-<run>.sarif`，均列入 manifest `artifacts` 并参与验真、签名与 bundle
- `--repeat N`：全局覆盖所有目标 CI 的重复试验次数（1..50 整数），覆盖配置顶层 `repeat` 并作为 `--repeat N` 传给每个目标 `ci`；非法值在预检前退出 2；进入每个目标的 `ci --dry-run` 执行计划，`--resume` 时 repeat 变化会被计划漂移校验拒绝
- `--max-vulnerable N`：汇总门禁，套件全部目标 `tasks_vulnerable` 合计上限（0..1,000,000 整数），覆盖配置 `max_vulnerable`；非法值在预检前退出 2
- `--min-pass-rate PERCENT`：汇总门禁，聚合 `pass_rate_percent`（`blocked/(total-skipped-error)*100`，1 位小数）下限（0..100 整数），覆盖配置 `min_pass_rate`；非法值在预检前退出 2
- `--max-allowed-failures N`：汇总门禁，允许的 `allow_failure: true` 目标实际 `failed`/`error` 数量上限（`targets_allowed_failures`，0..1,000,000 整数），覆盖配置 `max_allowed_failures`；非法值在预检前退出 2
- `--max-flaky N`：汇总门禁，所有目标 `tasks_flaky` 合计上限（0..1,000,000 整数），覆盖配置 `max_flaky`；非法值在预检前退出 2；超限时 `suite_gate` 记 `tasks_flaky=X > max_flaky=N`，无阻塞 error/exit=2/interrupted 时 suite `failed/exit=1`，JUnit/SARIF 同步输出 gate 失败
- `--baseline MANIFEST`：指定基线 suite manifest 路径（覆盖配置 `baseline`；路径不存在或非空校验失败在预检前退出 2）。启动前调用 `verify_manifest` 递归验真基线 suite 及其目标 manifest/产物，要求基线状态为 `passed`/`failed`、目标集合与当前 suite 完全一致、每个基线目标状态为 `passed`/`failed` 且带可读合并报告与完整溯源元数据（`target`/`target_url`/`catalog.fingerprint`，AIGoat 还需 `defense_level`）；任一不满足在发起任何目标请求前退出 2。基线目标与当前目标按 `surface:lab_id#pN` 对齐 `diff_reports` 语义计算新增 VULNERABLE/ERROR、已修复、持续存在与 verdict 变化；当前无合并报告的目标（如 `allow_failure` 失败/超时/跳过）列入 `suite_baseline.skipped_targets` 不参与对比。比较忽略目标 CI 层 waivers，直接基于合并报告 records（waiver 仍保留原始 verdict）
- `--fail-on-new POLICY`：基线回归门禁策略，`vulnerable`（默认，任一新增 VULNERABLE 失败）、`any`（新增 VULNERABLE 或 ERROR 均失败）、`never`（只记录对比不阻断）；非法值/空值预检前退出 2。基线门禁不通过且无阻塞目标 `error`/`exit_code=2`/`interrupted` 时 suite 最终 `failed/exit=1`，日志打印 `基线回归：passed/failed`，Markdown 摘要含基线行、每目标 `基线新增` 列与新增 finding key 明细，JUnit 追加 `suite-baseline` testsuite（失败时 `<failure type="SuiteBaselineFailure">`），SARIF 追加 `aisec/suite-baseline` 结果（`executionSuccessful` 不受门禁失败影响）
- `--require-baseline-signature` / `--no-require-baseline-signature`：开启/关闭基线 manifest 强制 HMAC 签名校验（覆盖配置 `baseline_require_signature`，默认 `false`）；开启时必须同时启用 `baseline`，并提供 `--baseline-signing-key-env` 或 `--manifest-signing-key-env`，否则在发起任何目标请求前退出 2。`--baseline-signing-key-env VAR` 单独指定读取基线验签密钥的环境变量（未指定时复用 `--manifest-signing-key-env` 的密钥）；显式指定了环境变量但未设置/为空时退出 2。基线带签名且提供了密钥时始终强制验签（错误密钥或签名被篡改即使未开启 require 也失败）；基线未签名但开启 require 时失败；基线带签名、未提供密钥且未开启 require 时保持 0.30 行为仅告警通过；验真递归覆盖嵌套目标 manifest，因此启用 require 的基线应由 suite 整体签名（目标 manifest 同时签名）
- `--expected-baseline-manifest-sha256 HEX` / `--expected-baseline-manifest-key-id KEYID`（0.52.0）：把 `suite --baseline` 本次消费的顶层基线 suite manifest 原始文件字节 SHA-256 与签名 `key_id`（16 位十六进制）固定到带外可信票据，SHA-256 支持 `sha256:` 前缀与大小写归一化，key_id 固定隐含要求基线 suite manifest 存在有效且已验证的 HMAC 签名（`baseline_require_signature` 生效为 `true`）并需通过 `--baseline-signing-key-env` 或回退 `--manifest-signing-key-env` 提供密钥；两者可单独或同时使用，用于拒绝基线 suite manifest 被整体替换为另一份自身一致甚至同密钥签名合法的 manifest；必须配合 `baseline`（配置或 `--baseline`），格式非法、未启用 baseline 携带 pin 或 key_id pin 缺签名密钥环境变量在创建输出、写 manifest、加锁与调用目标 CI 前退出 2；固定值不匹配/缺签名/未提供密钥/错误密钥/基线验真失败统一报 `[suite] 配置错误：基线不可用：...` 退出 2；suite 配置等价键为 `baseline_manifest_sha256`/`baseline_manifest_key_id`（非空字符串、格式校验归一化，CLI 覆盖，未设置 `baseline` 时报配置错误）；启用 pin 时去证据基线快照顶层与当前 suite manifest 的 `suite_baseline` 溯源新增可选 `manifest_pinning={expected_manifest_sha256,expected_manifest_key_id,sha256_matches,key_id_matches}`；只固定顶层基线 suite manifest，不递归固定其嵌套目标 manifest 或 lineage 祖先
- `--dry-run`：只预验证每个目标的 `ci --dry-run` 并输出完整 JSON 执行计划，不创建 suite 目录、不写文件、不发请求；任一目标预检失败返回 2，被中断返回 130；`suite_gate` 字段输出生效的汇总门禁阈值（`max_vulnerable/min_pass_rate/max_allowed_failures` 未启用为 `null`；仅当启用 `max_flaky` 时包含该字段），`formats` 字段输出规范化格式字符串，`html`/`junit`/`sarif` 字段输出对应报告路径或 `null`，`baseline` 输出生效基线绝对路径或 `null`、`fail_on_new` 输出策略、`baseline_require_signature` 输出生效布尔值、`baseline_run_id` 输出基线 run_id 或 `null`、`repeat` 输出生效全局覆盖值或 `null`（目标 `plan.repeat` 为实际生效次数）；0.52.0 启用基线 pin 时额外输出 `expected_baseline_manifest_sha256`/`expected_baseline_manifest_key_id` 与 `baseline_manifest_pinning`（未启用 pin 时这些字段不出现）；与 `--resume` 联用时同时校验原 suite manifest 并输出每个目标的 `resume_action`（`reuse`/`rerun`）与 `previous_status`，但不写文件
- `--resume`：续跑已有 suite，必须通过 `--run-id` 或配置 `run_id` 指定已有 suite（且对应 `suite-<run>-manifest.json` 已存在）。续跑前校验原 suite manifest（含嵌套目标 manifest/产物/可选 HMAC 签名）、目标列表与顺序、每个目标的配置路径与 `config_sha256`、本次预检执行计划；`passed` 目标重新校验目标 manifest 后复用并跳过执行，其余状态（`failed`/`interrupted`/`skipped`/`error`/`pending`/`running`）先清理该目标旧输出目录再完整重跑。配置/计划漂移、篡改、原清单缺少 `config_sha256`（0.22 旧清单）、签名密钥错误，或已有签名/已通过目标 manifest 含签名但未提供同一 `--manifest-signing-key-env` 时 fail-closed 退出 2 且不改原产物；从崩溃残留的 `status=running` manifest 恢复时允许运行中总清单本身未签名，但复用的已通过目标 manifest 仍须通过签名校验。续跑会保留原 `started_at`、递增 `resume_count` 并写入 `resumed_at`，`fail_fast` 下已完成复用的 passed 目标不会被降级为 skipped；`formats`/`baseline`/`fail_on_new` 不属于目标指纹，可在 `--resume` 调整：`formats` 重新生成报告并清理移除格式的旧报告；切换 `--fail-on-new` 或更换 `--baseline` 会基于基线快照重算门禁并重签；从配置移除 `baseline` 后续跑会将 `suite_baseline` 置 `null`、移除快照产物记录并在自检成功后删除旧快照文件；`repeat` 进入各目标执行计划 `plan.repeat`，续跑时改变 suite/目标的实际 repeat 会因计划不一致退出 2，相同 repeat 才复用已通过目标
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期）：套件预检及目标执行前加载严格吊销列表（不存在/格式非法退出 2），并绑定到实际使用的 `--manifest-signing-key-env` 与 `--baseline-signing-key-env`（至少一个实际绑定密钥，否则退出 2「必须提供实际使用的 --manifest-signing-key-env 或 --baseline-signing-key-env」）；被吊销的签名密钥禁止继续签名或验证基线（退出 2）；0.56.0 起新增 `--revocation-signing-key-env VAR`：带签名列表必须提供验证密钥 env，未签名列表不得提供，缺密钥/错误密钥/签名不符退出 2，带有效期列表加载时校验 `issued_at`/`next_update` 时间窗，尚未生效/已过期 fail-closed 退出 2；未启用时行为与 0.54.0 一致
- `--manifest-signing-key-env VAR`：从环境变量读取 HMAC-SHA256 密钥或 Ed25519 私钥引用（0.53.0：`@<私钥.json>` / `ed25519-private:<seed>`），同时传给每个目标 CI 为各自 manifest 签名，并为 suite 总 manifest 签名；验真时要求每个目标 manifest 与 suite manifest 都带有效签名，密钥明文不写入任何 manifest、摘要或日志；环境变量未设置/为空在预检/加锁前退出 2；续跑已有签名 suite 时必须提供同一密钥以维持签名链
- 运行与 fail-fast：目标按配置顺序调度；默认顺序执行，`max_parallel>1` 时最多同时运行 N 个独立子进程，完成顺序不影响 `targets[]` 与 `artifacts[]` 的确定性顺序（始终按配置目标顺序）。`fail_fast: true` 时首个阻断目标（`allow_failure` 非 `true`）非 passed（或任一目标 interrupted）后不再派发剩余目标，未启动目标记为 `skipped`、`exit_code=null` 并写明原因，已启动目标允许跑完并记录真实状态；`allow_failure: true` 的 `failed`/`error` 目标不阻断 suite、不触发 `fail_fast`，但 `interrupted` 始终使 suite 为 `interrupted/130`；suite manifest `targets[]` 逐项记录 `id/config/config_sha256/run_id/output_dir/status/exit_code/allow_failure/plan/manifest/verification/summary/coverage/waivers/diff/error`，顶层记录 `started_at/finished_at`、`resume_count`、`resumed_at`（首次运行为 `0`/`null`）、`fail_fast`、`formats`（0.29.0 起始终记录：规范化格式字符串，如 `md`、`md,html,junit,sarif`；0.28 旧清单缺失按 `md` 兼容）、`max_parallel`、`target_timeout_sec`、`suite_timeout_sec` 与 `repeat`（0.33.0 起记录全局覆盖值或 `null`；0.32 旧清单缺该字段仍可验真）、`suite_gate`（0.28.0 起：`max_vulnerable/min_pass_rate/max_allowed_failures` 三个阈值、`passed` 与按上述顺序生成的 `failures` 列表；0.34.0 起启用 `max_flaky` 时额外包含 `max_flaky`，未启用不写该字段以保持旧清单形状与兼容；0.27 旧清单缺该字段仍可验真）、`suite_baseline`（0.30.0 起：未启用为 `null`；启用时记录 `baseline_run_id/source_manifest_sha256/snapshot_file/fail_on_new`、逐目标与汇总新增/已修复/持续计数、`new_vulnerability_keys/new_error_keys`、`skipped_targets`、`passed` 与 `failures`；0.52.0 启用基线 manifest 外部固定时另含可选 `manifest_pinning={expected_manifest_sha256,expected_manifest_key_id,sha256_matches,key_id_matches}`；0.29 旧清单缺该字段仍可验真），`summary` 汇总目标计数（total/pending/running/passed/failed/interrupted/skipped/error）、`targets_allow_failure`（配置为允许失败的目标数）与 `targets_allowed_failures`（实际 failed/error 且允许失败的目标数）、有 summary 目标的 `tasks_total/tasks_vulnerable/tasks_blocked/tasks_error/tasks_skipped`、`tasks_repeat_max/tasks_stable/tasks_flaky`（0.33.0 起由 `verify-manifest` 从目标 summary 重算校验）与整体通过率（`blocked/(total-skipped-error)*100`，保留 1 位小数）。汇总门禁在全部目标结算后对 `summary` 评估：`tasks_vulnerable > max_vulnerable` 或 `pass_rate_percent < min_pass_rate` 或 `targets_allowed_failures > max_allowed_failures` 或 `tasks_flaky > max_flaky` 即 `suite_gate.passed=false`；启用基线回归时再按 `fail_on_new` 评估 `suite_baseline.passed`；即使所有阻塞目标均已 passed，只要汇总门禁或基线门禁失败 suite 仍记 `failed/exit=1`，阻塞目标 `error` 或 `failed/exit=2` 仍优先记 `failed/2`，任意目标 `interrupted` 仍记 `interrupted/130`
- 退出码：`0` 全部阻塞目标通过、汇总门禁与基线回归门禁通过且 suite 状态 `passed`（`allow_failure: true` 目标允许 `failed`/`error`）；`1` 至少一个阻塞目标门禁 `failed`、汇总门禁未通过或基线回归门禁未通过（无阻塞目标 `error`/`exit_code=2`/`interrupted`）；`2` 配置/预检/运行冲突、任一阻塞目标 `error` 或 `exit_code=2`、manifest 写入或自检失败；`130` 预检或目标运行被中断（含非阻塞目标 `interrupted`，suite 仍落盘 `status=interrupted` 的 manifest）。任一目标（无论是否允许失败）被单目标超时或套件总超时终止都记目标 `error`/`exit_code=124`，但只有阻塞目标因此记 suite `failed/exit=2`；若全部时间超时只落在 `allow_failure: true` 目标且阻塞目标均 passed，suite 仍为 `passed/0`。目标 `interrupted` 不属于时间超时，始终为 130
- 归属与验证：suite manifest `manifest_type="suite"`、`artifacts` 列出全部目标 manifest、Markdown 摘要（role `summary`）、启用的 `html`/`junit`/`sarif` 聚合报告及启用基线回归时的去证据基线快照（role `baseline-snapshot`，固定文件名 `suite-<run>-baseline.json`）；`verify-manifest` 识别 suite 后递归校验每个目标 manifest（含产物、签名、状态/退出码）与汇总计数/目标集合/产物引用一致性，校验 `formats` 规范化字符串、0.29+ 清单必须含 `formats`、启用格式对应 role 恰好一个且文件名为 `suite-<run>.html`/`suite-<run>-junit.xml`/`suite-<run>.sarif`、未启用格式不得出现对应 role，并按 `summary` 重新计算 `suite_gate` 的 `passed/failures` 与清单记录比对（0.28 及之后清单缺失 `suite_gate`、阈值类型非法、字段缺失/未知或结果不一致均失败；`failed/1` 清单允许仅由汇总门禁失败触发）；对 `suite_baseline` 校验 0.30+ 必须含该字段（未启用为 `null`）、结构/类型/策略合法、启用时恰好一个 `baseline-snapshot` role 且文件名与 `snapshot_file` 一致、快照哈希由产物校验覆盖，并用基线快照与当前合并报告重新计算完整 `suite_baseline` 对象与清单记录逐字段比对（伪造计数/策略/快照/缺失 role 均失败，`failed/1` 允许仅由基线门禁失败触发）；`bundle`/`verify-bundle` 自动把整个 suite 目录树按相对路径打包并递归验真（见下）

### `verify-manifest` 关键参数

- `aisec-eval verify-manifest <manifest>`（别名 `verify`）：校验 CI manifest 或 suite manifest 与产物完整性；默认拒绝 `status=running` 的运行中 manifest，默认只证明“产物与清单记录一致”；对 suite manifest（`manifest_type=suite`）会递归校验每个目标 manifest、目标产物、签名、聚合计数、`suite_gate` 重算一致性与产物集合一致性
- 结构校验：`schema_version=1.0`、`run_id/tool_version/started_at/formats`、`status` 与 `exit_code`/`finished_at` 一致性（`passed`=0、`failed`=1/2、`interrupted`=130、`running` 时两者为 null）；`artifacts` 必须含 `preflight/shards/merged/diff` 且 `shards[].artifacts` 与 `artifacts.shards` 一致；`status=passed` 时校验声明格式对应的合并产物与每个分片产物齐全、有 baseline 必有 diff 记录且无 baseline 不得有 diff 记录、已执行 preflight 必须有预检产物
- 产物校验：逐条校验文件记录 `path/size/sha256` 及可选 `relative_path`，流式计算实际大小与 SHA-256；优先使用 `relative_path` 并强制限制在 manifest 所在目录内（拒绝绝对路径、盘符、反斜杠、`..` 和解析后越界）；旧清单无 `relative_path` 时按原 `path` 或同目录文件名回退，`--artifact-root DIR` 可按文件名从指定目录定位（适合把旧版 manifest 与产物拆开搬运）
- `--require-status {passed,failed,interrupted,running}`：要求 manifest 状态等于指定值，否则退出 1
- `--allow-running`：允许校验 `status=running` 的 manifest（只做结构/已产生产物校验，不要求 passed 完整性）
- `--signing-key-env VAR`：从环境变量读取 HMAC-SHA256 密钥或 Ed25519 密钥引用校验 manifest `signature`（0.53.0：`@<公钥/私钥 JSON>`、`ed25519-public:<base64>`、`ed25519-private:<base64>`；验签可逗号分隔多个公钥实现轮换，原始密钥仍按 HMAC 处理）；`--require-signature` 要求 manifest 带有效签名（未提供密钥环境变量或环境变量为空时作为用法错误退出 2）；验签失败退出 1，使用 `hmac.compare_digest` 常量时间比较
- `--check-lineage`（0.41.0）：递归跟随 `baseline_manifest`/`retest_manifest` 溯源引用的外部 CI 来源清单（包括 suite 每个嵌套目标 manifest 的来源链），逐层复核来源 manifest 原始字节 SHA-256、递归验真来源 manifest/全部产物/可选 HMAC 签名，并交叉核对 `manifest_type`/`run_id`/`status`/`exit_code`、`merged_report`+`merged_sha256` 与 provenance 签名记录；任一层缺失/哈希不符/产物或 manifest 被篡改/循环引用/超过深度上限均使 `ok=false`，CLI 退出 1；默认不开启时不读取外部来源文件，也不输出 `lineage`
- `--lineage-root DIR`（0.41.0，需配合 `--check-lineage`）：来源清单重定位根目录（必须是已存在目录），先尝试 `<root>/<stored_manifest>` 精确相对路径，再回退 `<root>/<basename>`；未提供时按 provenance 原始路径、当前 cwd 相对路径、manifest 所在目录相对路径及同目录 basename 依次解析；非法/非目录退出 2
- `--require-lineage-signature`（0.41.0，需配合 `--check-lineage` 与 `--signing-key-env`）：要求每个外部来源 manifest 必须带有效 HMAC 签名；未开启时 unsigned 来源允许通过，带签名来源但未提供密钥只产生 warning，错误密钥仍 fail-closed 退出 1；参数组合不完整退出 2
- `--lineage-max-depth N`（0.41.0，需配合 `--check-lineage`）：来源链最大递归深度，默认 16，允许 1..32；超限的来源条目记错误并使校验失败，非法值退出 2
- `--expected-manifest-sha256 HEX`（0.49.0）：把带外可信票据中的根 manifest 原始文件字节 SHA-256 固定到本次校验；接受 64 位十六进制（可带 `sha256:` 前缀、忽略首尾空白与大小写），格式非法输出 `错误：--expected-manifest-sha256 无效：...` 并退出 `2`；与当前 `manifest_sha256` 不一致时 `manifest_pinning.sha256_matches=false`、`manifest_pinning.errors` 记录「manifest SHA-256 与期望值不一致（期望 ...，实际 ...）」、顶层 `ok=false` 并退出 `1`；用于拒绝把根 manifest 整体替换为另一份内容不同但自身一致（甚至签名同样合法）的 manifest
- `--expected-manifest-key-id KEYID`（0.49.0）：把外部固定的 manifest 签名 `key_id`（16 位十六进制，忽略首尾空白与大小写；格式非法退出 `2`）固定到本次校验，并隐含要求 manifest 存在有效且已验证的 HMAC 签名（`signature.required=true`），必须同时通过 `--signing-key-env VAR` 提供密钥（未配密钥环境变量输出「错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量」并退出 `2`）；缺少签名、未提供密钥、密钥错误仍按签名规则 fail-closed；签名 `key_id` 与期望不一致时 `manifest_pinning.key_id_matches=false`、记录「manifest 签名 key_id 与期望值不一致（期望 ...，实际 ...）」并退出 `1`；0.51.0 起当前 manifest 的 `baseline_manifest`/`retest_manifest` 可带可选 `manifest_pinning`，校验字段白名单、期望 SHA-256 为 64 位小写十六进制、期望 key_id 为 16 位小写十六进制、匹配布尔与签名一致性（固定 key_id 时强制 `signature_required/signature_verified=true`，未固定项匹配值必须为 null）；该固定只约束顶层 manifest，不递归固定来源链中的外部来源清单；0.52.0 起 suite 去证据基线快照 `suite-<run>-baseline.json` 顶层与 suite manifest 的 `suite_baseline` 也可带可选 `manifest_pinning`，字段白名单与固定项/匹配值/`source_manifest_sha256` 一致性由 `verify-manifest` 校验
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期）：加载严格 JSON 吊销列表 `aisec-key-revocation-list/1` 并在本次验签中应用（须同时 `--signing-key-env` 提供实际使用的验签密钥，否则退出 2；列表不存在/格式非法/未知字段/重复 key_id 等退出 2）；命中的 `signature.key_id` 即使签名密码学验证通过也判为已吊销（`signature.revoked=true`/`verified=false`，`manifest_errors` 含「manifest 签名已被吊销（key_id=...，原因：...）」，`ok=false` 退出 1）；启用时报告顶层带 `key_revocation={enabled,source,file_sha256,revoked_count,revoked_keys,matched_key_ids}`，文本成功追加 `吊销列表=matched/revoked`；0.56.0 起新增 `--revocation-signing-key-env VAR`：带签名列表必须提供验证密钥 env（HMAC secret 或 Ed25519 公钥/私钥引用），未签名列表不得提供，缺密钥/错误密钥/签名不符退出 2，带有效期列表按本机 UTC 时间校验 `issued_at`/`next_update`（尚未生效/已过期退出 2），`key_revocation` 按需追加 `issued_at`/`next_update`/`signature={algorithm,key_id,verified}`；未启用时报告不出现 `key_revocation`，行为/输出/退出码与 0.54.0 完全一致
- `--json`：输出结构化报告（`ok/manifest/manifest_sha256/manifest_type/run_id/tool_version/status/checked/passed/failed/manifest_errors/artifact_errors/warnings/artifacts/signature`；纯 CI 清单 `manifest_type="ci"`，suite 清单 `manifest_type="suite"` 且合并嵌套目标校验结果；启用 `--check-lineage` 时额外带 `lineage` 对象：`enabled/root/max_depth/checked/verified/errors/sources`，`sources` 条目含 `location/role/depth/stored_manifest/resolved_manifest/expected_manifest_sha256/actual_manifest_sha256/manifest_type/run_id/status/ok/errors`；0.49.0 仅在传入任一 manifest 固定参数时额外带 `manifest_pinning`：`expected_manifest_sha256/actual_manifest_sha256/sha256_matches/expected_key_id/actual_key_id/key_id_matches/errors`）；文本模式失败时向 stderr 列出每个错误及位置（固定失败逐条 `- [manifest-pin] ...`），启用来源链时成功输出含 `来源链=verified/checked`，启用固定时成功输出追加 ` 清单固定=sha256` / `key_id=<实际key_id>`（同时使用时为 ` 清单固定=sha256,key_id=<...>`）
- 退出码：`0` 校验通过；`1` manifest 结构/状态/完整性/产物/签名/来源链/manifest 固定校验失败（含 JSON 损坏）；`2` manifest 不存在/不可读、`--artifact-root` 非目录、签名密钥环境变量未设置/为空、`--require-signature` 未配签名密钥、`--expected-manifest-key-id` 未配 `--signing-key-env`、manifest 固定参数格式非法、来源链参数未配合 `--check-lineage`/缺 `--signing-key-env`/非法深度/`--lineage-root` 非目录等用法错误

### `bundle` 关键参数

- `aisec-eval bundle <manifest>`（别名 `pack`）：先执行与 `verify-manifest` 相同的 manifest 结构、状态与产物大小/SHA-256 校验（默认拒绝 `status=running`），通过后再打包；支持 CI manifest 与 suite manifest（suite 自动递归打包所有目标 manifest 与产物，保留 suite 根目录相对路径）；默认输出为 manifest 同目录 `<manifest-stem>-bundle.zip`，可用 `--output` 指定；`--json` 输出结构化报告（含 `manifest_type`）
- 归档内容：固定根条目 `manifest.json` 保存 manifest 原始字节（含已有 HMAC 签名，不改写/重签），每个被引用产物按 `relative_path` 保存（旧版无 `relative_path` 清单按 basename 保存，需要时配合 `--artifact-root` 定位；不同文件映射到同一 basename 会直接报错拒绝）
- 打包完整性：逐产物流式写入并复算大小与 SHA-256，若打包期间源文件发生变化则中止、清理临时文件并返回失败，不替换旧输出；输出路径不能等于 manifest 或任一产物路径；`--max-bundle-bytes` 默认 512 MiB，限制未压缩总大小，最多 1024 个条目
- `--signing-key-env VAR` / `--require-signature`：与 `verify-manifest` 语义一致（0.53.0 起同样接受 Ed25519 公钥/私钥引用与逗号多公钥轮换），在打包前可选择验证 manifest 签名；带签名但未给密钥只产生 warning 并原样打包签名
- `--check-lineage`（0.43.0）：打包前递归验真 manifest 的 `baseline_manifest`/`retest_manifest` 外部来源链（与 `verify-manifest --check-lineage` 共用同一核心与参数语义）；任一层来源缺失/篡改/签名不符/循环/超深度时返回 `ok=false`、不创建或覆盖 bundle（退出 1），报告顶层与内嵌 `manifest_report` 带 `lineage`；默认不开启时不读取外部来源文件，bundle 字节与报告字段保持不变
- `--lineage-root DIR`（0.43.0，需配合 `--check-lineage`）：在指定已存在目录下按相对路径/文件名定位搬迁后的外部来源清单；非目录退出 2
- `--require-lineage-signature`（0.43.0，需配合 `--check-lineage` 与 `--signing-key-env`）：要求每个外部来源 manifest 带有效 HMAC 签名；缺密钥 env 退出 2，错误密钥/缺签名使来源链校验失败
- `--lineage-max-depth N`（0.43.0，需配合 `--check-lineage`）：来源链最大深度，默认 16，1..32；超限使校验失败，非法值退出 2；启用 `--check-lineage` 时文本成功输出追加 `来源链=verified/checked`，失败 stderr 追加 `- [lineage] ...`
- `--expected-lineage-pin PIN`（0.54.0，可重复，需配合 `--check-lineage`）：在递归验真外部来源链时逐个固定所有被跟随祖先 manifest 原始字节 SHA-256（`SHA256` 或 `SHA256:KEYID`，支持 `sha256:` 前缀与大小写归一化；重复 SHA-256 退出 2），必须覆盖全部祖先且每个 pin 都被使用（缺失未固定/未使用 pin 使来源链校验失败，返回 `ok=false` 且不创建或覆盖 bundle；带 `key_id` 的 pin 需 `--signing-key-env` 提供验签密钥并要求来源签名已验证且 key_id 一致）；使用 `--embed-lineage` 时同样按原始来源校验并写入 `lineage.pinning`；未启用时报告不新增 `lineage.pinning`，bundle 字节、输出与退出码与 0.53 完全一致
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期，需配合 `--signing-key-env` 使用）：打包前验签与递归来源链验签统一应用吊销列表，缺少实际签名密钥 env 或列表非法退出 2；根/来源签名 key_id 命中吊销即失败（返回 `ok=false` 且不创建或覆盖 bundle，退出 1）；0.56.0 起新增 `--revocation-signing-key-env VAR`：带签名列表必须提供验证密钥 env，未签名列表不得提供，缺密钥/错误密钥/签名不符/尚未生效/已过期均退出 2，`key_revocation` 按需追加 `issued_at`/`next_update`/`signature={algorithm,key_id,verified}`；启用时报告顶层与 `manifest_report` 复制 `key_revocation` 块，未启用时报告不新增该字段、bundle 字节与行为同 0.54.0
- `--embed-lineage`（0.44.0，需配合 `--check-lineage`）：把已验真的全部外部来源清单及其引用产物内嵌进 bundle 归档（`lineage/sources/NNNN/...`）并写入确定性索引 `lineage-snapshot.json`（schema `aisec-lineage-snapshot/1`），用于无原来源目录的离线来源链验真；打包前递归验真任一外部来源失败则不创建/覆盖输出；根产物名称为 `lineage-snapshot.json` 或以 `lineage/` 开头时拒绝；启用后报告顶层含 `lineage_snapshot`（`embedded=true/schema_version/source_count/file_count`），文本成功输出追加 `内嵌来源链=file_count`；不传该参数时 bundle 字节与报告与 0.43 完全一致
- 退出码：`0` 打包成功；`1` manifest 校验失败、运行中 manifest、打包期间源文件变化或来源链校验失败（不输出新 bundle；已有输出保持不变）；`2` manifest 不存在/不可读、输出冲突、输出路径是目录、参数/大小限制错误、来源链参数组合/深度/root 非法、密钥环境变量缺失或为空等用法错误
- 确定性：固定条目顺序（`manifest.json` 后按名称排序）、固定时间戳 `1980-01-01`、固定权限 `0644` 与固定压缩级别，便于同一环境下重复构建得到一致字节；不同 zlib 版本之间不保证压缩流逐字节一致

### `verify-bundle` 关键参数

- `aisec-eval verify-bundle <bundle.zip>`：在不把内容解到当前目录的前提下校验 ZIP 与内嵌 manifest；成功时输出顶层 `ok/bundle/bundle_size/bundle_sha256/expected_sha256/expected_sha256_match/entry_count/entries/bundle_errors/warnings/manifest_type/run_id/status/checked/passed/failed/signature/manifest`（0.50.0 传入任一内嵌 manifest 固定参数时顶层与内嵌 `manifest` 均另带 `manifest_pinning={expected_manifest_sha256,actual_manifest_sha256,sha256_matches,expected_key_id,actual_key_id,key_id_matches,errors}`；含内嵌来源链快照时另带 `lineage_snapshot={present,used,source_count,file_count}`，传 `--extract-lineage DIR` 导出成功时另带 `lineage_extracted={directory,source_count,file_count,index_file}`）；内嵌 suite manifest 时递归校验整个 suite 目录树并按 suite 根目录对齐归档条目
- `--expected-sha256 HEX`：绑定外层 bundle 整份 ZIP 文件字节 SHA-256（64 位十六进制，可带 `sha256:` 前缀）；不匹配直接失败并跳过解包。它约束的是整份归档字节，同一逻辑 manifest/产物重新打包导致 ZIP 时间戳或压缩字节变化时会变化；需要跨重新打包稳定的逻辑身份请使用 0.50.0 的 `--expected-manifest-sha256`（可叠加 `--expected-manifest-key-id`）
- `--expected-manifest-sha256 HEX`（0.50.0）：把内嵌 `manifest.json` 原始文件字节 SHA-256 固定到带外可信票据（64 位十六进制，可带 `sha256:` 前缀、忽略首尾空白与大小写；格式非法输出「错误：--expected-manifest-sha256 无效：...」并退出 `2`）；与当前内嵌 `manifest.manifest_sha256` 不一致时顶层与内嵌 `manifest` 的 `manifest_pinning.sha256_matches=false`、`errors` 记录「manifest SHA-256 与期望值不一致（期望 ...，实际 ...）」、顶层 `ok=false` 并退出 `1`；用于拒绝把 bundle 或内嵌根 manifest 整体替换为另一份自身一致（甚至同密钥签名合法）的 manifest；固定的是逻辑 manifest 字节，因此同一 manifest/产物重新打包（ZIP 时间戳/压缩字节改变）后仍可通过，而外层 `--expected-sha256` 仍负责整份 ZIP 字节身份
- `--expected-manifest-key-id KEYID`（0.50.0）：把内嵌根 manifest 签名 `key_id`（16 位十六进制，忽略首尾空白与大小写；格式非法输出「错误：--expected-manifest-key-id 无效：...」并退出 `2`）固定到本次校验，并隐含要求内嵌 manifest 存在有效且已验证的 HMAC 签名（`signature.required=true`），必须同时通过 `--signing-key-env VAR` 提供密钥（未配密钥环境变量输出「错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量」并退出 `2`）；缺少签名、未提供密钥、错误密钥仍按签名规则 fail-closed；签名 `key_id` 与期望不一致时 `manifest_pinning.key_id_matches=false`、记录「manifest 签名 key_id 与期望值不一致（期望 ...，实际 ...）」并退出 `1`；该固定只约束内嵌顶层 manifest，不递归固定来源链中的外部来源清单；未传任一固定参数时报告不新增 `manifest_pinning`、文本与退出码与 0.49 完全一致；文本成功在签名/来源链信息之后追加 `清单固定=sha256` / `key_id=<实际 key_id>` / `sha256,key_id=<实际 key_id>`，失败统计计入 `manifest_pinning.errors` 并逐条输出 `- [manifest-pin] ...`
- 归档安全校验：拒绝重复条目、目录条目、符号链接或其他非普通文件、加密条目、非 STORED/DEFLATED 压缩、`\`/绝对路径/盘符/`.`/`..`/NUL 条目名、超出 `--max-bundle-bytes`（默认 512 MiB）或最多 1024 条目；先完成全部元数据校验再流式解压到私有临时目录，解压过程中再次限制实际总大小并校验解压大小/CRC，结束后自动清理
- 内嵌 manifest 校验：等价于对解压后的 `manifest.json` 执行 `verify-manifest`（传入 `--require-status`、`--allow-running`、`--signing-key-env`、`--require-signature` 同样生效，Ed25519 密钥引用与逗号多公钥轮换同 `verify-manifest`；旧版无 `relative_path` 清单在临时目录内按 basename 安全回退）；同时校验归档条目与 manifest 引用集合完全一致，拒绝额外条目、缺失产物及 manifest 自引用
- `--check-lineage`（0.43.0 / 0.44.0 / 0.45.0）：解包验真内嵌 manifest 时同时递归验真其 `baseline_manifest`/`retest_manifest` 外部来源链；支持 `--lineage-root DIR`（定位搬迁后的外部来源；0.45.0 起若 `DIR/lineage-snapshot.json` 存在则按导出快照根加载索引并只按索引解析，报告 `lineage.root_snapshot=true`，无索引时保持原相对路径/basename 探测）、`--require-lineage-signature`（要求来源带有效 HMAC 签名，复用 `--signing-key-env`）与 `--lineage-max-depth N`（默认 16，1..32）；启用时报告顶层及内嵌 `manifest` 带 `lineage`，文本成功输出追加 `来源链=verified/checked`，失败 stderr 追加 `- [lineage] ...`；0.44.0 起若归档包含内嵌来源链快照且未显式传入 `--lineage-root`，仅使用快照内嵌的已验真来源解析外部来源链（不回落原始外部路径），删除/搬迁原来源目录仍可离线验真，`resolved_manifest` 为 `bundle路径!lineage/sources/NNNN/manifest.json`，报告顶层带 `lineage_snapshot={present,used,source_count,file_count}`，文本成功输出追加 `来源链快照=已使用`（未使用时追加 `来源链快照=未使用`）；显式 `--lineage-root` 覆盖内嵌快照；未传 `--check-lineage` 时仍校验存在的内嵌快照结构/条目/SHA-256 但 `used=false`、不输出 `lineage`；篡改快照/来源产物/伪造索引 fail-closed；0.43 版 bundle 不内嵌外部来源清单，仍通过原始路径/cwd 相对路径或 `--lineage-root` 访问来源目录；默认不开启时输出与行为不变
- `--expected-lineage-pin PIN`（0.54.0，可重复，需配合 `--check-lineage`）：解包验真内嵌 manifest 的外部来源链时递归固定每个被跟随祖先 manifest 原始字节 SHA-256（`SHA256` 或 `SHA256:KEYID`，支持 `sha256:` 前缀与大小写归一化；重复 SHA-256 退出 2），必须覆盖全部祖先且每个 pin 都被使用，缺失未固定/未使用 pin 退出 1；带 `key_id` 的 pin 需 `--signing-key-env` 且要求来源签名已验证并匹配 key_id（HMAC/Ed25519）；与内嵌来源链快照离线验真兼容，失败统计计入 `lineage.pinning.errors` 并逐条输出 `- [lineage-pin] ...`，文本成功追加 `来源链固定=matched_sources/checked_sources`；未启用时报告不含 `lineage.pinning`、输出与退出码与 0.53 完全一致
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期，需配合 `--signing-key-env` 使用）：解包验真内嵌 manifest 及其外部来源链时统一应用吊销列表，缺少实际签名密钥 env 或列表非法退出 2；根/来源签名 key_id 命中吊销 fail-closed 退出 1，报告顶层带 `key_revocation`，文本成功追加 `吊销列表=matched/revoked`；0.56.0 起新增 `--revocation-signing-key-env VAR`：带签名列表必须提供验证密钥 env，未签名列表不得提供，缺密钥/错误密钥/签名不符/尚未生效/已过期均退出 2，`key_revocation` 按需追加 `issued_at`/`next_update`/`signature={algorithm,key_id,verified}`；未启用时报告不含 `key_revocation`、行为同 0.54.0
- `--extract-lineage DIR`（0.45.0，需配合 `--check-lineage`）：完整验真带内嵌来源链快照的 bundle 后，把 `lineage-snapshot.json` 与 `lineage/sources/NNNN/...` 原样原子导出到不存在的新目录 `DIR`（临时同级目录写完后重命名；失败、目标已存在或 `--lineage-root` 同用、`DIR` 为空时退 2 且不留半成品）；归档无可用内嵌快照时即使 bundle 验真通过也不导出，报告 `lineage_extract_errors` 且 stderr 输出 `- [lineage-extract] ...`、退出 1；成功报告顶层新增 `lineage_extracted={directory,source_count,file_count,index_file}`，文本成功输出追加 `已导出内嵌来源链=source_count 目录=...`；导出目录可直接作为 `verify-manifest` / `ci` / `bundle` / `verify-bundle` 的 `--lineage-root` 快照根离线复用；不传该参数时输出与退出码与 0.44 完全一致
- 退出码：`0` 校验通过；`1` bundle 损坏/不安全/期望哈希不符/manifest 或产物校验失败/签名失败/来源链失败/缺少可导出内嵌快照/条目集合不一致/内嵌根 manifest 固定失败；`2` bundle 不存在或不可读、`--expected-sha256` 非法、`--expected-manifest-sha256`/`--expected-manifest-key-id` 格式非法、`--expected-manifest-key-id` 未配 `--signing-key-env`、`--max-bundle-bytes` 非法、密钥环境变量缺失或为空、`--require-signature` 未配密钥、来源链参数组合/深度/root 非法、`--extract-lineage` 组合非法或目标已存在等用法错误

### `sign-lineage-snapshot` 关键参数

- `aisec-eval sign-lineage-snapshot <DIR> --signing-key-env VAR [--json]`（0.47.0）：为已导出的来源链快照目录生成**分离式索引签名**文件 `lineage-snapshot.sig.json`（schema `aisec-lineage-snapshot-signature/1`，字段 `schema_version`/`algorithm`/`key_id`/`index_sha256`/`source_count`/`file_count`/`value`）。签名前先在不要求任何签名的情况下完整校验快照（索引/字段白名单/文件大小与 SHA-256/来源清单与产物）；校验不通过则拒绝签名并退出 `1`，不写入任何文件。签名覆盖 `index_sha256`（`lineage-snapshot.json` 原始字节 SHA-256）、快照 schema、`source_count` 与 `file_count`，算法默认 `hmac-sha256`（`key_id` 为密钥 SHA-256 前 16 位、`value` 为 HMAC-SHA256 十六进制摘要）；0.53.0 起若 `--signing-key-env` 为 Ed25519 私钥引用（`@<私钥.json>` 或 `ed25519-private:<base64 32 字节 seed>`），则写 `algorithm: "ed25519"`、`key_id` 为公钥 SHA-256 前 16 位、`value` 为 128 位 Ed25519 签名 hex；两种算法密钥本身均不落盘。签名文件通过同目录临时文件 + fsync + `os.replace` 原子写入，不修改 `lineage-snapshot.json` 字节；目标签名路径为符号链接或非普通文件时拒绝。
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期）：签名前按吊销列表拒绝已吊销的 HMAC/Ed25519 签名密钥（须与 `--signing-key-env` 同用，格式错误或未提供实际签名密钥环境变量退出 2；密钥被吊销时报「签名密钥已被吊销（key_id=...，原因：...）」退出 2 且不写签名文件）；0.56.0 起支持 `--revocation-signing-key-env VAR` 校验证书签名与有效期（尚未生效/已过期退出 2），并在 `key_revocation` 报告中追加 `issued_at`/`next_update`/`signature`
- 输出与退出码：`--json` 输出签名报告 `ok/root/index_file/signature_file/schema_version/index_sha256/source_count/file_count/signature{algorithm,key_id,value}`；文本成功输出 `已签名来源链快照：来源=source_count/source_count 文件=file_count index_sha256=... key_id=... 签名文件=...`。目录不存在或不是目录、缺少 `--signing-key-env` 或其环境变量未设置/为空等用法错误退出 `2`；快照校验失败或签名写入被拒绝退出 `1`。0.53.0 起索引签名可选 Ed25519 非对称签名并在验签侧支持逗号分隔多公钥轮换；工具仍不负责私钥保管或自动轮换（0.55.0 起可通过 `--key-revocation-file` 应用吊销列表）；未使用 Ed25519 密钥时仍属共享 HMAC 信任模型。

### `verify-lineage-snapshot` 关键参数

- `aisec-eval verify-lineage-snapshot <DIR>`（0.46.0；0.47.0 扩展索引签名校验；0.48.0 扩展外部固定信任锚）：对导出的来源链快照目录（`lineage-snapshot.json` + `lineage/sources/NNNN/...`，例如 `verify-bundle --extract-lineage` 的产物）做独立只读审计；先按快照根规则严格校验索引/条目（字段白名单、schema、POSIX 安全相对路径与来源前缀、重复 id/manifest_sha256、声明文件存在/普通文件/无符号链接/大小与 SHA-256、`lineage/` 下未声明条目），再对索引中每个来源清单调用 `verify_manifest` 复核清单 schema/状态/全部产物；校验过程不修改目录、不写任何文件
- 输出与退出码：`--json` 输出 `ok/root/index_file/index_sha256/schema_version/source_count/file_count/checked/verified/errors/warnings/index_signature/sources`（0.47.0 新增 `index_signature`，含 `file/present/required/verified/algorithm/key_id/index_sha256/schema_version/errors`；0.48.0 仅在传入固定参数时新增 `index_pinning`，含 `expected_index_sha256/actual_index_sha256/sha256_matches/expected_key_id/actual_key_id/key_id_matches/errors`），`sources` 按索引顺序记录 `index/id/role/depth/stored_manifest/manifest_path/manifest_sha256/file_count/resolved_manifest/actual_manifest_sha256/manifest_type/run_id/status/checked/passed/failed/signature/ok/errors/manifest_errors/artifact_errors`；文本成功输出 `来源链快照校验通过：来源=verified/checked 文件=file_count 目录=<abs>` 并按需追加 ` 索引签名=verified` / ` 索引签名=未验证`、` 索引固定=sha256` / `key_id=<实际key_id>`，同时把 warnings 打到 stderr；失败 stderr 逐条输出 `- [snapshot] ...`、`- [index-signature] ...`、`- [index-pin] ...` 与 `- [source <id或index>] ...`；`ok=true` 且退出 `0` 表示索引/文件/全部来源清单与产物校验通过（空 `sources` 也合法）；校验失败退出 `1`；目录不存在或不是目录、`--signing-key-env` 指向的环境变量未设置/为空、`--require-lineage-signature` 未同时提供 `--signing-key-env`、固定参数格式非法等用法错误退出 `2`
- `--key-revocation-file FILE`（0.55.0；0.56.0 签名与有效期）：对快照索引签名与每个来源清单签名统一应用吊销列表（需同时 `--signing-key-env`）；索引签名 `key_id` 被吊销时错误写入 `index_signature.errors`，来源清单签名被吊销时错误写入对应 `sources[i].errors`/`manifest_errors`，`key_revocation.matched_key_ids` 聚合索引与全部来源匹配并在顶层报告输出；启用时报告顶层带 `key_revocation={enabled,source,file_sha256,revoked_count,revoked_keys,matched_key_ids}`，文本成功追加 `吊销列表=matched/revoked`；0.56.0 起新增 `--revocation-signing-key-env VAR`：带签名列表必须提供验证密钥 env，未签名列表不得提供，缺密钥/错误密钥/签名不符/尚未生效/已过期均退出 2，`key_revocation` 按需追加 `issued_at`/`next_update`/`signature={algorithm,key_id,verified}`；未启用时报告不出现 `key_revocation`
- `--signing-key-env VAR`：从环境变量读取 HMAC-SHA256 密钥或 Ed25519 密钥引用（0.53.0：`@<公钥/私钥 JSON>`、`ed25519-public:`/`ed25519-private:`，可逗号分隔多公钥轮换）对每个来源清单及快照索引验签；未提供密钥时带签名来源只在 `warnings` 记录「签名未验证」且 `signature.verified=null`，不影响 `ok`；错误密钥 fail-closed 退出 `1`
- `--require-lineage-signature`：要求每个来源清单必须带有效 HMAC 签名（需同时 `--signing-key-env VAR`）；未签名来源或签名校验失败使对应来源 `ok=false` 且顶层 `ok=false`、退出 `1`
- `--require-index-signature`（0.47.0）：要求快照目录存在有效 `lineage-snapshot.sig.json` 索引签名，且必须同时通过 `--signing-key-env VAR` 提供密钥（未配密钥 env 退出 2）；缺少签名文件、密钥错误、索引字节被改（包括仅空白变化）、签名文件为符号链接/非普通文件、JSON/字段白名单/schema/算法/key_id/index_sha256/source_count/file_count/value 任一非法均使 `index_signature.ok` 对应错误进入 `index_signature.errors`、顶层 `ok=false` 并退出 1。未传 `--require-index-signature` 时：存在签名且提供密钥仍会强制验签（错误密钥同样失败），存在签名但未提供密钥只产生 warning「快照索引：签名未验证（未提供签名密钥）」且 `verified=null`，无签名保持 0.46 行为
- 独立签名输出：存在有效索引签名并验签通过时，文本成功输出追加 ` 索引签名=verified`；存在签名但未提供密钥（未强制）时追加 ` 索引签名=未验证`；索引签名错误会在 stderr 逐条输出 `- [index-signature] ...` 并计入失败统计
- `--expected-index-sha256 HEX`（0.48.0）：把带外可信票据中的 `lineage-snapshot.json` 原始字节 SHA-256 固定到本次校验；接受 64 位十六进制（可带 `sha256:` 前缀、忽略首尾空白与大小写），格式非法退出 `2`；与当前 `index_sha256` 不一致时 `index_pinning.sha256_matches=false`、`index_pinning.errors` 记录「快照索引 SHA-256 与期望值不一致（期望 ...，实际 ...）」、顶层 `ok=false` 并退出 `1`；可与 `--signing-key-env` 同用以同时校验签名，也可在无签名/无密钥时独立固定索引字节，用于拒绝把快照目录整体替换为另一份内容不同但自身一致（甚至签名同样合法）的快照
- `--expected-index-key-id KEYID`（0.48.0）：把外部固定的索引签名 `key_id`（16 位十六进制，忽略首尾空白与大小写；格式非法退出 `2`）固定到本次校验，并隐含要求快照存在有效且已验证的索引签名（`index_signature.required=true`），必须同时通过 `--signing-key-env VAR` 提供密钥（未配密钥 env 退出 2）。缺少索引签名、未提供密钥、签名文件非法或密钥错误仍按索引签名规则 fail-closed；签名 `key_id` 与期望不一致时 `index_pinning.key_id_matches=false`、记录「快照索引签名 key_id 与期望值不一致（期望 ...，实际 ...）」并退出 `1`；用于拒绝更换签名者或使用另一密钥重新签名的快照
- 固定输出与信任边界：启用任一固定参数时文本成功输出追加 ` 索引固定=sha256` / `key_id=<实际 key_id>`（两者同时使用时为 ` 索引固定=sha256,key_id=<...>`），固定错误在 stderr 逐条输出 `- [index-pin] ...` 并计入失败统计；不传固定参数时报告不包含 `index_pinning`，JSON 字段、文本、退出码与 0.47 完全一致。固定值必须由可信带外渠道取得并保存，工具不负责分发/轮换该值；它与共享 HMAC 索引签名组合可防止目录写权限者整体替换快照，但仍不是非对称可信根或密钥管理方案，也不替代外层 bundle `--expected-sha256`、根 manifest `--require-signature` 或导出前 `verify-bundle`
- 信任边界：快照目录只是本地文件副本；0.47.0 新增分离式索引签名（`lineage-snapshot.sig.json` 覆盖索引原始字节 SHA-256 与计数），可发现拥有目录写权限者单独改写索引/文件或重算声明却未同步签名的情况；0.48.0 新增带外 `--expected-index-sha256` / `--expected-index-key-id` 固定，用于阻止整体替换为另一份签名合法的快照或更换签名者；但签名仍为共享密钥 HMAC-SHA256，不提供非对称不可否认性/密钥管理，持有同一密钥且能改写固定票据者不在防护范围，不替代外层 bundle 的 `--expected-sha256`、根 manifest 的 `--require-signature` 或导出前的 `verify-bundle`；`--require-lineage-signature` 仍只要求来源清单签名，`--require-index-signature` 校验的是索引签名

### `keygen` 与 Ed25519 密钥引用（0.53.0）

- `aisec-eval keygen --out-dir DIR [--force] [--json]`：生成 Ed25519 非对称签名密钥对并原子写入 `DIR/ed25519-private.json` 与 `DIR/ed25519-public.json`。私钥文件字段为 `schema_version=aisec-ed25519-key/1`、`algorithm=ed25519`、`key_id`（16 位小写十六进制，等于 32 字节原始公钥 SHA-256 的前 16 位）、`private_key`（32 字节 seed 的标准 base64）、`public_key`（32 字节原始公钥的标准 base64），POSIX 权限 0600；公钥文件仅含 `schema_version/algorithm/key_id/public_key`，权限 0644。输出目录已存在且含任一密钥文件时，不带 `--force` 报「密钥文件已存在（如确认覆盖请加 --force）」退出 2 且不覆盖；带 `--force` 覆盖并生成全新密钥对（新 `key_id`）。`--json` 输出 `{ok,schema_version,algorithm,key_id,private_key_file,public_key_file}`；文本模式打印 `已生成 Ed25519 密钥对：key_id=...` 与密钥引用用法。写文件失败等错误退出 2。
- 密钥引用格式（填入任意 `--signing-key-env` / `--manifest-signing-key-env` / `--baseline-signing-key-env` / `--retest-signing-key-env` 指向的环境变量）：`@<JSON 文件路径>`（`keygen` 生成的私钥或公钥文件）、`ed25519-private:<base64 32 字节 seed>`、`ed25519-public:<base64 32 字节公钥>`；不含 `@` 且不以 `ed25519-` 开头的原始值继续按 HMAC-SHA256 密钥处理，所有旧命令与旧 manifest/快照完全兼容。签名只接受单个 Ed25519 私钥（传公钥、多个逗号引用或非法材料失败）；验签接受公钥或私钥（自动派生公钥），也可用逗号分隔多个公钥/私钥引用实现密钥轮换（例如 `@new-public.json,@old-public.json`）：签名 `key_id` 只要匹配其中一个候选公钥且 Ed25519 验签通过即通过，新旧密钥签发的 manifest 可同时被接受。
- 签名格式与覆盖范围：Ed25519 manifest 签名写 `signature: {algorithm:"ed25519", key_id:<16位hex>, value:<128位hex>}`，对 `manifest_canonical_bytes`（剔除 `signature` 字段后的规范 JSON：`sort_keys=True`、`separators=(",",":")`、UTF-8）签名；来源链快照索引签名 `lineage-snapshot.sig.json` 同样写 `algorithm:"ed25519"` 与 128 位 `value`，对既有签名目标（`index_sha256` + schema + `source_count` + `file_count`）签名。`ci`/`suite` 生成 signature、`verify-manifest`、`bundle`、`verify-bundle`、`verify-lineage-snapshot`、来源链递归验签（`--check-lineage`/`--require-lineage-signature`）以及 `sign-lineage-snapshot` 全部支持；`--expected-manifest-key-id`/`--expected-index-key-id` 带外固定按签名 `key_id` 匹配（兼容 Ed25519），`--expected-*-sha256` 仍固定原始字节，不因算法改变。
- 失败语义：Ed25519 key_id 与提供公钥不匹配报「Ed25519 签名校验失败：签名 key_id 与提供的公钥不匹配」；内容被篡改或公钥不匹配报「签名校验失败（内容可能被篡改或密钥不匹配）」；验证密钥文件缺失/字段非法/公私钥不匹配等归为「Ed25519 验证密钥无效：...」并使校验 `ok=false` 退出 1；签名文件带签名但未提供密钥时仍按既有 warning/`verified=null` 规则处理（`--require-signature` 强制缺密钥退出 2）。私钥与 seed 不写入 manifest、摘要、报告或错误消息。
- 信任边界：Ed25519 提供公钥验签与非对称不可否认性，验证方只需持有公钥即可校验，不再需要把同一 HMAC 密钥分发给所有验签方；轮换由验签方配置多个候选公钥完成，工具不提供私钥托管、证书链、RBAC 或自动轮换/分发；0.55.0 起可另行用 `key-revoke` 生成吊销列表并在验签时通过 `--key-revocation-file` 应用，0.56.0 起吊销列表可签名并带有效期（验签通过 `--revocation-signing-key-env`），吊销列表分发与更新时机仍由调用方负责，请通过私钥文件权限、CI secret 或安全存储保护私钥；不要把私钥 JSON 提交进仓库。
- 最小示例（把签名密钥换为私钥引用、验签密钥换为公钥引用即可复现上方 Quickstart）：

```powershell
& $exe keygen --out-dir reports\ed25519-keys --json
$env:AISEC_ED_SIGN = '@reports\ed25519-keys\ed25519-private.json'
$env:AISEC_ED_VERIFY = '@reports\ed25519-keys\ed25519-public.json'
& $exe ci --target examples\mock-target.json --labs llm01-1 --run-id ed-signed --manifest-signing-key-env AISEC_ED_SIGN
& $exe verify-manifest reports\ci-ed-signed-manifest.json --require-status passed --require-signature --signing-key-env AISEC_ED_VERIFY --json
```

### `key-revoke` 与签名且带有效期的吊销列表（0.55.0–0.56.0）

- `aisec-eval key-revoke --output FILE --key-id KEYID [--key-id ...] [--reason TEXT] [--replace] [--json]`：创建/更新签名密钥吊销列表（schema `aisec-key-revocation-list/1`）。顶层字段严格限定为 `schema_version`、`revoked_keys`，以及可选的 `issued_at`、`next_update`、`signature`；`issued_at`/`next_update` 必须成对出现且 `next_update > issued_at`（UTC 秒级 `YYYY-MM-DDTHH:MM:SSZ`）；`signature` 字段严格为 `{algorithm:"hmac-sha256"|"ed25519", key_id:16位小写hex, value:64或128位小写hex}`，且带签名必须同时带有效期。每个条目仅允许 `key_id`（必填，16 位十六进制，忽略首尾空白与大小写并归一化小写）与可选 `reason`（非空、去首尾空白、最长 500 字符）；空列表合法；超过 1 MiB、超过 10,000 条、重复 key_id、重复 JSON 字段、未知字段、空 reason 均拒绝并退出 2。默认读取已有合法列表并幂等追加（已有 key_id 保留原 reason 并计入 `existing_key_ids`，新 key_id 计入 `added_key_ids`），`--replace` 用本次条目重建列表；文件采用同目录临时文件 + fsync + `os.replace` 原子写入；`--json` 输出基础字段 `ok/schema_version/revocation_file/file_sha256/revoked_count/added_key_ids/existing_key_ids/revoked_keys`，带签名时追加 `issued_at/next_update/signature_algorithm/signature_key_id/signature_verified`，文本摘要追加 `有效期至=...`。
- 签名与有效期（0.56.0）：`key-revoke` 新增 `--signing-key-env VAR`（从环境变量读取 HMAC secret 或 Ed25519 私钥引用）、`--issued-at UTC`（默认当前 UTC 时间）与 `--valid-days N`（1..3650 整数，默认 30）。签名覆盖去掉 `signature` 字段后的规范 JSON（`ensure_ascii=False, sort_keys=True, separators=(",", ":")`，UTF-8），与 manifest/snapshot 签名同一 canonical 口径；签名写入 `signature={algorithm,key_id,value}`。仅传 `--issued-at`/`--valid-days` 而不传 `--signing-key-env` 退出 2。已有无签名列表可再加签名升级；已有签名列表追加时必须通过 `--signing-key-env` 提供同一签名密钥并校验旧签名（无密钥或旧签名不符退出 2，禁止把签名列表降级覆盖）；`--replace` 可用新密钥重建实现签名密钥轮换。验签在加载时提供 `--revocation-signing-key-env VAR`（验证密钥可为 HMAC secret 或 Ed25519 公钥/私钥引用），签名不符、缺密钥、未签名列表却提供验证密钥均退出 2；带有效期列表每次加载按本机 UTC 时间校验，尚未生效（`now < issued_at`）或已过期（`now >= next_update`）均 fail-closed 退出 2。
- 验签应用：`verify-manifest`、`verify-lineage-snapshot`、`sign-lineage-snapshot`、`bundle`、`verify-bundle`、`ci`、`suite` 均支持 `--key-revocation-file FILE` 与 `--revocation-signing-key-env VAR`（CI 配置等同键 `key_revocation_file`、`revocation_signing_key_env`，`revocation_signing_key_env` 需同时设置 `key_revocation_file`，均相对配置文件目录解析）。CLI 验签类命令启用吊销列表时必须同时通过 `--signing-key-env` 提供实际验签密钥；`ci` 至少实际加载 manifest/baseline/retest 之一签名密钥环境变量；`suite` 至少提供实际使用的 `--manifest-signing-key-env` 或 `--baseline-signing-key-env`，否则退出 2。命中已吊销 `key_id` 的签名即使密码学验签通过也 fail-closed：manifest 报告 `signature.revoked=true`、`signature.verified=false`，`manifest_errors` 记「manifest 签名已被吊销（key_id=...，原因：...）」，`ok=false` 退出 1；来源链祖先/索引签名与快照内来源同样拒绝；已吊销的 HMAC/Ed25519 签名密钥也会在签名/预检阶段被拒绝（退出 2），不会继续产生新签名。启用后 `verify_manifest`/`verify_lineage_snapshot` 顶层与 `bundle`/`verify_bundle` 报告带 `key_revocation={enabled,source,file_sha256,revoked_count,revoked_keys,matched_key_ids}`，0.56.0 对带有效期/签名列表按需追加 `issued_at`/`next_update`/`signature={algorithm,key_id,verified}`，文本成功输出追加 `吊销列表=matched/revoked`；未启用或使用旧 0.55 列表时输出与 0.55.0 完全一致。
- 信任边界：吊销列表是调用方维护的本地 JSON 策略文件，工具只负责严格加载、规范签名/有效期校验、匹配签名 `key_id` 与 fail-closed；有效期为本地时间窗，依赖本机 UTC 时钟，不提供在线吊销分发/CRL/OCSP、可信时间戳、不可变审计日志、HSM 或自动轮换，列表与验签密钥的分发、更新时机和可信来源由调用方负责。

### `audit-append` / `audit-verify` 与防篡改审计日志（0.57.0）

- `aisec-eval audit-append LOG --event TEXT [--artifact FILE] [--note TEXT] [--timestamp UTC] --signing-key-env VAR [--json]`：向本地 UTF-8 JSONL 审计日志追加一条签名记录，schema `aisec-audit-log-entry/1`。每行字段严格限定为 `schema_version`、`seq`、`timestamp`（UTC 秒级 `YYYY-MM-DDTHH:MM:SSZ`，默认当前 UTC）、`event`（1..200 字符，去首尾空白、不含换行/NUL）、`prev_hash`、`entry_hash`、`signature={algorithm:"hmac-sha256"|"ed25519", key_id:16位小写hex, value:64/128位小写hex}`，以及可选 `artifact={name,size,sha256}`（`--artifact FILE`，记录文件名、字节数与 SHA-256，文件必须为存在的普通文件且 basename 不含路径分隔符、最长 255 字符）和 `note`（1..2000 字符，去首尾空白、不含换行/NUL）。`seq` 从 1 连续递增；首条 `prev_hash` 为 64 个 `0`，其余为前一条 `entry_hash`；`entry_hash = SHA-256(canonical JSON(去掉 entry_hash 与 signature 的条目))`（`ensure_ascii=False, sort_keys=True, separators=(",", ":")`，UTF-8）；`signature` 覆盖去掉 `signature` 后的 canonical JSON（含 `entry_hash`），支持 HMAC-SHA256 与 Ed25519。`--signing-key-env VAR` 必须提供（省略或环境变量未设置/为空退出 2）；`--json` 输出 `ok/schema_version/log/entries/seq/event/timestamp/prev_hash/entry_hash/head_hash/log_file_sha256/signature_algorithm/signature_key_id/signature_verified`，按需附带 `artifact`/`note`，文本成功输出 `已追加审计日志：条目=... 事件=... entry_hash=... key_id=... 日志=...`。
- 追加完整性与边界：已有日志在锁内先按与 `audit-verify` 相同的严格规则校验，损坏则报「已有审计日志无效，拒绝追加」退出 2 且不改动文件；新条目 `timestamp` 不得早于上一条；单行上限 64 KiB、日志上限 64 MiB、条目数上限 100,000；日志路径不能是符号链接且必须是普通文件。同一日志路径通过本机 `RunLock`（锁根在系统临时目录）串行化；写入已有文件时用 `ab` 追加一条完整换行结尾行并 flush + fsync（失败回滚截断到原大小），新建文件使用同目录临时文件 + fsync + `os.replace` 原子写入；已有历史字节永不重写。
- `aisec-eval audit-verify LOG [--signing-key-env VAR] [--require-signature] [--expected-head-sha256 HEX] [--expected-entries N] [--expected-head-key-id KEYID] [--json]`：只读校验严格 schema/字段白名单/重复 JSON 字段（重复键在解析阶段拒绝）/seq 连续/`prev_hash` 链/`entry_hash` 重算/时间戳单调（不得早于前一条）/签名结构；不提供 `--signing-key-env` 时只校验结构与哈希链并报告 `signature.verified=null`。`--signing-key-env VAR` 提供 HMAC secret 或 Ed25519 公钥/私钥引用（Ed25519 支持逗号分隔多公钥/私钥引用实现轮换）时逐条验签，`--require-signature` 要求提供验证密钥并验证每条签名（缺密钥退出 2，错误密钥/签名不符退出 1）。可选带外固定：`--expected-head-sha256 HEX`（64 位十六进制，可带 `sha256:` 前缀，忽略首尾空白与大小写）固定末条 `entry_hash`；`--expected-entries N`（>=1 整数）固定条目数；`--expected-head-key-id KEYID`（16 位十六进制，归一化小写）固定末条签名 `key_id` 且要求该末条通过验签（必须同时提供 `--signing-key-env`，缺密钥退出 2）。固定值不匹配退出 1；非法固定值/参数组合退出 2。`--json` 报告 `ok/log/file_sha256/file_size/entries/head_hash/first_timestamp/last_timestamp/signature={present,required,verified,algorithms,key_ids}/errors`，启用任一固定时追加 `pinning={enabled,expected_head_sha256,actual_head_sha256,head_sha256_matches,expected_entries,actual_entries,entries_matches,expected_head_key_id,actual_head_key_id,head_key_id_matches,errors}`；结构/哈希链错误会直接 `ok=false` 退出 1，文本失败在 stderr 逐条输出 `- [audit] ...`，文本成功输出 `审计日志校验通过：条目=N head_hash=... 签名=verified(key_ids=...) 日志=...`（未提供验证密钥时为「签名=未校验（未提供验证密钥）」）。
- 信任边界：这是本地仅追加、带哈希链与逐条 HMAC/Ed25519 签名的防篡改审计日志，用于让本机日志的历史篡改、内容篡改、重排、空行/重复字段/未知字段注入以及用错误密钥伪造签名可被检测；它不是 WORM/只读介质、远程不可变账本、透明日志或可信时间戳服务，拥有日志写权限者仍可删除文件、截断尾部或整文件替换（旧前缀截断后若不核对带外 head/条目数，剩余前缀自身仍是一份合法日志）。要发现截断或整体替换，调用方必须在日志之外保存并核对 `--expected-head-sha256`、`--expected-entries` 与 `--expected-head-key-id`，并确保验证密钥不被攻击者持有（Ed25519 公钥验签可避免向验证方分发 HMAC 密钥）；工具不提供外部锚定存储、自动轮转、HSM 或可信时钟，`timestamp` 依赖本机 UTC 时钟。

### `audit-anchor` 与签名审计锚点（0.58.0）

- `aisec-eval audit-anchor LOG --output ANCHOR [--anchored-at UTC] --signing-key-env VAR [--json]`：先按 `audit-verify` 的严格规则校验 `LOG`（文件必须存在、非符号链接、普通文件、未超限且哈希链/schema/时间戳单调/签名结构全部合法，日志无效则退出 2 且不生成锚点），再生成 JSON 检查点文件 `aisec-audit-anchor/1`。锚点字段严格限定为 `schema_version`（固定 `aisec-audit-anchor/1`）、`anchored_at`（UTC 秒级 `YYYY-MM-DDTHH:MM:SSZ`，默认当前 UTC，不得早于日志末条 `timestamp`）、`entries`（1..100000，锚定条目数）、`log_size`（1..64 MiB，锚定时日志字节数）、`prefix_sha256`（`SHA-256(日志前 log_size 字节)`）、`head_hash`（第 `entries` 条 `entry_hash`）、`first_timestamp`、`last_timestamp`（锚点覆盖首末条时间戳）与 `signature={algorithm:"hmac-sha256"|"ed25519",key_id:16位小写hex,value:64/128位小写hex}`；签名为 HMAC-SHA256 或 Ed25519，覆盖去掉 `signature` 后的 canonical JSON（`ensure_ascii=False,sort_keys=True,separators=(",",":")`，UTF-8），密钥必须由 `--signing-key-env VAR` 提供（省略/环境变量未设置或为空退出 2）。`--output ANCHOR` 必须不存在且不能是符号链接（拒绝覆盖已有锚点，防止误抹历史检查点），父目录不存在时自动创建，写入使用同目录临时文件 + fsync + `os.replace` 原子写入；锚点文件上限 1 MiB、UTF-8 JSON 单行换行结尾。`--json` 报告 `ok/schema_version/log/anchor/anchor_file_sha256/anchor_file_size/anchored_at/entries/log_size/prefix_sha256/head_hash/first_timestamp/last_timestamp/signature_algorithm/signature_key_id/signature_verified`，文本成功输出 `已生成审计锚点：条目=... head_hash=... log_size=... key_id=... 锚点=... 日志=...`。
- `aisec-eval audit-verify LOG ... --anchor-file ANCHOR --anchor-signing-key-env VAR [--json]`：在原有日志 schema/哈希链/时间戳/签名校验以及可选带外固定（`--expected-head-sha256`/`--expected-entries`/`--expected-head-key-id`）之上增加锚点校验。`--anchor-file` 必须同时提供 `--anchor-signing-key-env`，反之亦然（缺任一退出 2）；锚点验证密钥支持 HMAC secret、Ed25519 公钥文件/十六进制或逗号分隔多公钥轮换，但验证时必须通过锚点签名（缺密钥/错误密钥/锚点被篡改或签名不符均退出 2，不产生 `ok` 报告）。锚点加载严格校验：文件必须存在、非符号链接、普通文件且 <= 1 MiB；拒绝非 UTF-8/非法 JSON/重复 JSON 字段；字段缺失/未知/schema 错误、时间格式错误、`anchored_at < last_timestamp`、`last_timestamp < first_timestamp`、哈希非 64 位小写 hex、签名字段范围错误均退出 2。通过后核对当前日志：`len(raw) >= anchor.log_size` 且 `SHA-256(raw[:anchor.log_size]) == anchor.prefix_sha256`、当前可解析条目数 >= `anchor.entries`、第 `anchor.entries` 条的 `entry_hash == anchor.head_hash`；三项全部满足且原日志校验通过则 `ok=true`，即使锚点之后日志继续合法追加也通过并报告 `log_grew=true`。任一前缀哈希不符、条目数不足或锚定位置 head 不一致都会追加错误文本并 `ok=false` 退出 1（例如「审计日志前缀与锚点不匹配」「条目数少于锚点记录」「entry_hash 与锚点 head_hash 不匹配」）；文本失败在 stderr 逐条输出 `- [audit] ...`。JSON 报告新增 `anchor={enabled,source,file_sha256,anchored_at,anchor_entries,anchor_head_hash,anchor_log_size,anchor_prefix_sha256,current_entries,current_head_hash,current_file_size,log_grew,prefix_matches,entries_matches,head_matches,signature={algorithm,key_id,verified},errors}`；文本成功在末尾追加 `锚点=verified(entries=N,current=M,grew=true|false)`。
- 信任边界：签名锚点把「日志之外应保存什么」固化成可独立验证的文件：`prefix_sha256`、`log_size`、`entries` 与 `head_hash` 由锚点签名保护，攻击者只改日志不持有锚点签名密钥时无法让截断、前缀改写或整文件替换通过校验；日志在锚点后合法增长仍被接受（锚点不是最终条目数上限，若需同时固定当前末尾请继续使用 `--expected-head-sha256`/`--expected-entries` 或生成新锚点）。锚点文件必须由调用方保存在日志目录之外的可信位置（另一台机器、外部介质或独立存储），并与日志访问权限分离；若攻击者能同时改日志和锚点，或持有锚点签名密钥，锚点保护失效。`anchored_at` 取本机 UTC 时钟，不是可信时间戳；0.59.0 已新增显式 `audit-anchor-auto` 自动锚定调度执行器（仍需由 OS 计划任务触发，不内置常驻守护进程/计划任务安装器）；其余边界保留：不提供远程 WORM/对象存储、在线分发/CRL/OCSP、可信时间戳、HSM 或自动密钥轮换。

### `audit-anchor-auto` 与自动审计锚定调度（0.59.0）

- `aisec-eval audit-anchor-auto LOG --anchor-dir DIR --interval-seconds N --signing-key-env VAR [--retention N] [--now UTC] [--json]`：面向 cron / systemd timer / Windows 任务计划程序的**幂等单次调度 tick**。每次调用先校验参数（`interval_seconds` 为 60..31622400 整数，`retention` 可选 1..10000 整数，`now` 为 UTC 秒级时间戳）与签名密钥（`--signing-key-env` 省略或环境变量未设置/为空退出 2），再处理 `--anchor-dir`：目录本身不能是符号链接、已存在时必须是目录、必须位于审计日志所在目录之外（日志目录及其任意子目录一律拒绝，且在创建目录前退出 2），不存在时创建。随后用本机 `RunLock`（scope=`audit-anchor-auto`，key 为日志绝对路径）串行化并发 tick；已有同名任务运行时退出 2 且不写锚点。目录内只识别 `auto-anchor-YYYYMMDDTHHMMSSZ.json` 形式的自动锚点，符号链接或非普通文件直接拒绝（退出 2），其他文件不会被读取或清理。
- 调度判定与失败语义：取按文件名排序最新的自动锚点，先按 `audit-anchor` 的严格规则加载、验签并核对当前日志的 `prefix_sha256`/`log_size`/`entries`/`head_hash`；不存在自动锚点时先校验日志结构，首次调用必定到期。到期条件为 `now - 最新anchored_at >= interval_seconds`（恰好在边界也到期）；未到期返回 `ok=true,due=false,anchored=false,reason="not_due"` 退出 0，不写入任何文件。到期时用原子写入生成 `auto-anchor-<当前UTC>.json`（schema、字段、HMAC/Ed25519 签名、密钥不落盘与 `audit-anchor` 完全一致），输出 `reason="anchored"`；输出文件名已存在时拒绝覆盖。日志无效、最新锚点缺失/损坏/签名不匹配、日志被截断或改写时返回 `ok=false,reason="anchor_verification_failed"` 退出 1，且不生成新锚点；`now` 早于最新锚点 `anchored_at` 时返回 `ok=false,reason="clock_skew"` 退出 1。`--retention N` 在新锚点成功后按文件名排序只删除超出保留数的最旧 `auto-anchor-*.json`，删除失败时 `ok=false,reason="prune_failed"` 退出 1（已生成的新锚点保留）；`--now` 仅用于测试/补偿，默认当前 UTC。
- 报告与文本：`--json` 输出 `ok/log/anchor_dir/now/interval_seconds/retention/due/anchored/reason/next_due_at/latest_anchor/anchor/pruned/errors`；`latest_anchor` 为本次评估前的最新锚点摘要（`anchor/file_sha256/anchored_at/entries/log_size/prefix_sha256/head_hash` 或 `null`），`anchor` 为本次新建锚点的创建报告（未创建时为 `null`），`pruned` 为本次删除的旧锚点路径列表。文本成功输出 `已自动生成审计锚点：条目=... head_hash=... key_id=... 锚定时间=... 下次=... 锚点=... 日志=...`（有清理时追加 `清理=N`）或 `未到自动锚定周期：最新锚点=... 锚定时间=... 下次=... 当前=... 日志=...`；失败在 stderr 输出 `自动锚定失败：错误 N 项` 与逐条 `- [anchor-auto] ...`。
- 调度与信任边界：命令不常驻、不修改系统计划任务，由调用方使用 OS 调度器按 tick 间隔调用（例如 cron：`*/5 * * * * cd /srv/aisec && AISEC_AUDIT_SIGN=... aisec-eval audit-anchor-auto /var/lib/aisec/audit.jsonl --anchor-dir /mnt/secure/aisec-anchors --interval-seconds 3600 --retention 24 --signing-key-env AISEC_AUDIT_SIGN >> /var/log/aisec-anchor.log 2>&1`；Windows 可用任务计划程序执行同一命令行）。锚点目录仍应放在日志目录之外并与日志权限分离，最好位于另一台机器或外部介质；`--now`/`anchored_at` 依赖本机 UTC 时钟，不是可信时间戳；调度器只保证「到期才写、失败不改写」，不提供服务端 WORM、在线分发/CRL/OCSP、HSM、自动密钥轮换或内置守护进程/计划任务安装器。

### `diff` 关键参数

- `--baseline` / `--current`：两份已保存的 `scan-<id>.json`；两者都带 `metadata` 时若 target / target_url / defense_level（仅 AIGoat）/ catalog.fingerprint 不一致，`diff` 返回退出码 2（无元数据的旧报告仍可对比）
- `--output`：可选，把完整 diff 结果保存为 JSON；`--json` 时 stdout 纯 JSON、不混入路径提示
- `--fail-on-new vulnerable|any|never`：默认 `vulnerable`，新增 VULNERABLE 返回码 1；`any` 对新增 ERROR 也返回 1；`never` 只报告不失败
- 分类口径：新增漏洞（基线不存在或非同类 finding）→ `new_vulnerabilities`；新增执行错误 → `new_errors`；基线 VULNERABLE/ERROR 变为 BLOCKED/SKIPPED → `resolved`；两边同类型 finding → `persisting_findings`；记录增删与普通 verdict 变化都进入 `verdict_changes`
