# CI 配置文件参考

> 由原 README「CI 配置文件」整节迁入（2027-01-02）。

## CI 配置文件

把重复的 CI 参数提交成 `.aisec-ci.yml`（也支持 JSON）：

```yaml
version: 1
target: aigoat
base_url: http://127.0.0.1:18080
defense_level: 2
workers: 1
retries: 2
timeout: 600
rate_limit: 0
formats: [json, md, html, junit, sarif]
output_dir: reports
fail_on: vulnerable
fail_on_new: vulnerable
# max_flaky: 0            # 可选稳定性门禁：合并结果波动任务数上限 >=0（也可 --max-flaky 覆盖）
require_coverage: true
redact_evidence: true
live_preflight: true
waivers: examples/waivers.example.yml   # 输入路径相对本配置文件目录
# baseline: reports/scan-full139-allpayloads-l2.json
# retest_from: reports/scan-full139-allpayloads-l2.json  # 可选 CI 选择性复测基线（与 baseline/baseline_manifest 互斥；也可 --retest-from 覆盖）
# retest_from_manifest: reports/ci-full139-manifest.json  # 可选复测源 CI manifest（与 retest_from 互斥；也可 --retest-from-manifest 覆盖）
# retest_require_signature: true   # 配合 retest_from_manifest：强制复测源 manifest 带有效 HMAC 签名
# retest_signing_key_env: AISEC_RETEST_KEY   # 仅环境变量名，不写密钥；未指定时复用 --manifest-signing-key-env
# retest_verdicts: vulnerable,error  # 可选复测判定集合（默认 vulnerable,error；也可 --retest-verdicts 覆盖）
# check_lineage: true  # 可选 CI 来源链预使用门禁（0.42.0；需配合 baseline_manifest 或 retest_from_manifest；也可 --check-lineage 覆盖）
# lineage_root: reports  # 可选来源链重定位根目录（相对配置文件目录解析；需配合 check_lineage）
# require_lineage_signature: true  # 可选：要求外部来源清单带有效 HMAC 签名（需配合 check_lineage）
# lineage_max_depth: 16  # 可选来源链最大深度（1..32；需配合 check_lineage）
# key_revocation_file: "revocations.json"  # 可选：签名密钥吊销列表（相对配置文件目录解析；需同时提供实际签名密钥 env）
# revocation_signing_key_env: AISEC_REVOCATION_VERIFY  # 可选 0.56.0：吊销列表签名验证密钥环境变量（仅变量名，需配合 key_revocation_file）
# expected_lineage_pins:  # 可选：递归固定来源链每个祖先 manifest（非空列表；需 check_lineage 与 manifest 来源）
#   - "<64位祖先manifest SHA-256或sha256:前缀>"
#   - "<64位祖先manifest SHA-256>:<16位key_id>"  # key_id 固定需对应签名密钥环境变量
```

运行与优先级：

```powershell
& $exe ci --config .aisec-ci.yml
& $exe ci --config .aisec-ci.yml --run-id pr-123 --defense-level 2   # 显式 CLI 覆盖配置
.\scripts\run_ci.ps1 -Config .aisec-ci.yml
./scripts/run_ci.sh --config .aisec-ci.yml
```

规则：

- `version` 必填且只能为整数 `1`；未知字段、拼写错误、非法 YAML/JSON 直接返回 2。
- 不允许在配置文件中出现凭据字段（`password`/`admin_password`/`alice_password`/`secret`/`token`/`api_key` 等）；凭据继续用环境变量 `AIGOAT_*` 或 CLI 参数注入。
- 支持字段与 `aisec-eval ci` 参数同名（`base-url` 或 `base_url` 均可）：`target/base_url/user/admin_user/alice_user/catalog/labs/owasp/surface/search/split_by/defense_level/workers/retries/timeout/rate_limit/repeat/max_flaky/output_dir/run_id/formats/baseline/baseline_manifest/baseline_manifest_sha256/baseline_manifest_key_id/baseline_require_signature/baseline_signing_key_env/retest_from/retest_from_manifest/retest_manifest_sha256/retest_manifest_key_id/retest_require_signature/retest_signing_key_env/retest_verdicts/check_lineage/lineage_root/require_lineage_signature/lineage_max_depth/expected_lineage_pins/key_revocation_file/revocation_signing_key_env/waivers/fail_on/fail_on_new/redact_evidence/resume/allow_partial/require_coverage/skip_preflight/live_preflight/cases_dir/dry_run`。
- 输入路径 `target`（非 `aigoat` 时）、`baseline`、`baseline_manifest`、`retest_from`、`retest_from_manifest`、`lineage_root`、`waivers`、`catalog`、`cases_dir` 相对**配置文件所在目录**解析并校验存在；`output_dir` 保持相对当前工作目录。
- 字符串/数组值支持 `${ENV_VAR}` 展开（YAML 中建议加引号，如 `base_url: "${AIGOAT_BASE_URL}"`）；变量未设置时 fail-closed 退出 2。
- 优先级：显式 CLI 参数 > 配置文件 > CLI 默认值。`run_ci.ps1` / `run_ci.sh` 只透传显式传入的参数，因此 `-Config` / `--config` 不会被封装脚本默认值覆盖。
- 配置错误统一在发起任何网络请求前返回 2；`--config` 路径会写入 dry-run 计划和 manifest 的 `config` 字段；dry-run 计划与 manifest 也记录 `workers/retries/timeout/rate_limit/repeat/max_flaky/formats/output_dir` 便于复现。

### 多目标 suite 配置文件

多仓库/多产品/多配置需要一起过门禁时，用一个 `version: 1` 的 suite 配置引用多个标准 CI 配置（示例 `examples/suite-config.example.yml`，配套 mock 目标 CI 示例 `examples/ci-config-mock.example.yml`）：

```yaml
version: 1
output_dir: reports          # 相对当前 cwd
run_id: nightly              # 可选；省略时默认 suite-YYYYMMDD-HHMMSS
fail_fast: false             # true 时首个阻断目标（allow_failure 非 true）未通过后停止派发新目标
max_parallel: 1              # 并行目标数上限 1..32（默认 1 顺序执行）
target_timeout_sec: 0        # 单目标硬超时秒数 0..86400（0 不限制；也可 --target-timeout 覆盖）
suite_timeout_sec: 0         # 套件执行阶段总墙钟预算秒数 0..86400（0 不限制；也可 --suite-timeout 覆盖）
# max_vulnerable: 0          # 可选汇总门禁：VULNERABLE 任务总数上限 >=0（也可 --max-vulnerable 覆盖）
# min_pass_rate: 90          # 可选汇总门禁：通过率下限百分比 0..100 整数（也可 --min-pass-rate 覆盖）
# max_allowed_failures: 1    # 可选汇总门禁：允许失败的 allow_failure 目标数上限 >=0（也可 --max-allowed-failures 覆盖）
# max_flaky: 0               # 可选稳定性门禁：所有目标波动任务总数上限 0..1,000,000（也可 --max-flaky 覆盖）
# baseline: reports/suite-20261229-nightly/suite-20261229-nightly-manifest.json  # 可选基线 suite manifest（相对本文件目录；也可 --baseline 覆盖）
# fail_on_new: vulnerable    # 可选基线门禁策略：vulnerable/any/never（默认 vulnerable；也可 --fail-on-new 覆盖）
# baseline_require_signature: false  # 可选：要求基线 manifest 带有效 HMAC 签名（也可 --require-baseline-signature 开启；验签密钥用 --baseline-signing-key-env 或复用 --manifest-signing-key-env）
# baseline_manifest_sha256: <64-hex>   # 0.52.0 可选：固定基线 suite manifest 原始文件字节 SHA-256（需同时设置 baseline；也可 --expected-baseline-manifest-sha256 覆盖）
# baseline_manifest_key_id: <16-hex>   # 0.52.0 可选：固定基线 manifest 签名 key_id 并隐含要求有效 HMAC 签名（需同时设置 baseline；也可 --expected-baseline-manifest-key-id 覆盖）
targets:
  - id: primary              # 小写字母/数字/连字符，1-32 字符
    config: ci-primary.yml   # 相对本 suite 配置文件目录解析
  - id: mock-demo
    config: ci-config-mock.example.yml
    # allow_failure: true     # 可选，默认 false；true 时该目标 failed/error 如实记录但不阻断 suite
```

```powershell
& $exe suite --config examples\suite-config.example.yml --dry-run
& $exe suite --config suite.yml --run-id nightly --fail-fast
& $exe suite --config suite.yml --run-id nightly-par --max-parallel 2
& $exe suite --config suite.yml --run-id nightly-timeout --target-timeout 300
& $exe suite --config suite.yml --run-id nightly-timeout --resume --target-timeout 0
& $exe suite --config suite.yml --run-id nightly-total --suite-timeout 600
& $exe suite --config suite.yml --run-id nightly-total --resume --suite-timeout 0
& $exe suite --config suite.yml --run-id nightly-gate --max-vulnerable 0 --min-pass-rate 90 --max-allowed-failures 1
& $exe suite --config suite.yml --run-id nightly-gate --resume --min-pass-rate 95
& $exe suite --config suite.yml --run-id nightly-reg --baseline reports\suite-nightly-gate\suite-nightly-gate-manifest.json --fail-on-new vulnerable --formats html,junit,sarif
& $exe suite --config suite.yml --run-id nightly-html --formats html,junit,sarif
& $exe suite --config suite.yml --run-id nightly-reg --resume --fail-on-new never
& $exe suite --config suite.yml --run-id nightly-reg-sig --baseline reports\suite-nightly-gate\suite-nightly-gate-manifest.json --require-baseline-signature --baseline-signing-key-env AISEC_BASELINE_KEY
& $exe suite --config suite.yml --run-id nightly-reg-pin --baseline reports\suite-nightly-gate\suite-nightly-gate-manifest.json --baseline-signing-key-env AISEC_BASELINE_KEY --expected-baseline-manifest-sha256 sha256:<64-hex> --expected-baseline-manifest-key-id <16-hex-key-id> --dry-run
& $exe suite --config suite.yml --run-id nightly --manifest-signing-key-env AISEC_SUITE_KEY
& $exe suite --config suite.yml --run-id nightly --resume --dry-run
& $exe suite --config suite.yml --run-id nightly --resume
& $exe suite --config suite.yml --run-id nightly --resume --manifest-signing-key-env AISEC_SUITE_KEY
& $exe verify-manifest reports\suite-nightly\suite-nightly-manifest.json --require-status passed
& $exe bundle reports\suite-nightly\suite-nightly-manifest.json --output reports\suite-nightly-bundle.zip
& $exe verify-bundle reports\suite-nightly-bundle.zip --expected-sha256 <sha256> --require-status passed --json
```

规则与产物：

- 顶层只允许 `version`（必须为整数 `1`）、`run_id`、`output_dir`、`fail_fast`、`formats`、`max_parallel`、`target_timeout_sec`、`suite_timeout_sec`、`baseline`、`fail_on_new`、`baseline_require_signature`、`baseline_manifest_sha256`、`baseline_manifest_key_id`、`max_vulnerable`、`min_pass_rate`、`max_allowed_failures`、`targets`；`max_parallel` 必须是 1..32 整数（布尔值/字符串/0/负数/超过 32 拒绝），`target_timeout_sec` 与 `suite_timeout_sec` 必须是 0..86400 整数（默认 0，布尔值/字符串/负数/小数/超过 86400 拒绝），`baseline` 必须是非空字符串或 `null`（相对 suite 配置文件目录解析且文件必须存在，CLI `--baseline` 相对当前 cwd 解析），`fail_on_new` 必须是 `vulnerable`/`any`/`never` 之一（默认 `vulnerable`），`baseline_require_signature` 必须是布尔值 `true`/`false`（默认 `false`；设为 `true` 时必须同时配置 `baseline`，字符串/整数/列表/字典一律拒绝），`baseline_manifest_sha256` 与 `baseline_manifest_key_id` 可选、必须为非空字符串并通过 64 位/16 位十六进制格式归一化（默认 `null`，设置时必须同时配置 `baseline`，否则 `load_suite_config` 直接报配置错误），`max_vulnerable` 与 `max_allowed_failures` 必须是 0..1,000,000 整数、`min_pass_rate` 必须是 0..100 整数（布尔值/字符串/小数/越界拒绝，省略或 `null` 表示不启用汇总门禁）；每个 target 只允许 `id`、`config` 与可选 `allow_failure`（默认 `false`，必须是布尔值 `true/false`；字符串/整数/空值/列表/字典一律拒绝）；未知字段、凭据字段、重复/非法 id、缺失或非法目标 CI 配置、目标配置 `dry_run: true` 一律在预检前返回 2。
- 目标 `config` 相对 suite 配置文件目录解析；每个目标由 suite 自动传入 `--output-dir <out>/suite-<run>/targets/<id>` 与 `--run-id ci-<id>`（`id` 已以 `ci-` 开头则不重复加前缀），覆盖其 CI 配置里的输出目录与 run_id；suite 配置的 `output_dir`/`run_id` 被 CLI `--output-dir`/`--run-id` 覆盖。
- 每个目标先执行一次真实 `ci --dry-run` 预验证（校验目标配置/凭据字段/基线/豁免等），全部预验证通过后才加锁执行；默认按配置顺序逐个执行，`max_parallel > 1`（或 CLI `--max-parallel N`）时最多同时运行 N 个目标子进程；suite 输出目录已存在且非空时直接返回 2，不复用旧目录（显式 `--resume` 时进入续跑流程）。
- 并行执行（0.24.0）：`max_parallel` 只改变调度并发度，不进入目标配置哈希或预检计划，因此可在 `--resume` 时调整并写入新 manifest/摘要；并行与非并行复用同一套目标校验、签名、汇总与续跑清理规则。每个并行目标由 `python -m aisec_eval.cli ci ...` 独立子进程执行，主进程捕获并按目标回显其 stdout/stderr；`fail_fast` 下未启动目标标 `skipped`，已启动目标继续完成；单目标 `interrupted` 或主进程 Ctrl-C 会停止派发新目标，Ctrl-C 会 terminate/kill 运行中子进程并落盘 `status=interrupted`。`MAX_SUITE_TARGETS` 之内最多 32 并发；目标之间不共享限流/配额控制，若多个目标访问同一后端或账号，请自行降低 `--max-parallel` 或 `--workers`。
- 单目标硬超时（0.25.0）：`target_timeout_sec > 0` 或 CLI `--target-timeout N` 时，每个目标从启动起独立计时（无论并行还是顺序），超时先 `terminate()` 子进程、5s 后仍在跑则 `kill()`、再 1s 仍未退出按超时结算；超时目标记 `status=error`、`exit_code=124`，不带目标 manifest/verification/summary，错误文本为「目标 <id> 执行超时（target_timeout_sec=<N>s），已终止子进程（exit=124）」，非 `fail_fast` 继续后续目标，`fail_fast: true` 将剩余 pending 目标标 `skipped`。`target_timeout_sec` 不进入目标 `config_sha256` 或预检计划，续跑时可以调整（例如首次超时后用 `--target-timeout 0` 或更大值重跑该 error 目标）；超时只是本机评测客户端到点硬停并记 error，不会取消远端模型/服务端已开始的请求，远端可能仍计费。
- 套件总超时（0.26.0）：`suite_timeout_sec > 0` 或 CLI `--suite-timeout N` 时，从进入目标执行阶段起计时（全部目标预检、续跑校验、加锁完成之后，首个目标启动之前），到点后运行中目标先 `terminate()`、5s 后 `kill()`、再 1s 仍未退出强制结算，记 `status=error`、`exit_code=124`，错误文本包含 `suite_timeout_sec=<N>s` 与「套件总超时」；尚未启动的 pending 目标直接记 `error`/`exit_code=124`，`error` 写明「未启动：套件总超时」，即使 `fail_fast: true` 也不会记 `skipped`。非 `fail_fast` 下此前已通过目标保留结果；与 `target_timeout_sec` 同时配置时按先到者触发，已在终止宽限中的目标保留原超时原因。`suite_timeout_sec` 不进入 `config_sha256` 或预检计划，续跑时可以调整（例如首次总超时后用 `--suite-timeout 0` 或更大预算重跑 error 目标）。
- 非阻断目标（0.27.0）：`allow_failure: true` 仅豁免该目标的 `failed` 与 `error` 对 suite 门禁和 `fail_fast` 的影响，目标仍完整执行、在独立 `targets/<id>/` 目录写入自己的 manifest/产物与退出码，并如实计入 `targets_failed`/`targets_error`/任务合计；`targets_allow_failure` 统计配置为允许失败的目标数，`targets_allowed_failures` 仅统计最终 `failed`/`error` 且允许失败的目标数。`interrupted`/130 不豁免（整个 suite 仍 `interrupted/130`）；全部阻塞目标通过时 suite 最终 `passed/0`，即使 summary 中 `targets_failed` 或 `targets_error` 大于 0。`allow_failure` 不进入目标 `config_sha256` 或预检计划，续跑时可直接修改并重新签名（例如把非阻塞目标切换为阻塞目标后，`failed` 目标会使 suite 最终 `failed/1`）；0.26 旧清单缺目标 `allow_failure` 字段与两个新 summary 字段时兼容通过，新清单字段缺失/类型错误/计数不一致则验真失败。
- 汇总报告格式（0.29.0 / 0.36.0）：`formats` 默认 `md`，可写 `md`/`html`/`junit`/`sarif` 的逗号字符串或非空字符串数组；无论是否写 `md` 都会自动生成 Markdown 摘要，规范化顺序固定为 `md,html,junit,sarif`；空字符串、空数组、含非字符串项或未知格式在预检前返回 2。最终以固定文件名写入 `suite-<run>.md`、`suite-<run>.html`、`suite-<run>-junit.xml`、`suite-<run>.sarif`，并在 suite manifest `artifacts` 中分别以 `summary`/`html`/`junit`/`sarif` role 记录大小与 SHA-256，纳入签名与 bundle/verify-bundle 递归验真；`--resume` 或 CLI `--formats` 可增删格式并重算/重写 manifest，未启用格式的旧已知报告文件会被清理。聚合报告只读取各目标的合并扫描 JSON（按 target manifest 的 `merged.report` 与 `artifacts.merged` 相对路径交叉定位），解析 records 后与目标 summary 逐项核对 total/vulnerable/blocked/error/skipped，非法 verdict 或计数不一致时报告生成失败并返回 2（不会静默产出不完整报告）；JUnit 对无合并报告的 `error`/`interrupted`/`failed`/`skipped` 目标追加 synthetic testcase，并在配置了任一汇总阈值或门禁失败时追加 `suite.gate` testsuite；SARIF 2.1.0 单 run 把 VULNERABLE/ERROR 记录及目标执行/门禁失败输出为 result（含 `properties.target_id` 与 target 维度的 logicalLocations/fingerprint），BLOCKED 仅保留在 run properties 的 target summary 中；HTML 为单文件自包含页面，展示汇总卡片、目标明细表、按 OWASP/表面统计、VULNERABLE/ERROR 发现与 prompt/response 证据（截断 1500/3000 字符）、目标级 synthetic 异常/跳过提示以及汇总门禁/基线回归结果，所有动态文本经 `html.escape` 转义且不含外部资源/脚本。报告证据直接来自目标合并 JSON（CI 默认脱敏，但若目标以 `--no-redact-evidence` 运行，聚合 HTML/JUnit/SARIF 也会包含原始 prompt/response 证据，suite 不再二次脱敏）；`formats` 不进入目标 `config_sha256`/预检计划；0.28 及更早旧清单可缺失 `formats`（按 `md` 兼容），0.29+ 清单缺失/非规范化字符串或启用/未启用 role 与文件不符一律验真失败。
- 汇总质量门禁（0.28.0）：三个阈值均在全部目标结算后按 `summary` 评估，`suite_gate.failures` 按固定顺序记录未满足项（`tasks_vulnerable=<X> > max_vulnerable=<N>`、`pass_rate_percent=<X> < min_pass_rate=<N>`、`targets_allowed_failures=<X> > max_allowed_failures=<N>`），并写入日志（`[suite] 汇总门禁：passed|failed（...）`）、manifest 顶层 `suite_gate` 与 Markdown 摘要；阈值可在配置与 CLI 间覆盖（CLI 优先），不属于目标 `config_sha256` 或预检计划，`--resume` 时可调整后重算并重签，0.27 无 `suite_gate` 的旧清单同样可续跑并按新阈值重算；`verify-manifest` 对 0.28+ 清单强制校验 `suite_gate` 字段完整与按 `summary` 重算一致，对 0.27 旧清单保持兼容。
- 基线回归门禁（0.30.0）：`baseline`（或 `--baseline MANIFEST`）指向已完成的基线 suite manifest。开始任何目标执行前先递归验真基线 suite 与目标产物，要求基线整体状态 `passed`/`failed`、目标 id 集合与当前 suite 完全一致、每个基线目标状态 `passed`/`failed` 且有合并报告与完整溯源元数据（target/target_url/catalog.fingerprint，AIGoat 还需 defense_level）；否则直接返回 2 且不调用任何目标 CI。对比按 `surface:lab_id#pN` 对齐（复用 `diff_reports` 语义：新增 VULNERABLE/ERROR、VULNERABLE/ERROR→BLOCKED/SKIPPED 记 resolved、同 key 同 finding verdict 记 persisting、其余 verdict 变化计入 verdict_changes）；对比直接基于合并报告 records，不套用目标 CI 的 waivers 或目标级 baseline。当前无合并报告的目标（例如 `allow_failure` 失败/超时/跳过）写入 `suite_baseline.skipped_targets`，不参与统计，不单独阻断。去证据基线快照 `suite-<run>-baseline.json` 只保存目标身份与记录 key/lab/name/surface/owasp/payload_index/verdict，作为 role `baseline-snapshot` 产物参与 SHA-256、HMAC 签名、bundle/verify-bundle；`verify-manifest` 强校验快照 schema/目标/记录 key 与 `suite_baseline` 全字段重算一致。`fail_on_new=vulnerable` 时任一 `new_vulnerabilities>0` 失败、`any` 时任一新增 VULNERABLE/ERROR 失败、`never` 只记录通过；基线门禁失败且无阻塞目标 error/exit=2/interrupted 时 suite `failed/exit=1`。Markdown 摘要新增基线行、`基线新增` 列、失败原因、跳过目标与新增 finding key；JUnit 启用基线时追加 `suite-baseline` testsuite/testcase（失败时 `SuiteBaselineFailure`），SARIF 追加 `aisec/suite-baseline` result 与 run properties `suite_baseline`（`executionSuccessful` 仍只反映目标执行是否失败）。`baseline`/`fail_on_new` 不进入目标 `config_sha256`/预检计划，`--resume` 可切换策略、更换基线或移除基线（自检成功后清理旧快照文件并重签）；0.29 及更早旧清单可缺 `suite_baseline`，0.30+ 必须包含（未启用为 `null`）。
- 基线签名校验（0.31.0）：suite 顶层新增可选布尔 `baseline_require_signature`（默认 `false`，必须为 `true`/`false`，设为 `true` 但未配置 `baseline` 时 `load_suite_config` 直接报 `SuiteConfigError`），CLI 新增 `--require-baseline-signature` / `--no-require-baseline-signature`（覆盖配置，`argparse` 默认 `None`）与 `--baseline-signing-key-env VAR`。`run_suite` 在加载基线前完成参数与密钥解析：`--baseline-signing-key-env` 必须为非空环境变量名，变量未设置/为空报 `（基线签名密钥）` 错误；未显式指定时复用 `--manifest-signing-key-env` 读取的密钥；启用 require 但两条密钥环境变量都未提供时退出 2；未启用 `baseline` 时携带任一基线签名选项退出 2。`load_baseline_snapshot_from_manifest(..., signing_key=..., require_signature=...)` 将参数透传给 `verify_manifest`，因此：带签名基线 + 提供密钥时强制验签（错误密钥、篡改 suite manifest、嵌套目标 manifest 验签失败均视为基线不可用，在发起任何目标 CI 前退 2 且不创建输出目录）；带签名基线 + 未提供密钥 + require=false 保持 0.30 兼容（仅内部 warning 通过）；未签名基线 + require=true 报 `缺少 HMAC 签名`；带签名基线 + 未提供密钥 + require=true 报 `未提供签名密钥`。验真递归覆盖嵌套目标 manifest，因此启用 require 的基线需由 suite 整体签名（目标 manifest 同时签名）；`baseline_require_signature` 与密钥环境变量名不进入目标 `config_sha256`/预检计划/清单/日志/报告，`--resume` 可调整校验策略（仍按传入密钥重新验真基线）。`--dry-run` 输出 `baseline_require_signature` 生效布尔值；`verify-manifest`/`bundle`/`verify-bundle` 的清单 schema 与 `suite_baseline` 结构不变（0.30 产物仍可验真）。
- 续跑（0.23.0）：`--resume` 要求 suite 配置的目标 id 与顺序、每个目标配置路径与内容 SHA-256（`config_sha256`）以及本次预检执行计划都和上次完全一致（`allow_failure` 策略、0.28 汇总门禁阈值、0.29 `formats`、0.30 `baseline`/`fail_on_new` 与 0.31 `baseline_require_signature` 不属于这些指纹，可在续跑时调整；移除 `baseline` 时会清理旧基线快照文件）；否则直接返回 2，原 suite manifest 与目标产物保持不变。`passed` 目标重新校验目标 manifest/产物后复用，其余目标清理旧目录后重跑，保留原 `started_at` 并递增 `resume_count`/记录 `resumed_at`；0.22 旧清单没有 `config_sha256`，不能续跑，请换新 `--run-id` 重跑。
- 产物：`<output_dir>/suite-<run>/targets/<id>/...` 各目标完整 CI 产物、`<output_dir>/suite-<run>/suite-<run>-manifest.json`（`manifest_type: "suite"`、`fail_fast`、`formats`、`max_parallel`、`target_timeout_sec`、`suite_timeout_sec`、`suite_gate`、`suite_baseline`、`config_sha256`、`resume_count`/`resumed_at`、各目标记录（含 `allow_failure`）与 `summary`（含 `targets_allow_failure`/`targets_allowed_failures`）、各报告产物 `artifacts[]`、可选 `signature`）与 `<output_dir>/suite-<run>/suite-<run>.md` 人读摘要（含报告格式、汇总门禁与基线回归行，续跑时摘要包含续跑次数与最近续跑时间）；启用时另有 `suite-<run>.html`、`suite-<run>-junit.xml`、`suite-<run>.sarif` 与 `suite-<run>-baseline.json`（0.52.0 启用基线 manifest 外部固定时快照顶层含可选 `manifest_pinning`，suite manifest 的 `suite_baseline` 同步记录该字段）；`run_id` 已以 `suite-` 开头时不再重复加前缀。
- 签名：`--manifest-signing-key-env VAR` 同时用于为每个目标 manifest 和 suite 总 manifest 生成 HMAC-SHA256 签名；`verify-manifest --require-signature`、`bundle --require-signature`、`verify-bundle --require-signature` 会递归校验每个目标 manifest 与 suite manifest 的签名。
- 退出码：`0` 全部阻塞目标通过且汇总门禁与基线回归门禁通过（`allow_failure: true` 目标允许 `failed`/`error`）；`1` 至少一个阻塞目标门禁 `failed`、汇总门禁未通过或基线回归门禁未通过且无阻塞目标 `error`/`exit_code=2`/`interrupted`；`2` 配置/预检/运行冲突/任一阻塞目标 `error` 或 `exit_code=2`/写 manifest 或自检失败；`130` 预检或执行被中断（含非阻塞目标 `interrupted`）。时间超时记目标 `error`/`exit_code=124`，只有阻塞目标超时才使 suite 为 `failed/2`。
