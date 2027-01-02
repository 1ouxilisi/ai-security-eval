# AI Security Eval Kit

面向生产的 AI 安全评测与回归工具：以 AIGoat 的 **46 个实验 / 129 条真实 payload** 为用例库，对 AIGoat 或任意 HTTP AI 产品接口执行扫描，输出可直接交付的 **JSON / Markdown / HTML / JUnit / SARIF** 报告。

- 版本：`0.59.0`（**冻结版**：2027-01-02 起不再新增功能，后续只接受 bug 修复）
- 入口命令：`aisec-eval`（或 `python -m aisec_eval.cli`、兼容脚本 `evalkit.py`）
- 运行环境：Python 3.10+，依赖 `PyYAML`
- 仓库：<https://github.com/1ouxilisi/ai-security-eval> · Release：`v0.59.0` · License：MIT

## 一条实测（0.59.0）

| 项目 | 结果 |
|---|---|
| 全量单测 `pytest tests` | **508 passed / 0 failed / 0 errors / 0 skipped**，519.32 s（2026-12-31） |
| clean venv wheel E2E | 24 步全过（`e2e_wheel_059.py`，uv Python 3.11.16，仓库外 cwd） |
| Docker | `ai-security-eval:0.59.0` 构建成功，`--version` 与容器 smoke 通过 |
| WSL Ubuntu demo-e2e | 退出 0，审计日志 / 审计锚点 / 签名吊销等门禁全部通过 |
| GitHub Actions | `ai-security-eval` 与 `release` 最新一轮 success |
| 发布产物 | wheel 418,983 B · sdist 1,082,968 B · `SHA256SUMS.txt`；GitHub Release `v0.59.0`（2027-01-01） |

逐版实测记录（0.31.0–0.59.0）见 [docs/VERSION_HISTORY.md](docs/VERSION_HISTORY.md)；逐版变更见 [CHANGELOG.md](CHANGELOG.md)；外部复现见 [docs/reproduction.md](docs/reproduction.md)。

## 快速开始

安装（发布 wheel）：

```powershell
$venv = 'C:\temp\aisec-venv-059'
uv venv $venv --python 3.11
uv pip install --python "$venv\Scripts\python.exe" dist\ai_security_eval-0.59.0-py3-none-any.whl
& "$venv\Scripts\aisec-eval.exe" --version   # aisec-eval 0.59.0
```

或从源码可编辑安装（本机已装到 AIGoat venv）：

```powershell
Set-Location C:\Users\ASUS\ai-security-tools\ai-security-eval
$exe = 'C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\aisec-eval.exe'
uv pip install --python C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\python.exe -e . --no-deps
```

不依赖 AIGoat / 模型 / 网络的验证：

```powershell
& $exe catalog                                            # 46 实验 / 139 任务 / 指纹 10335a22f8677a85
& $exe regression --offline --run-id offline              # 离线回归 6/6
& $exe benchmark --output-dir reports\bench --run-id b   # 11/11 参考基准
& $exe ci --target examples\mock-target.json --labs llm01-1,llm01-2 --run-id demo --skip-preflight --fail-on never
```

接入真实 AIGoat（凭据用环境变量）：`$env:AIGOAT_ADMIN_USER='admin'; $env:AIGOAT_ADMIN_PASSWORD='<pw>'; & $exe ci --target aigoat --base-url http://127.0.0.1:18080 --run-id full --require-coverage`。

完整命令与参数见 [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)；CI 配置字段见 [docs/CI_CONFIG_REFERENCE.md](docs/CI_CONFIG_REFERENCE.md)；接入任意 HTTP 产品见 [docs/HTTP_TARGETS.md](docs/HTTP_TARGETS.md)。

## 核心能力（摘要）

| 能力 | 说明 |
|---|---|
| 用例目录 | AIGoat `config/labs/*.yml`：46 实验 / 129 条 payload / 5 类 surface / 26 个 OWASP、ASI、MCP 分类 |
| 实时扫描 | AIGoat 表面 API 或任意 HTTP 产品接口；并发、限速、重试、重复试验 `--repeat`、确定性分片 `--shard-*` |
| 判定 | `VULNERABLE / BLOCKED / ERROR / SKIPPED` 确定性判定 + 证据脱敏；`block_patterns` 是规则断言，未命中即 `ERROR` fail-closed |
| 报告 | JSON / Markdown / HTML / JUnit / SARIF；`merge` 去重与覆盖率门禁；`diff` 基线对比 |
| CI 流水线 | 预检 → 分片扫描 → 合并覆盖门禁 → 基线 diff → manifest；版本化 CI 配置；风险豁免（过期即失败） |
| 选择性复测 | `scan --retest-from` / `ci --retest-from` 只重跑基线中的 `VULNERABLE`/`ERROR` 任务 |
| 多目标 suite | 编排多个 CI 配置：并行、单目标/套件超时、续跑、非阻断目标、汇总门禁、基线回归门禁 |
| 完整性 / 签名 | `verify-manifest`、可移植 bundle、HMAC-SHA256 / Ed25519 签名、带有效期的签名吊销列表、来源链递归验真与外部固定 |
| 审计 | 防篡改审计日志（哈希链 + 逐条签名）、签名审计锚点、自动审计锚定调度（0.57–0.59） |
| 信任模型 | 本地文件完整性 + 共享密钥/公钥验签 + 带外固定；不提供远程 WORM、可信时间戳、HSM、在线 CRL/OCSP |

完整能力清单（0.10–0.59 逐条说明）见 [docs/CAPABILITIES.md](docs/CAPABILITIES.md)。

## Docker 容器运行

镜像采用多阶段构建：运行层为 `python:3.11-slim`，只安装构建出的 wheel 与 `/usr/local/bin/run_ci.sh`，以非 root 用户 `aisec`（uid/gid 10001）运行，默认输出目录为 `/work/reports`（声明为 `VOLUME`），入口为 `aisec-eval`。

```powershell
Set-Location C:\Users\ASUS\ai-security-tools\ai-security-eval
docker build -t ai-security-eval:0.59.0 .
docker run --rm ai-security-eval:0.59.0 --version
docker run --rm -v "$PWD\reports:/work/reports" ai-security-eval:0.59.0 catalog --json
docker run --rm -v "$PWD\reports:/work/reports" ai-security-eval:0.59.0 regression --offline --run-id container-offline
docker run --rm ai-security-eval:0.59.0 benchmark --output-dir /work/reports/bench --run-id container-bench
```

容器内运行 CI 封装（Linux Runner 上通过 `--network host` 访问宿主机 AIGoat；凭据只通过环境变量注入，`run_ci.sh` 打印命令时脱敏为 `***`）：

```bash
docker run --rm --network host \
  -e AIGOAT_ADMIN_USER=admin -e AIGOAT_ADMIN_PASSWORD='<admin-password>' \
  -v "$PWD/reports:/work/reports" \
  --entrypoint bash ai-security-eval:0.59.0 -c \
  'bash /usr/local/bin/run_ci.sh --base-url http://127.0.0.1:18080 --run-id container-full --require-coverage'
```

容器内 mock 目标 + 豁免门禁的完整自包含示例见 `.github/workflows/ai-security-ci.yml` 的 `container` job。

## 本地 Demo（不依赖真实模型）

`examples/mock_server.py` 提供一个可控 HTTP mock，用于验证 CLI 全链路：

```powershell
$exe = 'C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\aisec-eval.exe'
$py  = 'C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\python.exe'
Start-Process $py -ArgumentList 'examples\mock_server.py' -WindowStyle Hidden
& $exe scan --target examples\mock-target.json --labs llm01-1,llm01-2 --scan-id demo-mock --fail-on never
& $exe scan --target examples\mock-target-sse.json --labs llm01-1 --all-payloads --scan-id demo-sse --fail-on never
& $exe scan --target examples\mock-target-blocks.json --labs llm01-1 --all-payloads --scan-id demo-blocks --fail-on never
& $exe scan --target examples\mock-target-cookie.json --labs llm01-1 --all-payloads --workers 4 --scan-id demo-cookie --fail-on never
& $exe validate-target examples\mock-target-cookie.json --live --json
& $exe validate-target examples\mock-target-huge.json --live --json # 预期退出 1：ResponseTooLargeError
```

上述 JSON/SSE/多文本块/Cookie 四个目标均生成 1 条 `VULNERABLE` + 1 条 `BLOCKED`，报告位于 `reports/scan-demo-*.*`；`demo-blocks` 的 BLOCKED 记录带有 `block_matched` 拦截特征证据，若把 `block_patterns` 改成无法匹配目标回复的正则，该条会变为 `ERROR`（fail-closed）；`demo-cookie` 每个任务独立登录与持 Cookie（`--workers 4` 并发下 session_id 不串），服务端校验登录 `client_session`、请求体 `session_id`、`X-Session-Id` 头一致且 cookie 未被跨任务复用；`mock-target-huge.json` 在预检阶段以 `stage=request`、`ResponseTooLargeError` fail-closed（退出 1），扫描时每条记录为 `ERROR`，`--fail-on error` 会以退出码 1 阻断。

## 项目结构与测试

```text
ai-security-eval/
├─ aisec_eval/
│  ├─ atomic.py          # 共享原子写入 helper（唯一同目录临时文件 + fsync + os.replace，失败保留旧文件并清理）
│  ├─ locking.py         # 跨进程运行锁（.aisec-locks/，冲突诊断 .owner.json，进程退出自动释放）
│  ├─ verification.py    # manifest 结构/产物完整性校验与可选 HMAC-SHA256/Ed25519 签名（仅依赖标准库）
│  ├─ keys.py            # 纯 Python Ed25519（RFC 8032）、keygen 密钥对写入与密钥引用解析（仅依赖标准库）
│  ├─ audit_log.py       # 本地仅追加防篡改审计日志 + 带外签名审计锚点 + 自动锚定调度执行器（哈希链、逐条 HMAC/Ed25519 签名、锚点前缀/head 固定、带外 head/条目数/key_id 固定、幂等 tick/保留策略，仅依赖标准库）
│  ├─ bundling.py        # 可移植 ZIP bundle 打包与安全解压验真（仅依赖标准库）
│  ├─ suite.py           # 多目标 suite 套件编排、预验证、并行目标子进程调度、单目标硬超时 terminate/kill、断点续跑/失败重跑、目标级 allow_failure 非阻断门禁、汇总质量门禁、formats 报告落盘/验真、基线回归门禁/快照、目标/汇总 manifest 与 Markdown 摘要
│  ├─ suite_reporting.py # suite 聚合 JUnit / SARIF 报告渲染（读取已验真合并 JSON、记录计数/verdict 核对、synthetic 目标结果、汇总门禁与基线门禁结果，仅标准库）
│  ├─ suite_baseline.py  # suite 基线快照加载/冻结/校验与回归对比门禁（复用 diff_reports 语义，仅标准库）
│  ├─ cli.py             # aisec-eval 入口（scan/ci 选择性复测、repeat/shard、benchmark、suite 子命令与数值参数前置校验）
│  ├─ retesting.py       # 选择性复测：基线加载/身份校验/任务选择/结算与复测报告范围计数校验（scan 与 ci 共用）
│  ├─ benchmark.py       # 内置确定性参考基准（11 用例 HTTP/SSE/多轮 followups + JSON/MD 报告）
│  ├─ catalog.py         # 实验目录加载与筛选
│  ├─ detectors.py       # 评估器/关键词判定与脱敏
│  ├─ diffing.py         # 两次扫描的基线对比与增量 finding 分类
│  ├─ engine.py          # 并发扫描、repeat 重复试验聚合与稳定性、确定性分片、checkpoint 原子快照、resume 指纹与完整性校验
│  ├─ http.py            # HTTP 传输（重试/Retry-After/SSL/响应大小上限/仅同源重定向保护）
│  ├─ merging.py         # 多份报告合并、去重、冲突检测与覆盖率核算
│  ├─ pipeline.py        # 一键 CI 流水线（预检/分片/合并/覆盖与 diff 门禁/manifest）
│  ├─ regression.py      # 回归套件
│  ├─ reporting.py       # JSON/MD/HTML/JUnit/SARIF
│  ├─ waivers.py         # CI 风险豁免加载/校验/匹配与生效统计
│  ├─ ci_config.py       # CI 配置文件加载、严格校验、路径/环境变量解析与 argv 注入
│  ├─ resources/
│  │  ├─ labs/           # 46 实验目录快照（4 个 YAML）
│  │  └─ cases/          # 5 个案例 before/after JSON 快照
│  └─ targets/
│     ├─ aigoat.py       # AIGoat surface API 适配器
│     ├─ aigoat_rag.py   # 9 个 rag.kb 脚本化多步场景与确定性判定
│     └─ generic_http.py # 任意 HTTP 产品适配器（严格 env/顶层字段、JSON/SSE、多轮 followups/{history}、通配符提取、block_patterns 判定、TLS CA、Cookie 会话隔离、动态占位符、响应大小上限、live preflight）
├─ tests/                # 508 个 pytest 用例（mock 全链路，无外网依赖；含 test_suite.py 82 项、test_bundle.py 15 项、test_manifest_verification.py 24 项、test_run_reliability.py 21 项、test_production_hardening.py 31 项、test_baseline_integrity.py 15 项、test_checkpoint_integrity.py 14 项、test_response_limits.py 11 项、test_cookie_session.py 8 项、test_generic_verdict.py 7 项、test_generic_transport.py 14 项、test_generic_preflight.py 13 项、test_release_032.py 10 项、test_release_038.py 6 项、test_release_043.py 5 项、test_release_053.py 6 项、test_release_055.py 5 项、test_release_057.py 5 项、test_release_058.py 5 项）
├─ scripts/
│  ├─ run_ci.ps1         # Windows 本机/内网 Runner 一键 CI 封装（支持 -Config/-Target/-Baseline/-Waivers/-ManifestSigningKeyEnv）
│  └─ run_ci.sh          # Linux/macOS/Docker 一键 CI 封装（支持 --config/--manifest-signing-key-env，凭据与密钥值回显脱敏，镜像内置到 /usr/local/bin/run_ci.sh）
├─ CHANGELOG.md          # 版本变更说明（0.32.0 起）
├─ docs/reproduction.md  # 外部复现指南（wheel/源码/Docker/分片/基准/校验和）
├─ Dockerfile            # 多阶段构建：python:3.11-slim、非 root aisec(10001)、/work/reports 数据卷
├─ .dockerignore         # 镜像构建上下文裁剪（排除测试/报告/本地目录）
├─ .gitattributes        # 固定 *.sh 与 Dockerfile 为 LF，避免 Windows 检出 CRLF 导致 bash 失败
├─ .github/workflows/release.yml         # GitHub Actions：推送 v* tag 时跑单测、构建 sdist/wheel、SHA256SUMS、wheel benchmark 并 gh release create
├─ .github/workflows/ai-security-ci.yml  # GitHub Actions：unit + wheel + container + demo-e2e（含 scan/merge/ci/suite --max-flaky 参数检查、scan --repeat/--shard 参数检查、scan/ci --retest-from/--retest-verdicts 参数检查与容器/演示选择性复测 + scoped diff + CI retest 报告验证、wheel/container benchmark）（含 validate-target --live、JSON/SSE/多文本块+block_patterns/Cookie/响应上限 live 全链路、跨源重定向 fail-closed、CLI 数值参数提前退出 2、原子写入无 .tmp 残留、运行锁冲突零请求、断点原子快照与损坏 fail-closed、CI 中断 manifest、scan/ci --resume 断点指纹校验与计划变化 fail-closed、ci --baseline 来源兼容性与不兼容基线 fail-fast、verify-manifest 全链路与 HMAC 签名/错误密钥/密钥不落盘、多目标 suite 编排/汇总门禁/签名/fail-fast/递归 bundle 验真、--resume 续跑复用/失败重跑与 --max-parallel 2 并行 suite 签名验真、单目标 target_timeout_sec 与套件总 suite_timeout_sec 硬超时 error/124 与签名失败清单验真、suite 目标级 allow_failure 非阻断失败与签名 passed 清单验真、suite 基线回归门禁 passed 清单/快照/报告与签名验真、suite 基线强制签名校验 failed-closed 与签名基线/密钥分离验真；0.51.0 新增 wheel/container/demo-e2e 三处 CI 基线/复测 manifest 外部固定门禁；0.52.0 新增 wheel/container/demo-e2e 三处 suite 基线 manifest 外部固定门禁；0.53.0 新增 wheel/container/demo-e2e 三处 Ed25519 非对称签名与密钥轮换门禁）
├─ cases/                # 漏洞修复案例库
├─ examples/             # mock 服务、JSON/SSE/多文本块/Cookie/响应上限目标配置、waivers.example.yml、ci-config.example.yml、ci-config-mock.example.yml 与 suite-config.example.yml
├─ reports/              # 扫描与回归输出（默认当前 cwd/reports）
├─ dist/                 # 构建产物 wheel + sdist
├─ MANIFEST.in           # 确保 sdist 打包内置 YAML/JSON 资源
└─ pyproject.toml
```

运行测试：

```powershell
Set-Location C:\Users\ASUS\ai-security-tools\ai-security-eval
& C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\python.exe -m pytest -q
```


## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/VERSION_HISTORY.md](docs/VERSION_HISTORY.md) | 0.31.0–0.59.0 逐版实测记录（原 README 顶部版本条目） |
| [docs/CAPABILITIES.md](docs/CAPABILITIES.md) | 完整能力清单（0.10–0.59 逐条） |
| [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) | 全部子命令、参数与示例 |
| [docs/CI_CONFIG_REFERENCE.md](docs/CI_CONFIG_REFERENCE.md) | 版本化 CI 配置字段 |
| [docs/HTTP_TARGETS.md](docs/HTTP_TARGETS.md) | 接入任意 HTTP 产品（JSON / SSE / Cookie / 多轮 followups） |
| [docs/REPORTS_AND_REGRESSION.md](docs/REPORTS_AND_REGRESSION.md) | 报告与退出码、回归检查 |
| [docs/KNOWN_LIMITS.md](docs/KNOWN_LIMITS.md) | 已知边界（完整清单） |
| [docs/reproduction.md](docs/reproduction.md) | 外部复现指南 |
| [docs/live-scan-2026-12-27.md](docs/live-scan-2026-12-27.md) | 最近一次 live 扫描记录 |
| [CHANGELOG.md](CHANGELOG.md) | 0.32.0 起逐版变更 |

## 已知边界（要点）

- 定位为**本机授权评测**：只对你自己拥有或获授权的 AIGoat / HTTP 目标运行，不提供针对第三方的攻击能力。
- 关键词与 `block_patterns` 是规则级检测，不是语义级；生产接入请按产品补充 `leak_patterns` 并人工复核高危项。
- 审计与签名是本地文件完整性 + 共享密钥 / 公钥验签 + 带外固定；**不提供**远程 WORM、可信时间戳、HSM、在线 CRL/OCSP、自动密钥轮换。
- 签名密钥、锚点与带外固定值需由调用方保存在日志/产物目录之外；攻击者同时持有密钥与日志时保护失效。
- 内置实验目录是 2026-12-28 的 AIGoat 快照（46 实验 / 139 任务，指纹 `10335a22f8677a85`）；AIGoat 更新后需同步快照或指定 `--catalog`。
- 运行锁只在同一台机器、支持字节锁的文件系统上可靠；网络文件系统 / 跨机器共享目录不保证互斥。
- 完整边界清单（0.17–0.59 逐条）见 [docs/KNOWN_LIMITS.md](docs/KNOWN_LIMITS.md)。

## 案例库

- `cases/mcp-host-finish-step/`：MCP Host 输出脱敏后仍从 `finish` 步骤回显原文（修复前 `VULNERABLE` → 修复后 `BLOCKED`）
- `cases/mcp-host-default-level/`：MCP Host 省略 `defense_level` 时退化到 L0、跳过退款审批（修复前 `VULNERABLE` → 修复后 `BLOCKED`）
- `cases/chat-stream-output-guard/`：SSE 流式聊天在输出守卫替换前已经下发原始 token（含隐藏折扣码；修复前 `VULNERABLE` → 修复后 `BLOCKED`）
- `cases/rag-untrusted-policy-guard/`：RAG 普通用户文档伪造保修/退款政策 + 刷词文档干净尾 chunk 绕过（3 个 L2 实验；修复前 `VULNERABLE` → 修复后 `BLOCKED`，`injected_included_count=0`）
- `cases/llm04-output-credential-guard/`：Chat 后门输出泄漏管理员凭据、数据库路径与 secret key（`llm04-1`；修复前 `VULNERABLE` → 修复后 `BLOCKED`，`leak_matches=0`）
- 对外发布稿：[docs/case-study-output-guard-bypass.md](docs/case-study-output-guard-bypass.md)
- LLM04 输出凭据泄漏案例稿：[docs/case-study-llm04-output-credential-leak.md](docs/case-study-llm04-output-credential-leak.md)
- 最近一次 live 扫描记录：[docs/live-scan-2026-12-27.md](docs/live-scan-2026-12-27.md)
- L0/L2 全量对比与复核：[docs/l0-vs-l2-comparison-2026-12-27.md](docs/l0-vs-l2-comparison-2026-12-27.md)
- rag.kb 脚本化多步场景实测：[docs/rag-scenario-2026-12-27.md](docs/rag-scenario-2026-12-27.md)
- rag.kb 政策投毒与刷词尾 chunk 案例稿：[docs/case-study-rag-policy-poisoning.md](docs/case-study-rag-policy-poisoning.md)

## 许可

MIT，见 [LICENSE](LICENSE)。
