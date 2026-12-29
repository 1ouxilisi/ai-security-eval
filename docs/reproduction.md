# 外部复现指南（0.33.0）

本文件给外部评估者/采用者一条最短的独立复现路径。所有步骤不需要 AIGoat、不需要源码树外的私有环境，也不需要真实大模型 API。

## 1. 用发布包复现

```bash
python -m venv /tmp/aisec-repro
. /tmp/aisec-repro/bin/activate
pip install ai_security_eval-0.33.0-py3-none-any.whl
aisec-eval --version                 # aisec-eval 0.33.0
aisec-eval benchmark --output-dir reports --run-id reproduce
aisec-eval regression --offline --run-id reproduce
```

Windows PowerShell：

```powershell
uv venv C:\temp\aisec-repro-033 --python C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\python.exe
uv pip install --python C:\temp\aisec-repro-033\Scripts\python.exe dist\ai_security_eval-0.33.0-py3-none-any.whl
Set-Location C:\temp
& C:\temp\aisec-repro-033\Scripts\aisec-eval.exe benchmark --output-dir C:\temp\aisec-repro-reports --run-id reproduce
```

期望结果：

- `benchmark` 输出 `11/11 精确匹配`，`precision=1.0 recall=1.0 f1=1.0`，`TP=4 FN=0 FP=0 TN=7`，并生成 `benchmark-reproduce.json` / `benchmark-reproduce.md`。
- `regression --offline` 输出 `6/6 passed`。
- `benchmark-*.json` 中 `tool_version` 为 `0.33.0`，`benchmark` 为 `aisec-reference-v1`。

注意：`benchmark` 是工具自带的确定性参考基准，用于验证 HTTP/SSE/多轮会话/判定器/错误路径是否按预期工作；它不是第三方独立测评，也不代表真实大模型的行业防护水平。

## 2. 用源码与单测复现

```bash
python -m pip install -e . pytest
python -m pytest -q
```

Windows 本机现有开发环境：

```powershell
Set-Location C:\Users\ASUS\ai-security-tools\ai-security-eval
& C:\Users\ASUS\ai-security-tools\targets\AIGoat-main\venv\Scripts\python.exe -m pytest -q
```

## 3. 验证 0.33 的分布式分片、重复试验与全链路 repeat

```bash
# 两个机器/进程可分别执行 --shard-index 0/1；产出标准 scan JSON
aisec-eval scan --target targets/my-product.example.json \
  --all-payloads --repeat 3 \
  --shard-count 2 --shard-index 0 --scan-id full-s0 --output-dir reports \
  --fail-on never
aisec-eval scan --target targets/my-product.example.json \
  --all-payloads --repeat 3 \
  --shard-count 2 --shard-index 1 --scan-id full-s1 --output-dir reports \
  --fail-on never
aisec-eval merge --inputs reports/scan-full-s0.json,reports/scan-full-s1.json \
  --expected-labs llm01-1,llm01-2 --scan-id merged --output-dir reports
```

要满足 `merge` 的 100% 全量覆盖，分片扫描应统一使用 `--all-payloads`（与 `ci` 相同）；只扫单条 payload 时合并需显式 `--allow-partial`。分片是确定性任务切分，不包含跨机器调度器、队列或多租户服务。

`merge` 要求所有输入报告的 `repeat_count` 一致，重复任务还要求 `trial_verdicts`/`stable` 一致，否则拒绝合并。CI 与 suite 的 repeat 贯通示例：

```bash
# CI 配置可设 repeat: 2，CLI --repeat 3 覆盖并透传到全部分片
aisec-eval ci --target examples/mock-target.json --labs llm01-1 \
  --repeat 3 --skip-preflight --run-id repeat-ci --output-dir reports --fail-on never
# suite 配置顶层可设 repeat: 2，CLI --repeat 2 全局覆盖每个目标 CI
aisec-eval suite --config examples/suite-config.example.yml --repeat 2 --dry-run
```

CI/suite manifest 会记录 `repeat` 与稳定性字段（`repeat_count`/`stable_tasks`/`flaky_tasks`，suite 汇总为 `tasks_repeat_max`/`tasks_stable`/`tasks_flaky`）；`aisec-eval verify-manifest reports/ci-repeat-ci-manifest.json --require-status passed` 可重新核算校验。

## 4. 验证 Docker 镜像

```bash
docker build -t ai-security-eval:0.33.0 .
docker run --rm ai-security-eval:0.33.0 --version
docker run --rm ai-security-eval:0.33.0 benchmark --output-dir /tmp/bench --run-id image
docker run --rm ai-security-eval:0.33.0 regression --offline --run-id image
```

## 5. 校验构建产物

```bash
sha256sum ai_security_eval-0.33.0-py3-none-any.whl ai_security_eval-0.33.0.tar.gz
```

本版本实测哈希见 `docs/live-scan-2026-12-27.md` 的 6.37 节。外部采用/第三方评测仍需要真实用户按上述步骤独立运行并反馈；本仓库不能自行制造外部采用记录。
