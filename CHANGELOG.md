# Changelog

本项目从 0.32.0 起维护 Git 版本库、标签与发布说明；早期版本记录以 README 与 `docs/live-scan-2026-12-27.md` 为准。

## 0.44.0 — 2026-12-30

### bundle 内嵌来源链快照（--embed-lineage 与 verify-bundle 离线来源验真）
- `aisec_eval/bundling.py`：新增 `BUNDLE_LINEAGE_INDEX_NAME="lineage-snapshot.json"`、`BUNDLE_LINEAGE_PREFIX="lineage/"`、`BUNDLE_LINEAGE_SOURCES_PREFIX="lineage/sources/"`、`BUNDLE_LINEAGE_SNAPSHOT_SCHEMA="aisec-lineage-snapshot/1"`；新增 `_snapshot_artifact_name` 与 `_build_lineage_snapshot(manifest_report, *, signing_key)`，按 `expected_manifest_sha256` 去重并按根到叶顺序将每个已验真外部来源清单及其全部引用产物复制到 `lineage/sources/<4位序号>/`（保留相对路径，旧版清单按 basename），生成确定性索引（`sources[]` 含 `id/role/depth/stored_manifest/manifest_path/manifest_sha256/files[{path,size,sha256}]`）。`create_bundle` 新增 `embed_lineage=False`（必须同时 `check_lineage=True`，否则 `BundleError`）；打包前拒绝根产物名为 `lineage-snapshot.json` 或以 `lineage/` 开头；limits 计入快照条目数与字节；流式写入时复算 SHA-256 并在打包期间变化时中止；报告/entries 追加索引与全部快照条目，成功报告附 `lineage_snapshot={"embedded":True,"schema_version":...,"source_count":N,"file_count":M}`。新增 `_validate_embedded_lineage_snapshot(root, entries_meta_map)` 强制校验索引结构、字段白名单、路径前缀/重复条目、条目存在与大小/SHA-256、归档额外未声明 `lineage/` 条目与重复 `manifest_sha256`，返回 `(info, errors, source_index, snapshot_names)`；即使部分来源产物校验失败，只要 manifest 条目自身有效仍映射到内嵌来源以继续 fail-closed 验真。
- `aisec_eval/bundling.py`（verify_bundle）：解包后始终校验归档中的内嵌快照结构/哈希并纳入整体条目集合校验；`use_embedded = check_lineage and lineage_root is None and snapshot_info is not None`，此时仅使用内嵌 `source_index` 解析外部来源，不回落到仍存在的原始外部路径；显式 `--lineage-root` 覆盖快照；未传 `--check-lineage` 时快照校验仍执行但 `used=False` 且不输出 `lineage`；报告顶层新增 `lineage_snapshot={"present":True,"used":bool,"source_count":N,"file_count":M}`；内嵌来源的 `resolved_manifest` 重写为 `bundle路径!lineage/sources/NNNN/manifest.json`。
- `aisec_eval/lineage.py` / `aisec_eval/verification.py`：`new_lineage_context` 新增 `source_index: dict[str, Path] | None`（`None` 表示正常外部文件解析，空 dict 表示内嵌模式无可用来源）；`_check_source` 在内嵌模式下只查索引映射，缺失时显式记录「内嵌来源链快照缺少来源清单（manifest_sha256=...）」且不回落外部路径；`verify_manifest` 新增内部关键字 `_lineage_source_index` 并传给根 lineage context，嵌套递归沿用同一 ctx 以支持多层内嵌链。
- `aisec_eval/cli.py`：`bundle` 新增 `--embed-lineage`（帮助：配合 `--check-lineage` 内嵌来源链）；`--embed-lineage` 未配合 `--check-lineage` 输出错误并退出 2；文本成功输出追加 ` 内嵌来源链=<file_count>`；`verify-bundle` 文本成功在 `lineage_snapshot.present` 时追加 ` 来源链快照=已使用/未使用`，帮助说明自动使用内嵌快照且 `--lineage-root` 覆盖。JSON 输出原样透传新增 `lineage_snapshot` 字段。

### 兼容性与验证
- 默认关闭（不传 `--embed-lineage`）时 0.43 的 `bundle` 字节、报告字段、文本输出与退出码完全一致；启用时新增快照条目仍受 `--max-bundle-bytes` 与 `--max-entries` 限制；`--require-lineage-signature` 与根 manifest 的 `--require-signature` 边界不变；内置目录仍为 46 实验 / 129 payload。
- 新增 `tests/test_release_044.py`（647 行 / 23,126 bytes，5 个测试函数）：默认关闭无 `lineage_snapshot` 且启用 `--embed-lineage` 与普通 `--check-lineage` 字节不同、CLI JSON/文本输出、删除原来源目录后离线验真 `used=true` 与虚拟 `resolved_manifest`、显式 `--lineage-root` 覆盖快照；三层/多来源重名 basename 快照与 `file_count`；篡改内嵌来源产物、归档额外 `lineage/` 条目、删除索引、伪造索引角色、伪造 manifest SHA-256 与根 provenance 固定哈希冲突全部 fail-closed 且不回退外部来源；空 provenance 清单与 `max_entries` 边界（2 拒绝 / 3 允许）；根产物占用 `lineage-snapshot.json` 或 `lineage/` 前缀在嵌入模式拒绝、默认模式仍可打包验真。全量 `pytest tests` → **436 passed / 304.36s (0:05:04)**（JUnit `tests=436 failures=0 errors=0 skipped=0`，日志 `C:/temp/pytest-044.log`，XML `C:/temp/pytest-044.xml`）。
- README/CHANGELOG/docs/reproduction 同步更新到 0.44.0；版本号更新于 `pyproject.toml`、`aisec_eval/__init__.py`、`Dockerfile`（`ARG AISEC_VERSION=0.44.0`）、`aisec_eval/http.py`（User-Agent `ai-security-eval/0.44 (+local)`）、workflow 版本断言与既有测试硬编码；`.github/workflows/ai-security-ci.yml` 增加 `bundle --help` 的 `--embed-lineage` 断言，并在 container 与 demo-e2e 增加内嵌来源链快照门禁（打包内嵌 `lineage_snapshot`、移走原外部来源 manifest 后离线 `verify-bundle --check-lineage` 成功且 `resolved_manifest` 为虚拟路径、显式 `--lineage-root` 覆盖快照）。
- 产物与实测（2026-12-30）：wheel `dist/ai_security_eval-0.44.0-py3-none-any.whl`（329,834 bytes，SHA-256 `96d73ce25239781d00b3b4b4a4ba7566723f4d9f4d76c41a33d1397d255887de`；49 条目，无 tests，METADATA `Version: 0.44.0`）；sdist 大小/SHA-256 见 `docs/live-scan-2026-12-27.md` 6.48。干净 venv wheel E2E（`e2e_wheel_044.py` 1,010 行 / 48,516 bytes，venv `C:/temp/aisec-venv-044`，uv Python 3.11.16）：`aisec-eval --version` → `aisec-eval 0.44.0`；catalog 46 实验 / 129 payload；`regression --offline` passed；`benchmark --run-id wheel44` 11/11 精确匹配；0.44 内嵌来源链门禁 `ok=true`（source_count=2 / file_count=5，移走整个 reports 目录后离线 `used=true`、checked=2/verified=2、全部虚拟 `resolved_manifest`，显式 `--lineage-root` 覆盖后 `used=false`，`--embed-lineage` 缺 `--check-lineage` 退出 2，密钥不落盘/zip）。Docker 最终镜像 `ai-security-eval:0.44.0` 构建成功：image inspect ID `sha256:8fea2b9142c7227c75557215f0f20b8a5e2dff33c17bf7a9a739200fd3879abc`、47,675,366 bytes、创建时间 `2026-12-30T12:25:17.683858455+08:00`、标签 `org.opencontainers.image.version=0.44.0`；容器完整 smoke（1,166 行 / 64,008 bytes，日志 121 行 exit 0）新增 `container embedded lineage snapshot offline verify gate OK`。workflow YAML 解析通过（4 jobs，steps 5/5/4/5，2,843 行 / 176,183 bytes，CR=0；78 个内嵌 Python 块全部 `ast.parse` 通过，10 个 shell 块 `bash -n` 通过；代码/测试/workflow 无 `0.43.0` 残留）；本地提交并建立 `v0.44.0` annotated tag。详见 `docs/live-scan-2026-12-27.md` 6.48。

## 0.43.0 — 2026-12-30

### bundle / verify-bundle 来源链校验（--check-lineage）
- `aisec_eval/bundling.py`：`create_bundle` 与 `verify_bundle` 新增关键字参数 `check_lineage=False`、`lineage_root=None`、`require_lineage_signature=False`、`lineage_max_depth=DEFAULT_LINEAGE_MAX_DEPTH`，并在入口通过 `_validate_lineage_options` 校验参数组合（附加参数需启用 `check_lineage`、root 必须为已存在目录、depth 1..32）。`create_bundle` 将参数透传打包前的 `verify_manifest`，打包失败报告（`_failed_creation_report`）与成功报告的顶层在启用时附带 `lineage` 报告；`verify_bundle` 解包后将参数透传内嵌 `manifest.json` 的 `verify_manifest`，启用时顶层报告与内嵌 `manifest` 均附带 `lineage`。来源链失败使 `ok=false`；bundle 打包失败时不创建/覆盖输出；默认关闭时所有报告字段与 ZIP 字节不变。
- `aisec_eval/cli.py`：抽出 `_parse_lineage_options` / `_require_lineage_signing_key` 复用 `verify-manifest` 既有参数校验与错误消息；`bundle` 与 `verify-bundle` 新增 `--check-lineage`、`--lineage-root DIR`、`--require-lineage-signature`、`--lineage-max-depth N`；`--require-lineage-signature` 需配合 `--check-lineage` 与 `--signing-key-env`；非法参数组合/非目录/深度越界/缺密钥 env 退出 2；文本成功输出追加 `来源链=verified/checked`，失败 stderr 追加 `- [lineage] ...`，JSON 原样输出含 `lineage` 的报告。来源链校验失败退出 1；不开启时文本/JSON/退出码与 0.42 一致。
- 复用 0.41 来源链验真核心与 `lineage` 报告结构（`enabled/root/max_depth/checked/verified/errors/sources`），不修改 `lineage.py`、`verification.py`、manifest schema 或 bundle 归档布局；bundle 仍只含根 `manifest.json` 与其引用产物，不内嵌外部来源清单，离线验真通过原始路径/cwd 相对路径或 `--lineage-root` 访问外部来源目录。

### 兼容性与验证
- 默认关闭时（未启用 `check_lineage`）既有 bundle 字节、`bundle`/`verify-bundle` 文本与 JSON 字段、退出码与 CI 回归完全不变；启用时 bundle 归档字节与不启用时相同（仅校验增强，不写额外字段进 ZIP/manifest）；`--require-lineage-signature` 仅要求外部来源清单签名，不改变根 manifest 自身 `--require-signature` 策略。内置目录仍为 46 实验 / 129 payload。
- 新增 `tests/test_release_043.py`（5 个测试函数）：默认关闭时无 `lineage` 字段且启用后 ZIP 字节一致；CLI JSON/文本成功输出（`bundle`/`verify-bundle` `来源链=1/1`）、无 provenance 清单 `checked=0` 通过；来源产物/来源 manifest 篡改时 `bundle --check-lineage` 不创建新输出且保留已有文件、CLI 退出 1 与 `- [lineage]` 错误；`verify-bundle --check-lineage` 来源搬迁后缺失失败、`--lineage-root` 重定位成功、强制来源签名缺密钥/unsigned/错误密钥拒绝、重定位后篡改失败；三层链构建与 `verify-bundle`/`bundle` 深度上限 1 拒绝；库级与 CLI 参数组合/目录/深度/缺密钥 env 全覆盖；`bundle --help`/`verify-bundle --help` 均包含四个新参数。全量 `pytest tests` → **431 passed in 298.77s (0:04:58)**（日志见 `docs/live-scan-2026-12-27.md` 6.47）。
- README/CHANGELOG/docs/reproduction 同步更新到 0.43.0；版本号更新于 `pyproject.toml`、`aisec_eval/__init__.py`、`Dockerfile`、`aisec_eval/http.py` 与既有测试硬编码；`.github/workflows/ai-security-ci.yml` 增加 `bundle --help`/`verify-bundle --help` 新参数断言，并在 container 与 demo-e2e 增加 bundle/verify-bundle 来源链门禁（签名来源链打包/验真 JSON 断言、空 `--lineage-root` 与 `--lineage-max-depth 1` 失败退出 1 且不产新 bundle）。

- 产物与实测（2026-12-30）：全量 pytest **431 passed / 298.769s**；wheel `323,412 bytes` SHA-256 `bf8d50a0dd8e7032ef9d2e40d5e74b1f80300b4c9d1720141260f43b76b79f18`、sdist（大小/SHA-256 见 `docs/live-scan-2026-12-27.md` 6.47）；干净 venv wheel E2E `ok=true`（0.43 bundle/verify-bundle 来源链门禁与 0.41/0.42 回归）；Docker `ai-security-eval:0.43.0` 构建成功且容器 smoke 120 行 exit 0（含 `container bundle/verify-bundle source-lineage gate OK`）；workflow YAML 解析、76 个内嵌 Python 块 compile 与 10 个 shell 块 `bash -n` 通过；本地提交并建立 `v0.43.0` annotated tag。详见 `docs/live-scan-2026-12-27.md` 6.47。

## 0.42.0 — 2026-12-30

### CI 来源链预使用门禁（ci --check-lineage）
- `aisec_eval/ci_baseline.py`：`_load_manifest_scan` 新增 `check_lineage=False`、`lineage_root=None`、`require_lineage_signature=False`、`lineage_max_depth=DEFAULT_LINEAGE_MAX_DEPTH`，返回 `(merged_report, provenance, merged_raw, lineage)`。启用时把同一组参数透传给 `verify_manifest`，将来源链错误以「来源链校验失败：...」并入 `CIBaselineError`；若 `ok=false`、lineage 无错误且 `checked != verified` 则追加通用来源链失败。`require_lineage_signature` 未同时启用 `check_lineage` 或缺少对应来源签名密钥时按角色报错。原 `load_baseline_scan_from_manifest` / `load_retest_scan_from_manifest` 签名兼容并新增同组 lineage 关键字参数（仍返回原 2/3 元组，既有调用与输出形状不变）；新增 `load_baseline_scan_from_manifest_with_lineage`（返回 `(report, provenance, lineage)`）与 `load_retest_scan_from_manifest_with_lineage`（返回 `(report, provenance, raw, lineage)`）。当前 manifest 的 provenance 仍保持原 11 字段，不写入 lineage。
- `aisec_eval/cli.py`：`ci` 新增 `--check-lineage` / `--no-check-lineage`（dest `check_lineage`，默认 `None`）、`--lineage-root DIR`、`--require-lineage-signature` / `--no-require-lineage-signature`（dest `require_lineage_signature`，默认 `None`）、`--lineage-max-depth N`（默认 `None`，帮助复用 `DEFAULT_LINEAGE_MAX_DEPTH`/`LINEAGE_MAX_DEPTH_LIMIT`）。
- `aisec_eval/ci_config.py`：CI 配置新增字符串 `lineage_root`、布尔 `check_lineage`/`require_lineage_signature`、整数 `lineage_max_depth`（1..32）；`lineage_root` 按输入目录相对配置文件目录解析；加载时校验 `check_lineage` 必须配合 `baseline_manifest`/`retest_from_manifest`，`lineage_root`/`require_lineage_signature`/`lineage_max_depth` 必须配合 `check_lineage`；`ci_config_to_argv` 生成对应 CLI 参数；CLI 切到裸 `--baseline`/`--retest-from` 时连同来源链参数一并剥离配置注入，`--no-check-lineage` 剥离全部来源链配置项。
- `aisec_eval/pipeline.py`：`run_ci` 在配置错误统一出口前完成整组校验——`--lineage-max-depth` 1..32、附加参数需 `--check-lineage`、`--check-lineage` 需 manifest 来源（不能用于裸 `--baseline`/`--retest-from`）、`--lineage-root` 必须为已存在目录、`--require-lineage-signature` 需对应来源签名密钥环境变量（baseline 用 `--baseline-signing-key-env` 或 `--manifest-signing-key-env`，retest 用 `--retest-signing-key-env` 或 `--manifest-signing-key-env`）；非法组合均在创建输出/写 manifest/加锁/请求前退出 2。baseline/retest 加载改用 `_with_lineage` loader；`--dry-run` 仅在报告非空时追加 `baseline_lineage` 或 `retest_lineage`；实际运行日志在来源 manifest 行末追加 `lineage=verified/checked`（仅启用时）。

### 兼容性与验证
- 默认关闭时（未启用 `check_lineage` 且未传 `--check-lineage`）既有 CLI 行为、CI 配置兼容、manifest schema、provenance 11 字段、`verify-manifest` 输出与退出码完全不变；启用时只增加来源链预检约束与 dry-run/日志可见性，不修改当前 manifest schema；内置目录仍为 46 实验 / 129 payload。
- 新增 `tests/test_release_042.py`（18 个测试用例）：配置加载/路径/argv/覆盖剥离与 9 组非法配置；legacy loader 兼容与 `_with_lineage` 返回结构；强制来源签名缺 check/缺密钥/unsigned/错误密钥拒绝矩阵；三层 retest 链验证（`checked=3/verified=3`、roles `["retest","baseline","baseline"]`、depths `[1,2,3]`、raw SHA-256 对账）及叶子篡改前旧 loader 通过而门禁 loader 拒绝；CLI baseline 搬迁后 `--lineage-root` 与 `--lineage-max-depth` dry-run、缺 root 失败、删除来源后默认关闭兼容；CLI 失败矩阵（祖先 manifest/产物篡改、祖先缺失、错误密钥 + require）均在输出目录创建前退出 2；CLI retest 三层 dry-run（`selected_tasks=1`、lineage 角色/深度）、深度上限失败、篡改叶子失败；配置流成功/断链失败/`--no-check-lineage` 覆盖恢复；CLI 参数组合校验全覆盖。全量 `pytest tests` → **426 passed in 311.80s (0:05:12)**（日志见 `docs/live-scan-2026-12-27.md` 6.46）。
- README/CHANGELOG/docs/reproduction 同步更新到 0.42.0；版本号更新于 `pyproject.toml`、`aisec_eval/__init__.py`、`Dockerfile`、`aisec_eval/http.py` 与既有测试硬编码；`.github/workflows/ai-security-ci.yml` 增加 `ci --help` 新参数断言，并在 container 与 demo-e2e 增加 CI 来源链预使用门禁（retest/baseline 启用 `--check-lineage --require-lineage-signature`，校验 dry-run/日志/`verify-manifest --check-lineage` 递归结果、空 `--lineage-root` 重定位失败与 `--lineage-max-depth` 超限均在输出前退出 2）。

- 产物与实测（2026-12-30）：全量 pytest **426 passed / 311.796s**；wheel `320,931 bytes` SHA-256 `d7b4d2d47f39e34fe5a3a3fc3a871f7e98ec76c41518ec630b0c06f6c69d7177`、sdist `743,943 bytes` SHA-256 `4665ba96cba05b6edab7b6ccf39c062d04cd8d885260dd6f0bac84bdf9fd5316`；干净 venv wheel E2E `ok=true`（0.42 retest/baseline 来源链门禁 dry-run/实跑/失败矩阵/配置覆盖 + 0.41 回归）；Docker `ai-security-eval:0.42.0` 构建成功且容器 smoke 119 行 exit 0（含 `container CI source-lineage gate (retest chain, relocation failure) OK`）；workflow YAML 解析、75 个内嵌 Python 块 compile 与 10 个 shell 块 `bash -n` 通过；本地提交并建立 `v0.42.0` annotated tag。详见 `docs/live-scan-2026-12-27.md` 6.46。

## 0.41.0 — 2026-12-30

### verify-manifest 来源链递归验真（--check-lineage）
- 新增 `aisec_eval/lineage.py`：实现来源链上下文、确定性路径解析、循环/深度保护、`check_manifest_lineage` 与 `lineage_report`。递归跟随 CI manifest 内嵌的 `baseline_manifest` 与 `retest_manifest` 溯源所引用的外部 CI 来源清单，以及 suite 各嵌套目标 manifest 的来源链：逐层校验来源清单存在性、原始字节 SHA-256 与 provenance `manifest_sha256` 一致、循环引用与最大深度（默认 16，`LINEAGE_MAX_DEPTH_LIMIT=32`）；调用 `verify_manifest` 递归验真来源 manifest/全部产物/可选 HMAC 签名；交叉核对 `manifest_type`/`run_id`/`status`/`exit_code`、`artifacts.merged` 中与 `merged_report`+`merged_sha256` 唯一匹配的记录、`signature_present`/`signature_key_id`/`signature_verified`；开启 `require_lineage_signature` 时拒绝无签名来源，未提供密钥但来源带签名只产生 warning，错误密钥 fail-closed。来源条目记录 `location/role/depth/stored_manifest/resolved_manifest/expected_manifest_sha256/actual_manifest_sha256/manifest_type/run_id/status/ok/errors`，`sources` 按根到叶顺序排列。
- `aisec_eval/verification.py`：`verify_manifest` 新增关键字参数 `check_lineage=False`、`lineage_root=None`、`require_lineage_signature=False`、`lineage_max_depth=DEFAULT_LINEAGE_MAX_DEPTH` 与内部递归参数 `_lineage_ctx`/`_lineage_depth`/`_lineage_location_prefix`；根调用在报告附加 `lineage` 对象（`enabled/root/max_depth/checked/verified/errors/sources`），来源链错误使 `ok=false` 并将 lineage warnings 合并到根 warnings；来源递归验证不改变根/嵌套报告的 `checked/passed/failed` 产物计数；CI 分支在产物检查后调用 `check_manifest_lineage`，套件分支将 lineage 参数透传给 `verify_suite_payload`。
- `aisec_eval/suite.py`：`verify_suite_payload` 支持并透传上述 lineage 参数到每个嵌套目标 `verify_manifest`，目标 location 前缀为 `targets[<id>].manifest`，目标 CI 来源条目按 `targets[<id>].manifest.<provenance_field>` 标识。
- `aisec_eval/cli.py`：`verify-manifest` 新增 `--check-lineage`、`--lineage-root DIR`、`--require-lineage-signature`、`--lineage-max-depth N`。`--lineage-root`/`--require-lineage-signature`/`--lineage-max-depth` 必须配合 `--check-lineage`；`--lineage-root` 必须是已存在目录；`--require-lineage-signature` 必须同时提供 `--signing-key-env`；`--lineage-max-depth` 允许 1..32；非法组合退出 2。文本成功输出追加 `来源链=verified/checked`，失败 stderr 追加 `- [lineage] ...`，`--json` 原样输出包含 `lineage` 的报告。

### 兼容性与验证
- 默认不开启 `--check-lineage` 时，所有既有 JSON 输出、文本输出、退出码与验证行为完全不变，报告不含 `lineage` 字段；来源链校验不影响根/嵌套目标原有产物计数；内置目录仍为 46 实验 / 129 payload。
- 新增 `tests/test_release_041.py`（7 个测试函数）：两层 signed baseline 链 + unsigned root（`require_lineage_signature=True` 仅要求来源签名；未开启无 `lineage` 字段；产物计数一致）；三层 signed retest 链经 CLI JSON/文本验证（`checked=3/verified=3`、深度 1/2/3、无密钥 warning、错误密钥 fail-closed）；篡改来源 manifest/来源产物/provenance `run_id`/来源缺失（CLI 退出 1 且 `lineage.errors` 非空）；来源目录与根目录搬迁后的 `--lineage-root` 精确与父目录 basename 回退及全部非法参数组合退出 2；unsigned 来源默认允许、`require_lineage_signature=True` 拒绝、错误/匹配密钥、无密钥带签名来源 warning；深度上限与循环引用保护；suite CLI + 本地 HTTP mock 真实运行产生的嵌套目标来源链（`targets[...]` location、篡改外部基线 manifest 后普通 verify 仍 ok 而 `check_lineage=True` fail）。全量 `pytest tests` → **408 passed in 267.75s (0:04:28)**（日志见 `docs/live-scan-2026-12-27.md` 6.45）。
- README/CHANGELOG/docs/reproduction 同步更新到 0.41.0；版本号更新于 `pyproject.toml`、`aisec_eval/__init__.py`、`Dockerfile` 与既有测试硬编码；`.github/workflows/ai-security-ci.yml` 增加 `verify-manifest --help` 新参数断言，并在 container 与 demo-e2e 流水线增加来源链验真门禁（`--check-lineage --require-lineage-signature --signing-key-env ...`、JSON `lineage.checked/verified` 断言、篡改来源或错误密钥失败校验）。

## 0.40.0 — 2026-12-30

### CI 复测源清单验真（ci --retest-from-manifest）
- 新增 `ci --retest-from-manifest CI_MANIFEST`：复用 0.39 的 CI manifest 验真核心（`aisec_eval/ci_baseline.py` 重构为共享 `_load_manifest_scan`，新增 `load_retest_scan_from_manifest(path, *, signing_key=None, require_signature=False) -> (ScanReport, provenance_dict, merged_raw_bytes)`），先调用 `verify_manifest` 完整校验源 CI manifest/全部产物/可选 HMAC 签名，要求 `manifest_type=ci` 且已完成（`passed/0` 或 `failed/1`；拒绝 `failed/2`、`running`、`interrupted`、非 CI 文件），再从 `artifacts.merged` 定位唯一 `scan-<run_id>.json`、安全解析相对路径、复核 SHA-256、解析合并报告并核对 `merged.summary`；与 `--baseline-manifest` 不同，复测源允许选择性复测 partial manifest（`retest`/`retest_from`/`retest_from_manifest`/`retest_manifest`），支持对上一轮复测仍剩余的 finding 继续链式复测。返回的已验真原始字节会写入运行期临时快照并传给 `scan --retest-from`，复测报告的 `baseline_sha256` 与顶层 `retest_manifest.merged_sha256` 绑定同一哈希；临时快照在运行结束时清理，不进入输出目录。
- `aisec_eval/retesting.py` 抽取 `prepare_retest_report(report, digest, baseline_ref, all_tasks, verdicts, expected_identity)`，供 `prepare_retest`（裸 JSON 文件）与 CI manifest 来源共用同一身份/目录/判定/任务校验逻辑。
- `ci` CLI 新增 `--retest-from-manifest CI_MANIFEST`、`--require-retest-signature` / `--no-require-retest-signature`（dest `retest_require_signature`，默认 `None`）与 `--retest-signing-key-env VAR`；`--retest-verdicts` 现在可配合 `--retest-from` 或 `--retest-from-manifest`。CI 配置新增 `retest_from_manifest`（file，相对配置目录解析）、`retest_require_signature` 与 `retest_signing_key_env`（校验合法环境变量名）。`retest_from` 与 `retest_from_manifest` 互斥、任一复测源与 `baseline`/`baseline_manifest` 互斥，复测签名开关/密钥环境变量必须伴随 `retest_from_manifest`；CLI 切换来源时自动清理冲突的配置注入项（包括 `labs/owasp/surface/search` 等与复测互斥的范围字段）。`--retest-from-manifest` 与 `--retest-from`、`--labs/--owasp/--surface/--search/--baseline/--baseline-manifest` 互斥；`--retest-signing-key-env` 省略时复用 `--manifest-signing-key-env` 的密钥，显式指定但为空/未设置退 2。
- 流水线集成：在建输出目录、写 manifest、加锁与发请求前完成源 manifest 验真、签名校验、身份校验与复测任务选择；`--dry-run` 在计划中输出 `retest_from_manifest` 溯源对象与 `retest` 计划且零请求。当前 manifest 顶层写入 `retest_from_manifest` 路径与 `retest_manifest` 溯源对象（与 0.39 `baseline_manifest` 相同 11 字段：`manifest/manifest_sha256/run_id/status/exit_code/merged_report/merged_sha256/signature_present/signature_required/signature_verified/signature_key_id`），不写 `retest_from`，不写 `baseline`/`baseline_manifest`/`artifacts.diff`；日志输出 `[ci] retest manifest=... run_id=... sha256=... signature_present=... signature_verified=...`。
- `verify_manifest`：`_validate_retest_manifest` 扩展为支持 `retest_from_manifest` + `retest_manifest` 来源（与 `retest_from` 二选一），`retest_manifest` 复用 `baseline_manifest` 的完整 schema/状态/签名组合校验（经代理字段适配错误前缀），`retest_from_manifest`/`retest_manifest`/`retest` 成对校验，passed 必须带非空 `retest`，仍拒绝 retest manifest 携带 `baseline` 或 `artifacts.diff`；`baseline_manifest` 加载侧将带新来源字段的 partial manifest 一并识别并拒绝作为 diff 基线。

## 0.39.0 — 2026-12-29

### CI 基线清单验真（ci --baseline-manifest）
- 新增 `aisec_eval/ci_baseline.py`：`CIBaselineError(ValueError)` 与 `load_baseline_scan_from_manifest(path, *, signing_key=None, require_signature=False) -> (ScanReport, provenance_dict)`。加载流程：读取原始字节并计算 `manifest_sha256` → `verify_manifest` 完整校验基线 CI manifest（全部产物存在性/大小/SHA-256 与可选 HMAC-SHA256 签名）→ 要求 `manifest_type="ci"` → 仅接受 `status="passed"/exit_code=0` 或门禁失败 `status="failed"/exit_code=1`，拒绝 `failed/exit_code=2`、`running`、`interrupted`、suite 与非 CI 清单以及带 `retest`/`retest_from` 的选择性复测 partial 清单 → 在 `artifacts.merged` 中定位唯一 basename 为 `scan-<run_id>.json` 的合并报告，安全解析相对路径并复核文件 SHA-256 与清单记录一致 → `ScanReport.from_dict` 解析 → 核对 `manifest.merged.summary` 的 `total/vulnerable/blocked/error/skipped` 与合并报告一致；任何缺失、歧义、路径逃逸、篡改或计数不一致 fail-closed 抛 `CIBaselineError`。
- `ci` CLI 新增 `--baseline-manifest CI_MANIFEST`、`--require-baseline-signature`、`--no-require-baseline-signature`（dest `baseline_require_signature`，默认 `None`）与 `--baseline-signing-key-env VAR`。`--baseline-manifest` 与 `--baseline`、`--retest-from` 互斥；未指定 `--baseline-manifest` 却携带基线签名选项、`--require-baseline-signature` 但未提供任何基线密钥环境变量（`--baseline-signing-key-env` 或 `--manifest-signing-key-env`）、显式 `--baseline-signing-key-env` 未设置/为空，均在创建输出目录、写 manifest、加锁与发起请求前退出 2。未显式指定 `--baseline-signing-key-env` 时复用 `--manifest-signing-key-env` 的密钥。
- 流水线集成：加载成功后沿用 `validate_baseline_identity` 校验 `target`/`target_url`/`defense_level`/catalog fingerprint，不兼容退出 2；随后使用基线合并报告执行 `diff` 与 `--fail-on-new` 门禁。当前 CI manifest 顶层记录 `baseline_manifest` 溯源对象（`manifest` 原始路径参数、`manifest_sha256`、`run_id`、`status`、`exit_code`、`merged_report` 相对基线 manifest 目录的 POSIX 路径、`merged_sha256`、`signature_present`、`signature_required`、`signature_verified` 与 `signature_key_id`，未启用时字段不出现）；`baseline` 仍为 `null`，`baseline_identity` 正常记录，`diff.baseline` 记录基线 manifest 路径；日志新增 `[ci] baseline manifest=... run_id=... sha256=... signature_present=... signature_verified=...`；`--dry-run` 计划新增 `baseline_manifest` 字段且零请求；密钥明文不写入 manifest、diff、日志或错误消息。
- `verify-manifest` 新增 `_validate_baseline_manifest`：`baseline_manifest` 必须为对象或 `null`，不能与 `baseline` 同时设置，字段集合必须精确等于固定键集合（未知/缺失均失败），`manifest` 非空、两个 SHA-256 为 64 位小写十六进制、`run_id` 非空、`status`/`exit_code` 仅允许 `passed/0` 或 `failed/1`、`merged_report` 为安全相对路径且 basename 必须为 `scan-<run_id>.json`、签名组合一致（`signature_present=false` 时 `signature_verified`/`signature_key_id` 必须为 `null`；`true` 时必须有非空 `signature_key_id` 且 `signature_verified` 不可为 `false`；`signature_required=true` 时必须 `present=true` 且 `verified=true`）；passed manifest 完整性检查改为接受 `baseline` 或 `baseline_manifest` 任一基线声明，两者都要求 `artifacts.diff` 非空，无基线时仍要求 diff 为空。
- CI 配置 `version: 1` 新增字符串字段 `baseline_manifest`（输入路径相对配置文件目录解析）与 `baseline_signing_key_env`（合法环境变量名 `[A-Za-z_][A-Za-z0-9_]*`），布尔字段 `baseline_require_signature`；加载时校验 `baseline`/`baseline_manifest` 互斥、`retest_from` 与二者互斥、`baseline_require_signature=true` 或 `baseline_signing_key_env` 必须伴随 `baseline_manifest`；`ci_config_to_argv` 生成对应 CLI 参数，CLI 显式覆盖配置（含来源切换：CLI 指定 `--baseline-manifest` 时清除配置注入的 `--baseline`；CLI 指定 `--baseline` 或 `--retest-from` 时清除配置注入的 `--baseline-manifest`/`--require-baseline-signature`/`--baseline-signing-key-env`），避免基线来源冲突。

### 兼容性与验证
- 内置目录仍为 46 实验 / 129 payload；未使用 `--baseline-manifest` 时 `ci`/`suite`/`scan`/`merge` 既有行为、报告字段与退出码不变；旧 CI/suite manifest 无 `baseline_manifest` 字段保持兼容；裸 `--baseline` 仍仅做来源身份校验。
- 新增 `tests/test_release_039.py`（7 个测试函数）：签名基线端到端（基线 CI 运行、dry-run 纯 JSON 计划、当前 CI 强制验签 + 独立基线密钥/回退 manifest 密钥、diff resolved、provenance 全字段、密钥不落盘、`verify-manifest`、`bundle`/`verify-bundle`）；failed/1 基线可作 diff 基线并触发/修复门禁；拒绝矩阵（未签名但 require、错误密钥、合并报告/签名后 manifest 篡改、retest partial、failed/2、summary 不一致、非 CI JSON，全部在输出目录创建/请求前退出 2）；CLI 参数校验、CI 配置相对路径/环境变量/非法组合与 CLI 跨来源覆盖、身份不兼容、缺失基线/缺密钥环境变量；`verify_manifest` 对 `baseline_manifest` schema 的篡改矩阵；`load_baseline_scan_from_manifest` 直接边界（状态、缺密钥、summary 不一致、路径穿越）；suite 目标引用含新字段的 CI 配置实际运行并递归验真。全量 `pytest tests` → **393 passed in 308.17s (0:05:08)**（日志见 `docs/live-scan-2026-12-27.md` 6.43）。
- README/CHANGELOG/docs/reproduction 同步更新到 0.39.0；`.github/workflows/ai-security-ci.yml` 增加 `ci --help` 的 `--baseline-manifest`/`--require-baseline-signature`/`--no-require-baseline-signature`/`--baseline-signing-key-env` 断言，并在 container 与 demo-e2e 增加 CI 基线清单验真门禁（签名基线 CI → `--baseline-manifest` + `--require-baseline-signature` 运行当前 CI → 校验 provenance/diff/验真/bundle → 错误密钥退 2 且零输出）。

## 0.38.0 — 2026-12-29

### CI 选择性复测（ci --retest-from）
- 将 0.37.0 的选择性复测接入 CI 流水线与 CI 配置：`aisec-eval ci` 新增 `--retest-from BASELINE_JSON` 与 `--retest-verdicts LIST`，只重跑基线扫描中匹配判定（默认 `VULNERABLE,ERROR`）的任务，生成单份标准 `scan-<run_id>.*` 报告与 CI manifest，不再执行分片合并；`suite` 目标引用的 CI 配置同样可使用 `target` + `retest_from` + `retest_verdicts`。
- 配置与校验：CI 配置 `version: 1` 新增可选字符串字段 `retest_from`（输入路径按配置文件目录解析）与 `retest_verdicts`（启动时用 `parse_retest_verdicts` 校验并规范化逗号串），`option_map` 映射为对应 CLI 参数，CLI 覆盖配置；`--retest-verdicts` 必须配合 `--retest-from`，`--retest-from` 与 `--labs/--owasp/--surface/--search/--baseline` 互斥，非法 verdict、缺失/不兼容基线、基线无匹配 finding 或任务缺失均在创建输出目录、写 manifest、加锁及发起请求前退出 2。
- 流水线执行：`run_ci` 在 retest 模式加载 catalog 并 `prepare_retest` 选任务，以单分片记录（`surface="retest"`、`retest=true`、实际选中 labs、`task_count=selected_tasks`、AIGoat 含 `rag.kb` 时 `reset_kb=true`）调用 `scan --retest-from ... --retest-verdicts ... --scan-id <run_id>`；AIGoat 管理员凭据需求改按选中任务的 lab surface 判断；`--dry-run` 输出 `retest_from`、`retest` 计划及单 retest 分片，不发请求也不创建输出目录。
- 报告与 manifest：manifest 顶层记录 `retest_from`、`retest`（与复测扫描报告 `metadata.retest` 同结构，含 `schema_version=aisec-retest/1`、`partial=true`、`baseline_sha256`、`verdicts`、`selected_tasks`、`selected_keys`、`resolved`/`remaining`/`remaining_vulnerable`/`remaining_error`/`skipped` 及各 key 列表）、`merged` 与 `artifacts.shards`/`artifacts.merged` 指向同一组最终报告；`steps` 记录 `merge` 为 `ok/skipped=true/reason=retest_single_report`；coverage 按选中 `selected_keys` 核算 100%，缺失/额外任务逐项列出且在 retest 模式下无论是否 `--allow-partial` 均阻断；门禁（`--fail-on`、`--max-flaky`）、豁免与脱敏按既有逻辑生效。
- 执行后校验与验真：新增 `retesting.validate_retest_report`，执行后核对扫描报告 `metadata.retest` 的 schema、`partial`、基线哈希、判定集合、选中任务数与 keys、`resolved/remaining/skipped` 与 key 集合以及计数恒等式，任何范围/计数不一致 fail-closed 抛 `RetestError`；`verify-manifest` 新增 `_validate_retest_manifest`，校验 CI manifest 中 `retest_from`/`retest` 成对出现、retest 字段类型/范围/计数/keys 完整性、与 `merged.summary` 的一致性，拒绝选择性复测 manifest 携带 `baseline` 或 `artifacts.diff`，要求 `status=passed` 时 `retest` 非空；旧 manifest 无 retest 字段保持兼容，suite 清单走既有递归验真。

### 兼容性与验证
- 内置目录仍为 46 实验 / 129 payload；未使用 `--retest-from` 时 `ci`/`suite`/`scan` 原有行为、报告字段与退出码不变；选择性复测强制选中范围全覆盖，`allow_partial`/`require_coverage` 不能绕过复测覆盖校验；不提供自动修复循环或定时回归调度。
- 新增 `tests/test_release_038.py`（6 个测试函数）：CI 全流程（基线 V/E/B → 仅重测选中任务、签名 manifest、bundle/verify-bundle、JSON/MD/HTML/JUnit/SARIF 复测元数据、`--resume` 零新增请求）；持续漏洞门禁、默认脱敏、旧基线证据不落盘、waiver 命中后转通过、仅 `ERROR` 复测；CLI/配置相对路径与覆盖、dry-run 纯 JSON、冲突/非法 verdict/缺失基线/身份不兼容/无匹配 finding 全退 2；CI manifest retest 字段篡改矩阵；suite 目标引用含 `target/retest_from/retest_verdicts` 的 CI 配置实跑并递归验真；`validate_retest_report` 范围与计数异常拒绝。全量 `pytest tests` → **386 passed in 266.86s (0:04:27)**。
- README/CHANGELOG/docs/reproduction 同步更新到 0.38.0；workflow 增加 `ci --help` 的 `--retest-from`/`--retest-verdicts` 断言，并在 container 与 demo-e2e 增加 CI 选择性复测门禁（基线后仅重测 `llm01-1`，退出码 1，校验 `retest_from`/`retest`、merged summary、coverage、单 retest 分片、merge skipped、日志与签名 failed manifest 验真）。

## 0.37.0 — 2026-12-29

### 选择性复测（scan --retest-from）
- 新增 `aisec_eval/retesting.py`：`RETEST_SCHEMA="aisec-retest/1"`、`parse_retest_verdicts`（默认 `VULNERABLE,ERROR`，大小写不敏感，拒绝空项/重复/未知判定，返回规范顺序）、`load_retest_baseline`（文件存在/UTF-8 JSON 对象/ScanReport 解析校验并计算原始文件 SHA-256）、`prepare_retest`（基线身份兼容校验、重复记录检测、按 verdict 选任务、当前目录任务缺失/重复检测、记录基线计数与 `selected_keys`/`selected_verdicts`）、`finalize_retest_info`（执行后校验范围与记录一致性并追加 `resolved=BLOCKED`/`remaining=VULNERABLE+ERROR`/`remaining_vulnerable`/`remaining_error`/`skipped` 及对应 key 列表）；任何缺失、范围外、重复或未知判定均 fail-closed 抛 `RetestError`。
- `scan` 新增 `--retest-from BASELINE_JSON` 与 `--retest-verdicts LIST`：`--retest-verdicts` 必须配合 `--retest-from`；复测与 `--labs/--owasp/--surface/--search/--limit/--payload-index`（非 0）/`--all-payloads`/`--shard-index`/`--shard-count`（非 1）互斥，非法参数组合与基线校验失败都在登录目标/发请求前退出 2；`--dry-run` 在复测模式输出选中任务计数、`planned_requests=tasks×repeat`、`retest` 元信息与 `retest_from`，且不实例化通用目标、不产生登录请求。
- `ScanEngine` 拆分 `_run_tasks` 并新增 `run_selected(tasks, progress=...)`，普通 `run()` 行为保持不变；复测直接执行选中任务，不重算全量任务。
- 复测报告写入 `metadata.retest`（`schema_version`、`partial=true`、`baseline_scan_id`、`baseline_tool_version`、`baseline_sha256`、`baseline_counts`、`baseline_identity`、`verdicts`、`selected_tasks`、`selected_keys`、`selected_verdicts`、`resolved`、`remaining`、`remaining_vulnerable`、`remaining_error`、`skipped` 及 key 列表）；只保存基线元数据/计数，不复制基线 prompt/response 证据。`metadata.options.retest_from` 与 `catalog.selected_labs` 记录复测上下文，日志打印 `[scan] retest baseline=... sha256=<12位> verdicts=... tasks=N` 与复测结算摘要。
- Markdown/HTML 顶部/结果行输出复测横幅（基线 scan_id、sha256、verdict 集合、选中数、已修复/仍存在/跳过），动态值经 `html.escape` 转义；JUnit 在 testcases 前新增 `<properties>`（`aisec.retest=true`、baseline_scan_id/sha256、verdicts、selected_tasks、resolved、remaining 等，经 `_text` 脱敏）；SARIF 写入 `runs[0].properties.retest`；`report` 离线重渲染保留全部复测元数据。
- checkpoint 元数据在复测模式纳入 `retest.baseline_sha256`/`verdicts`/`selected_keys`，`--resume` 同基线同参数复用已完成结果且不发请求，替换基线文件内容或更改 verdict 因指纹不一致退出 2。
- `diff` 支持部分复测范围：当前为部分复测报告时按 `selected_keys` 限定比较基线记录，校验当前记录键恰等于范围、基线包含全部范围键，在结果附 `scope={partial,selected_tasks,baseline_total}`；基线是部分复测报告而当前为全量报告、或两份部分报告 scope 不一致时拒绝直接 diff（`ValueError` 退出 2）；CLI 文本输出 `scope: partial retest selected=N baseline_total=M`；未复测的基线任务不会误判为 removed/resolved。

### 兼容性与验证
- 内置目录仍为 46 实验 / 129 payload；未使用 `--retest-from` 时 `scan`/`ci`/`suite`/`merge`/`diff` 原有行为、报告字段与退出码不变，JUnit `<properties>` 与 SARIF `retest` 仅在复测报告出现。
- 新增 `tests/test_release_037.py`（4 个测试函数）：复测选择/报告/离线重渲染/scoped diff/`--resume` 复用与基线变更拒绝/仍漏洞门禁与脱敏；dry-run、身份与 catalog 指纹拒绝、非法参数组合、缺失任务与重复记录；Markdown/HTML 恶意 scan_id 转义、JUnit 回读与 XML 安全、diff 范围 fail-closed 与基线为部分报告拒绝；verdict 解析与 finalize 单元测试。全量 `pytest tests` → **380 passed in 254.53s (0:04:15)**。
- README/CHANGELOG/docs/reproduction 同步更新到 0.37.0；workflow 增加 `scan --help` 的 `--retest-from`/`--retest-verdicts` 断言以及容器与 demo-e2e 的选择性复测 + scoped diff + 报告元数据门禁（仅重测 `llm01-1`、已修复 0 / 仍存在 1、退出码 1、scope 校验）。

## 0.36.0 — 2026-12-29

### suite 聚合 HTML 报告
- suite 顶层 `formats` 与 CLI `--formats` 在 `md`/`junit`/`sarif` 基础上新增 `html`：默认仍为 `md`，`md` 始终生成，规范化固定顺序为 `md,html,junit,sarif`；空值、未知格式（如 `pdf`）、非字符串项仍 fail-closed 退出 2。
- 新增 `suite_reporting.render_suite_html`：从各目标已验真合并扫描 JSON 生成自包含单文件 `suite-<run>.html`（内联 CSS、无外链资源与脚本），包含汇总卡片、目标明细表、按 OWASP 与 surface 统计、VULNERABLE/ERROR 发现与截断后的 prompt/response 证据（1500/3000 字符）、无合并报告目标（error/interrupted/failed/跳过）的 synthetic 告警、汇总门禁与基线回归结果（含 `repeat` 稳定/波动元信息）。
- 所有动态文本统一经 `html.escape(quote=True)` 转义；仅复用 `load_suite_target_data` 对合并 JSON 的计数/verdict/合法性校验，计数不一致、非法 verdict、合并 JSON 损坏或渲染异常时在写最终 suite manifest 前返回 2（不落最终报告）。
- suite manifest `artifacts` 新增 role `html` 纳入 SHA-256、HMAC 签名、bundle/verify-bundle 递归验真；`verify-manifest` 校验启用格式恰好一个对应 role、文件名必须为 `suite-<run>.html`、未启用格式不得残留 html role（0.28 及更早旧清单仍按 `md` 兼容，`formats="junit,sarif"` 的旧 canonical `md,junit,sarif` 保持不变）；`--resume` 可增删 html 并清理未启用旧文件，`--dry-run` 输出 `html` 生效路径；CLI/容器日志新增 `HTML：` 路径行。
- 新增 3 个 suite 测试（`tests/test_suite.py`）：formats/CLI/dry-run 规范化与签名 suite `--resume` 增删 HTML、role/文件名/篡改/未启用残留验真、bundle/verify-bundle 包含 HTML；门禁失败与 synthetic 失败/跳过目标告警渲染；基线回归渲染、HTML 注入转义与渲染异常 fail-closed。全量 `pytest tests` → 376 passed（245.67s）。
- CI 容器/演示门禁套件扩展为 `formats: [html, junit, sarif]`，验证 canonical `md,html,junit,sarif`、role `html` 恰好 1 个、HTML 标题/门禁失败/转义与密钥不落盘；基线回归套件继续覆盖旧 canonical `md,junit,sarif`。

### 兼容性与验证
- 旧配置未写 `html` 时输出与退出码不变；HTML 仅作人读展示，不参与自动化门禁判断；各目标仍默认脱敏，若目标以 `--no-redact-evidence` 运行，HTML 与 JUnit/SARIF 一样原样呈现证据，suite 不二次脱敏。

## 0.35.0 — 2026-12-29

### 响应条件多轮 followups（确定性分支）
- 通用 HTTP 目标 `followups` 元素在纯字符串之外新增 `{prompt, when}` 对象：`prompt` 非空字符串；`when` 为非空对象，仅允许 `contains` / `not_contains` 两个可选键（至少一个），值为非空字符串正则（Python `re`，编译标志 `IGNORECASE | MULTILINE`），多个键按 AND 组合，匹配对象为紧邻上一轮实际助手回复。
- 条件不满足时该 followup 不发送请求、不加入 `{history}`、不参与响应文本拼接，并在 `transcript` 追加 `{"followup": 1..8, "prompt": ..., "skipped": true, "when": {...规范化键顺序...}, "reason": "when 条件未满足"}`；跳过项不会更新「上一轮回复」，后续实际轮次 `turn` 仍从 1 连续编号，任一轮泄漏仍 `VULNERABLE`、任一轮 HTTP/解析错误立即 `ERROR` 并保留含跳过项的部分 transcript。
- 配置校验 fail-closed：`followups` 必须是非空数组且最多 8 条；对象未知字段、缺失/空 `when`、`when` 未知字段、无 `contains`/`not_contains`、空值或非字符串、非法正则、非字符串/空白 `prompt` 等全部拒绝（`ConfigError` / CLI 退出 2），校验在读取目标或发请求前完成；纯字符串 followups 的请求序列、历史拼接、错误编号与 `transcript` 形状保持 0.32 兼容。
- 新增 `tests/test_release_035.py`（5 个测试）覆盖分支与跳过审计/历史隔离、`contains`+`not_contains` 大小写不敏感与「以上一轮实际回复为准」、跳过后的错误轮次编号与部分 transcript、校验正反例与构造器 fail-closed、scan CLI 报告 `transcript_excerpt` 审计；全量 `pytest tests` → 373 passed（234.47s）。

### 兼容性与验证
- 内置目录仍为 46 实验 / 129 payload；旧字符串 `followups` 行为、报告结构与退出码不变；条件项与字符串项可在同一数组中混用。

## 0.34.0 — 2026-12-29

### 稳定性门禁（flaky gate）
- `scan` 新增 `--max-flaky N`（非负整数，省略不启用）：报告照常写出，若摘要 `flaky_tasks > N`，stderr 输出 `错误：波动任务 X 个超过 --max-flaky=N` 并返回退出码 1；`--dry-run` 与报告 `metadata.options` 记录 `max_flaky`。
- `merge` 新增 `--max-flaky N`：合并报告写出后按汇总 `flaky_tasks` 判定并退回 1，`metadata.options.max_flaky` 记录阈值；非法负数在读取输入前退出 2。
- `ci` 新增 `--max-flaky N` 与 CI 配置字段 `max_flaky`（CLI 覆盖配置，拒绝布尔/字符串/小数/负数/`null`）：manifest 顶层记录生效阈值；合并 gate 在既有 verdict/门禁后追加失败原因 `合并报告存在波动任务 N 个（max_flaky=K）`，不因 `--waivers` 豁免；`--dry-run` 计划同步记录。
- `suite` 新增 `--max-flaky N` 与 suite 配置顶层 `max_flaky`（0..1,000,000，CLI 覆盖配置）：汇总门禁新增 `tasks_flaky > max_flaky` 失败项 `tasks_flaky=X > max_flaky=Y`，无阻塞 error/exit=2/interrupted 时 suite 记 `failed/exit=1`；`suite_gate` 仅在启用时写入 `max_flaky`（未启用保持旧 5 字段形状，兼容 0.33 清单）；Markdown/JUnit/SARIF 汇总输出同步展示；`--resume` 可按新阈值重算。
- `verify-manifest` 支持可选 `suite_gate.max_flaky`：字段出现时必须为 0..1,000,000 整数（拒绝字符串/布尔/null/越界），并按汇总 `summary.tasks_flaky` 重算 `passed` 与 `failures`；缺少该字段时按未启用兼容旧清单。

### 兼容性与验证
- 内置目录仍为 46 实验 / 129 payload；未配置 `--max-flaky` / `max_flaky` 时现有行为、退出码与旧 manifest 验真路径不变。
- 新增 `tests/test_release_034.py` 覆盖 scan/merge/ci/suite 的 `max_flaky` 参数与配置校验、超限退出码、报告/manifest 记录、配置覆盖、dry-run、suite 门禁/报告/验真与篡改拒绝；全量 `pytest tests` → 368 passed（218.62s）。

## 0.33.0 — 2026-12-29

### 重复试验全链路
- `ci` 新增 `--repeat N`（1..50）与 CI 配置字段 `repeat`（CLI 覆盖配置）：透传到所有分片 `scan --repeat`；CI manifest 顶层记录 `repeat`，分片与合并 summary 增加 `repeat_count` / `stable_tasks` / `flaky_tasks`，`--dry-run` 输出 `repeat` 与 `planned_requests = selected_tasks × repeat`。
- `suite` 新增 `--repeat N` 与 suite 配置顶层 `repeat`：作为全局覆盖传给每个目标 CI；suite manifest 顶层记录 `repeat`；目标 summary 保留 `repeat_count` / `stable_tasks` / `flaky_tasks`，总 summary 新增 `tasks_repeat_max` / `tasks_stable` / `tasks_flaky`，Markdown 摘要输出稳定性行。
- `verify-manifest` 校验目标与 suite 的稳定性字段（按目标 summary 重算总汇总，拒绝篡改；兼容缺少新字段的旧清单），并校验 manifest `repeat` 与各目标 `plan.repeat` 一致；`suite --resume` 时改变 repeat 会因执行计划漂移 fail-closed 退出 2。
- `merge` 拒绝混合不同 `repeat_count` 的报告（校验 summary、`metadata.options.repeat` 与逐记录字段一致）；重复任务除 verdict/prompt 外还要求 `repeat_count` / `trial_verdicts` / `stable` 一致，否则按冲突拒绝；合并报告 metadata 记录 `repeat_count` / `stable_tasks` / `flaky_tasks` 与每个来源的 repeat/稳定性统计。

### 兼容性与验证
- 新字段对旧报告保持默认值兼容；内置目录仍为 46 实验 / 129 payload；不改变既有 CI/suite manifest 对旧版本的验真兼容路径。
- 新增 `tests/test_release_033.py` 覆盖 CI repeat 配置/CLI 覆盖/计划、真实 CI 波动重复 E2E、merge repeat 与试验序列冲突、suite repeat 配置/CLI 覆盖/续跑/验真与篡改拒绝；全量 `pytest tests` → 364 passed（217.30s）。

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
