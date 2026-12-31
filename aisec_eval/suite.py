"""Multi-target CI suite orchestration for production security gates.

A *suite* is a strictly validated YAML file referencing one standard CI config
per target.  ``suite`` pre-validates every target with ``ci --dry-run`` before
any request or output is created, runs each target into an isolated
``suite-<run>/targets/<id>/`` directory, verifies each target manifest after it
finishes, and writes a signed-capable aggregate manifest plus a Markdown
summary.  The aggregate manifest chains every target manifest by relative path,
size and SHA-256, so the existing ``verify-manifest`` / ``bundle`` /
``verify-bundle`` tooling can verify and ship the whole suite intact.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import yaml

from .atomic import atomic_write_bytes, atomic_write_text
from .ci_config import CIConfigError, SECRET_KEY_FRAGMENTS, load_ci_config
from .key_policy import (
    KeyRevocationError,
    bind_key_revocation_policy,
    key_revocation_policy,
    load_key_revocation_file,
    validate_key_revocation_policy,
)
from .keys import KeyMaterialError, validate_signing_key_material
from .locking import RunLock, RunLockError
from .models import MAX_REPEAT, local_now
from .suite_baseline import (
    DEFAULT_FAIL_ON_NEW,
    evaluate_suite_baseline,
    load_baseline_snapshot_from_manifest,
    snapshot_to_text,
    validate_fail_on_new,
    validate_snapshot_payload,
    validate_suite_baseline_manifest_object,
)
from .suite_reporting import render_suite_html, render_suite_junit, render_suite_sarif
from .verification import (
    MANIFEST_SCHEMA_VERSION,
    ManifestPinError,
    _sha256_file,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    sign_manifest,
    verify_manifest,
)

SUITE_CONFIG_VERSION = 1
MAX_SUITE_TARGETS = 32
MAX_SUITE_PARALLEL = MAX_SUITE_TARGETS
MAX_SUITE_TARGET_TIMEOUT = 86400
MAX_SUITE_TIMEOUT = 86400
MAX_SUITE_GATE_VALUE = 1_000_000
SUITE_TARGET_TIMEOUT_EXIT = 124
SUITE_TERMINATE_GRACE_SECONDS = 5.0
SUITE_KILL_GRACE_SECONDS = 1.0
SUITE_MANIFEST_TYPE = "suite"
SUITE_FORMATS = ("md", "html", "junit", "sarif")
DEFAULT_SUITE_FORMATS = "md"
DEFAULT_SUITE_OUTPUT_DIR = Path("reports")

SUITE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SUITE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUITE_RESUME_ACTIONS = ("reuse", "rerun")
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
}

SUITE_TARGET_STATUSES = (
    "pending", "running", "passed", "failed", "interrupted", "skipped", "error",
)
_FINAL_TARGET_STATUSES = ("passed", "failed", "interrupted", "error", "skipped")
_SUITE_TOP_KEYS = {
    "version", "run_id", "output_dir", "fail_fast", "formats", "max_parallel",
    "target_timeout_sec", "suite_timeout_sec", "baseline", "fail_on_new",
    "baseline_require_signature", "baseline_manifest_sha256",
    "baseline_manifest_key_id", "repeat",
    "max_vulnerable", "min_pass_rate", "max_allowed_failures", "max_flaky", "targets",
}
_SUITE_TARGET_KEYS = {"id", "config", "allow_failure"}
_SUITE_GATE_THRESHOLD_KEYS = (
    "max_vulnerable", "min_pass_rate", "max_allowed_failures", "max_flaky",
)
_SUITE_GATE_REQUIRED_KEYS = {
    "max_vulnerable", "min_pass_rate", "max_allowed_failures", "passed", "failures",
}
_SUITE_GATE_MANIFEST_KEYS = _SUITE_GATE_REQUIRED_KEYS | {"max_flaky"}
_SUITE_SUMMARY_KEYS = (
    "targets_total", "targets_pending", "targets_running", "targets_passed",
    "targets_failed", "targets_interrupted", "targets_skipped", "targets_error",
    "targets_allow_failure", "targets_allowed_failures",
    "tasks_total", "tasks_vulnerable", "tasks_blocked", "tasks_error",
    "tasks_skipped", "pass_rate_percent",
)
_TARGET_SUMMARY_TASK_KEYS = ("total", "vulnerable", "blocked", "error", "skipped")


class SuiteConfigError(ValueError):
    """Raised when a suite configuration file is invalid or unsafe."""


def _normalize_keys(data: Any, *, where: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise SuiteConfigError(f"{where} 必须是对象")
    out: dict[str, Any] = {}
    for raw_key, value in data.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise SuiteConfigError(f"{where} 的键必须是非空字符串")
        key = raw_key.strip().lower().replace("-", "_")
        lowered = key.lower()
        if any(fragment in lowered for fragment in SECRET_KEY_FRAGMENTS):
            raise SuiteConfigError(f"{where} 不允许包含敏感字段：{raw_key!r}（请用环境变量）")
        if key in out:
            raise SuiteConfigError(f"{where} 含重复字段：{raw_key!r}")
        out[key] = value
    return out


def _validate_run_id(value: str, *, where: str = "run_id") -> str:
    if (
        not isinstance(value, str)
        or not SUITE_RUN_ID_RE.match(value)
        or value.endswith(".")
        or ".." in value
    ):
        raise SuiteConfigError(
            f"{where} 非法：{value!r}（仅允许字母/数字/._-，1-64 字符，不能以 . 结尾）"
        )
    return value


def _validate_max_parallel(value: Any, *, where: str = "max_parallel") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(f"{where} 必须是 1..{MAX_SUITE_PARALLEL} 的整数")
    if value < 1 or value > MAX_SUITE_PARALLEL:
        raise SuiteConfigError(
            f"{where} 必须在 1..{MAX_SUITE_PARALLEL} 之间，实际 {value}"
        )
    return value


def _validate_target_timeout(value: Any, *, where: str = "target_timeout_sec") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..{MAX_SUITE_TARGET_TIMEOUT} 的整数（秒；0 表示不限制）"
        )
    if value < 0 or value > MAX_SUITE_TARGET_TIMEOUT:
        raise SuiteConfigError(
            f"{where} 必须在 0..{MAX_SUITE_TARGET_TIMEOUT} 秒之间，实际 {value}"
        )
    return value


def _validate_suite_timeout(value: Any, *, where: str = "suite_timeout_sec") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..{MAX_SUITE_TIMEOUT} 的整数（秒；0 表示不限制）"
        )
    if value < 0 or value > MAX_SUITE_TIMEOUT:
        raise SuiteConfigError(
            f"{where} 必须在 0..{MAX_SUITE_TIMEOUT} 秒之间，实际 {value}"
        )
    return value


def _validate_max_vulnerable(value: Any, *, where: str = "max_vulnerable") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..{MAX_SUITE_GATE_VALUE} 的整数（null 或省略表示不启用）"
        )
    if value < 0 or value > MAX_SUITE_GATE_VALUE:
        raise SuiteConfigError(
            f"{where} 必须在 0..{MAX_SUITE_GATE_VALUE} 之间，实际 {value}"
        )
    return value


def _validate_min_pass_rate(value: Any, *, where: str = "min_pass_rate") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..100 的整数（null 或省略表示不启用）"
        )
    if value < 0 or value > 100:
        raise SuiteConfigError(f"{where} 必须在 0..100 之间，实际 {value}")
    return value


def _validate_repeat(value: Any, *, where: str = "repeat") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(f"{where} 必须是 1..{MAX_REPEAT} 的整数")
    if value < 1 or value > MAX_REPEAT:
        raise SuiteConfigError(
            f"{where} 必须在 1..{MAX_REPEAT} 之间，实际 {value}"
        )
    return value


def _validate_max_allowed_failures(
    value: Any, *, where: str = "max_allowed_failures"
) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..{MAX_SUITE_GATE_VALUE} 的整数（null 或省略表示不启用）"
        )
    if value < 0 or value > MAX_SUITE_GATE_VALUE:
        raise SuiteConfigError(
            f"{where} 必须在 0..{MAX_SUITE_GATE_VALUE} 之间，实际 {value}"
        )
    return value


def _validate_max_flaky(value: Any, *, where: str = "max_flaky") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SuiteConfigError(
            f"{where} 必须是 0..{MAX_SUITE_GATE_VALUE} 的整数（null 或省略表示不启用）"
        )
    if value < 0 or value > MAX_SUITE_GATE_VALUE:
        raise SuiteConfigError(
            f"{where} 必须在 0..{MAX_SUITE_GATE_VALUE} 之间，实际 {value}"
        )
    return value


def _validate_suite_formats(value: Any, *, where: str = "formats") -> str:
    if isinstance(value, str):
        items = [x.strip().lower() for x in value.split(",") if x.strip()]
    elif isinstance(value, list) and value and all(isinstance(x, str) and x.strip() for x in value):
        items = [x.strip().lower() for x in value]
    else:
        raise SuiteConfigError(
            f"{where} 必须是逗号分隔字符串或非空字符串数组（允许：md,html,junit,sarif）"
        )
    if not items:
        raise SuiteConfigError(
            f"{where} 不能为空（允许：md,html,junit,sarif；md 始终生成）"
        )
    invalid = sorted({x for x in items if x not in SUITE_FORMATS})
    if invalid:
        raise SuiteConfigError(
            f"{where} 含未知格式：{', '.join(invalid)}（允许：md,html,junit,sarif）"
        )
    selected = set(items)
    selected.add("md")
    return ",".join(fmt for fmt in SUITE_FORMATS if fmt in selected)


def _suite_stem(run_id: str) -> str:
    return run_id if run_id.startswith("suite-") else f"suite-{run_id}"


def _target_ci_stem(target_id: str) -> str:
    return target_id if target_id.startswith("ci-") else f"ci-{target_id}"


def _suite_report_paths(stem: str, suite_dir: Path, formats: str) -> dict[str, Path | None]:
    selected = set(formats.split(","))
    return {
        "md": suite_dir / f"{stem}.md",
        "html": suite_dir / f"{stem}.html" if "html" in selected else None,
        "junit": suite_dir / f"{stem}-junit.xml" if "junit" in selected else None,
        "sarif": suite_dir / f"{stem}.sarif" if "sarif" in selected else None,
    }


def load_suite_config(path: str | Path) -> dict[str, Any]:
    """Load and strictly validate a suite YAML configuration file."""
    config_path = Path(path)
    if not config_path.is_file():
        raise SuiteConfigError(f"suite 配置文件不存在：{config_path}")
    try:
        raw_text = config_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise SuiteConfigError(f"读取 suite 配置文件失败：{exc}") from exc
    try:
        loaded = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise SuiteConfigError(f"suite YAML 解析失败：{exc}") from exc
    top = _normalize_keys(loaded, where="suite 配置")
    if not top:
        raise SuiteConfigError("suite 配置不能为空")
    unknown = sorted(set(top) - _SUITE_TOP_KEYS)
    if unknown:
        raise SuiteConfigError(f"suite 配置含未知字段：{', '.join(unknown)}")
    version = top.get("version")
    if isinstance(version, bool) or version != SUITE_CONFIG_VERSION:
        raise SuiteConfigError(
            f"不支持的 suite 配置 version：{version!r}（仅支持 {SUITE_CONFIG_VERSION}）"
        )

    run_id: str | None = None
    if "run_id" in top and top["run_id"] is not None:
        raw_run_id = top["run_id"]
        if not isinstance(raw_run_id, str):
            raise SuiteConfigError("run_id 必须是字符串")
        run_id = _validate_run_id(raw_run_id.strip())
        if not run_id:
            raise SuiteConfigError("run_id 不能为空")

    output_dir: str | None = None
    if "output_dir" in top and top["output_dir"] is not None:
        raw_out = top["output_dir"]
        if not isinstance(raw_out, str) or not raw_out.strip():
            raise SuiteConfigError("output_dir 必须是非空字符串")
        output_dir = raw_out.strip()

    fail_fast = top.get("fail_fast", False)
    if not isinstance(fail_fast, bool):
        raise SuiteConfigError("fail_fast 必须是布尔值 true/false")

    max_parallel = _validate_max_parallel(top.get("max_parallel", 1))
    formats = (
        _validate_suite_formats(top["formats"])
        if "formats" in top
        else DEFAULT_SUITE_FORMATS
    )
    target_timeout_sec = _validate_target_timeout(top.get("target_timeout_sec", 0))
    suite_timeout_sec = _validate_suite_timeout(top.get("suite_timeout_sec", 0))
    max_vulnerable = _validate_max_vulnerable(top.get("max_vulnerable"))
    min_pass_rate = _validate_min_pass_rate(top.get("min_pass_rate"))
    max_allowed_failures = _validate_max_allowed_failures(top.get("max_allowed_failures"))
    max_flaky = _validate_max_flaky(top.get("max_flaky"))
    repeat: int | None = None
    if "repeat" in top and top["repeat"] is not None:
        repeat = _validate_repeat(top["repeat"])

    base_dir = config_path.resolve().parent
    baseline: str | None = None
    if "baseline" in top and top["baseline"] is not None:
        raw_baseline = top["baseline"]
        if not isinstance(raw_baseline, str) or not raw_baseline.strip():
            raise SuiteConfigError("baseline 必须是非空字符串")
        baseline_path = Path(raw_baseline.strip())
        if not baseline_path.is_absolute():
            baseline_path = base_dir / baseline_path
        baseline_path = baseline_path.resolve()
        if not baseline_path.is_file():
            raise SuiteConfigError(f"baseline 不存在：{baseline_path}")
        baseline = str(baseline_path)
    try:
        fail_on_new = validate_fail_on_new(top.get("fail_on_new", DEFAULT_FAIL_ON_NEW))
    except ValueError as exc:
        raise SuiteConfigError(str(exc)) from exc
    baseline_require_signature = top.get("baseline_require_signature", False)
    if not isinstance(baseline_require_signature, bool):
        raise SuiteConfigError("baseline_require_signature 必须是布尔值 true/false")
    if baseline_require_signature and not baseline:
        raise SuiteConfigError("baseline_require_signature 仅在启用 baseline 时允许")
    baseline_manifest_sha256: str | None = None
    if "baseline_manifest_sha256" in top and top["baseline_manifest_sha256"] is not None:
        raw_sha = top["baseline_manifest_sha256"]
        if not isinstance(raw_sha, str) or not raw_sha.strip():
            raise SuiteConfigError("baseline_manifest_sha256 必须是非空字符串")
        try:
            baseline_manifest_sha256 = normalize_expected_manifest_sha256(raw_sha)
        except ManifestPinError as exc:
            raise SuiteConfigError(f"baseline_manifest_sha256 无效：{exc}") from exc
    baseline_manifest_key_id: str | None = None
    if "baseline_manifest_key_id" in top and top["baseline_manifest_key_id"] is not None:
        raw_key_id = top["baseline_manifest_key_id"]
        if not isinstance(raw_key_id, str) or not raw_key_id.strip():
            raise SuiteConfigError("baseline_manifest_key_id 必须是非空字符串")
        try:
            baseline_manifest_key_id = normalize_expected_manifest_key_id(raw_key_id)
        except ManifestPinError as exc:
            raise SuiteConfigError(f"baseline_manifest_key_id 无效：{exc}") from exc
    if baseline_manifest_sha256 is not None and not baseline:
        raise SuiteConfigError("baseline_manifest_sha256 需要同时设置 baseline")
    if baseline_manifest_key_id is not None and not baseline:
        raise SuiteConfigError("baseline_manifest_key_id 需要同时设置 baseline")

    raw_targets = top.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise SuiteConfigError("targets 必须是非空列表")
    if len(raw_targets) > MAX_SUITE_TARGETS:
        raise SuiteConfigError(f"targets 最多允许 {MAX_SUITE_TARGETS} 个目标")
    targets: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, raw_target in enumerate(raw_targets):
        where = f"targets[{idx}]"
        entry = _normalize_keys(raw_target, where=where)
        unknown_entry = sorted(set(entry) - _SUITE_TARGET_KEYS)
        if unknown_entry:
            raise SuiteConfigError(f"{where} 含未知字段：{', '.join(unknown_entry)}")
        target_id = entry.get("id")
        if not isinstance(target_id, str) or not SUITE_ID_RE.match(target_id):
            raise SuiteConfigError(
                f"{where}.id 非法：{target_id!r}（仅允许小写字母/数字/连字符，1-32 字符，以字母或数字开头）"
            )
        if target_id in _WINDOWS_RESERVED:
            raise SuiteConfigError(f"{where}.id 使用了系统保留名：{target_id!r}")
        if target_id in seen_ids:
            raise SuiteConfigError(f"{where}.id 重复：{target_id!r}")
        seen_ids.add(target_id)
        allow_failure = entry.get("allow_failure", False)
        if not isinstance(allow_failure, bool):
            raise SuiteConfigError(f"{where}.allow_failure 必须是布尔值 true/false")
        raw_config = entry.get("config")
        if not isinstance(raw_config, str) or not raw_config.strip():
            raise SuiteConfigError(f"{where}.config 必须是非空字符串")
        target_config = Path(raw_config.strip())
        if not target_config.is_absolute():
            target_config = base_dir / target_config
        target_config = target_config.resolve()
        if not target_config.is_file():
            raise SuiteConfigError(f"{where}.config 不存在：{target_config}")
        try:
            ci_doc = load_ci_config(target_config)
        except CIConfigError as exc:
            raise SuiteConfigError(f"{where}.config 无效（{target_config}）：{exc}") from exc
        ci_values = ci_doc.get("values", ci_doc) if isinstance(ci_doc, dict) else {}
        if isinstance(ci_values, dict) and ci_values.get("dry_run") is True:
            raise SuiteConfigError(
                f"{where}.config 不允许 dry_run: true（suite 执行真实 CI 门禁）"
            )
        try:
            config_sha256 = hashlib.sha256(target_config.read_bytes()).hexdigest()
        except OSError as exc:
            raise SuiteConfigError(f"{where}.config 无法读取以计算指纹：{exc}") from exc
        targets.append({
            "id": target_id,
            "config": str(target_config),
            "config_abs": target_config,
            "config_sha256": config_sha256,
            "allow_failure": allow_failure,
        })

    return {
        "config_path": str(config_path.resolve()),
        "run_id": run_id,
        "output_dir": output_dir,
        "fail_fast": fail_fast,
        "formats": formats,
        "max_parallel": max_parallel,
        "target_timeout_sec": target_timeout_sec,
        "suite_timeout_sec": suite_timeout_sec,
        "baseline": baseline,
        "fail_on_new": fail_on_new,
        "baseline_require_signature": baseline_require_signature,
        "baseline_manifest_sha256": baseline_manifest_sha256,
        "baseline_manifest_key_id": baseline_manifest_key_id,
        "repeat": repeat,
        "max_vulnerable": max_vulnerable,
        "min_pass_rate": min_pass_rate,
        "max_allowed_failures": max_allowed_failures,
        "max_flaky": max_flaky,
        "targets": targets,
    }


def _invoke_ci(argv: list[str]) -> int:
    """Invoke the CI CLI in-process; isolated as a seam for tests."""
    from .cli import main as cli_main

    try:
        return int(cli_main(argv))
    except SystemExit as exc:  # internal argv error must not abort the suite
        return int(exc.code) if isinstance(exc.code, int) else 2


class _CiProcessHandle:
    """Isolated target CI subprocess used by parallel or target-timeout suite runs."""

    def __init__(self, argv: list[str]) -> None:
        self._out = tempfile.TemporaryFile(mode="w+b")
        self._err = tempfile.TemporaryFile(mode="w+b")
        try:
            self._proc = subprocess.Popen(
                [sys.executable, "-m", "aisec_eval.cli", *argv],
                stdin=subprocess.DEVNULL,
                stdout=self._out,
                stderr=self._err,
                env=_parallel_child_env(),
            )
        except Exception:
            self._close_files()
            raise

    def poll(self) -> int | None:
        return self._proc.poll()

    def wait(self, timeout: float | None = None) -> int:
        return self._proc.wait(timeout=timeout)

    def terminate(self) -> None:
        self._proc.terminate()

    def kill(self) -> None:
        self._proc.kill()

    def read_output(self) -> tuple[str, str]:
        outputs: list[str] = []
        for handle in (self._out, self._err):
            try:
                handle.flush()
            except (OSError, ValueError):
                pass
            handle.seek(0)
            outputs.append(handle.read().decode("utf-8", errors="replace"))
        return outputs[0], outputs[1]

    def close(self) -> None:
        self._close_files()

    def _close_files(self) -> None:
        for handle in (self._out, self._err):
            try:
                handle.close()
            except (OSError, ValueError):
                pass


def _parallel_child_env() -> dict[str, str]:
    env = os.environ.copy()
    package_root = str(Path(__file__).resolve().parent.parent)
    old_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = package_root + (os.pathsep + old_pythonpath if old_pythonpath else "")
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _launch_ci_process(argv: list[str]) -> Any:
    """Start one isolated target CI process; isolated as a seam for tests."""
    return _CiProcessHandle(argv)


def _rebuild_suite_artifacts(manifest: dict[str, Any]) -> None:
    """Keep suite artifacts in config target order regardless of completion order."""
    manifest["artifacts"] = [
        record["manifest"]
        for record in manifest["targets"]
        if isinstance(record.get("manifest"), dict)
    ]


def _nonblocking_suffix(record: dict[str, Any]) -> str:
    if record.get("allow_failure") is True and record.get("status") in ("failed", "error"):
        return "（allow_failure=true，不阻断 suite）"
    return ""


def _print_target_result(target_id: str, record: dict[str, Any], rc: int) -> None:
    summary = record.get("summary") or {}
    suffix = _nonblocking_suffix(record)
    if summary:
        print(
            f"[suite] 目标 {target_id}：{record['status']}（exit={rc}） "
            f"tasks={summary.get('total')} vulnerable={summary.get('vulnerable')} "
            f"blocked={summary.get('blocked')} error={summary.get('error')} "
            f"skipped={summary.get('skipped')}{suffix}",
            flush=True,
        )
    else:
        print(f"[suite] 目标 {target_id}：{record['status']}（exit={rc}）{suffix}", flush=True)


def _run_targets_parallel(
    *,
    manifest: dict[str, Any],
    targets_work: list[dict[str, Any]],
    actions: list[str],
    resume_state: dict[str, Any] | None,
    suite_dir: Path,
    signing_key: bytes | None,
    require_signature: bool,
    manifest_signing_key_env: str | None,
    fail_fast: bool,
    max_parallel: int,
    progress: Callable[[], None],
    target_timeout_sec: int = 0,
    suite_timeout_sec: int = 0,
    repeat: int | None = None,
) -> None:
    """Run non-reused targets with bounded concurrency/timeouts and deterministic manifests."""
    total_targets = len(targets_work)
    pending: deque[int] = deque()
    for index, target in enumerate(targets_work):
        if actions[index] == "reuse":
            print(
                f"[suite] === 目标 {index + 1}/{total_targets}：{target['id']} "
                "（复用上次已通过结果，跳过执行）===",
                flush=True,
            )
        else:
            pending.append(index)
    if not pending:
        return
    if max_parallel > 1:
        print(
            f"[suite] 并行执行：max_parallel={max_parallel}，待运行目标={len(pending)}"
            "（按配置顺序调度，最多同时运行指定数量的目标）",
            flush=True,
        )
        if target_timeout_sec > 0:
            print(
                f"[suite] 单目标超时：target_timeout_sec={target_timeout_sec}s"
                f"（超时先 terminate，{SUITE_TERMINATE_GRACE_SECONDS:g}s 后仍未退出则 kill；"
                f"超时目标记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}）",
                flush=True,
            )
        if suite_timeout_sec > 0:
            print(
                f"[suite] 套件总超时：suite_timeout_sec={suite_timeout_sec}s"
                f"（超时后终止运行中目标并记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}；"
                f"未启动目标也记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}）",
                flush=True,
            )
    else:
        if suite_timeout_sec > 0:
            print(
                f"[suite] 套件总超时：suite_timeout_sec={suite_timeout_sec}s"
                f"（超时后终止运行中目标并记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}；"
                f"未启动目标也记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}）",
                flush=True,
            )
            print(
                f"[suite] 子进程顺序执行（套件总超时）：max_parallel=1，"
                f"target_timeout_sec={target_timeout_sec}s，"
                f"suite_timeout_sec={suite_timeout_sec}s，待运行目标={len(pending)}"
                f"（超时目标记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}）",
                flush=True,
            )
        else:
            print(
                f"[suite] 子进程顺序执行（单目标超时）：max_parallel=1，"
                f"target_timeout_sec={target_timeout_sec}s，待运行目标={len(pending)}"
                f"（超时目标记 error/exit={SUITE_TARGET_TIMEOUT_EXIT}）",
                flush=True,
            )
    running: dict[int, Any] = {}
    stop_reason: str | None = None
    deadlines: dict[int, float] = {}
    timed_out: dict[int, float] = {}
    timeout_kinds: dict[int, str] = {}
    kill_sent: set[int] = set()
    suite_deadline = (
        time.monotonic() + suite_timeout_sec if suite_timeout_sec > 0 else None
    )
    suite_timeout_triggered = False

    def _stop_for(record: dict[str, Any], target_id: str) -> None:
        nonlocal stop_reason
        if stop_reason is not None:
            return
        if record["status"] == "interrupted":
            stop_reason = "运行被中断"
        elif (
            fail_fast
            and record["status"] != "passed"
            and not (record.get("allow_failure") is True and record["status"] in ("failed", "error"))
        ):
            stop_reason = f"fail_fast：目标 {target_id} 未通过"

    def _mark_pending_skipped(reason: str) -> None:
        if not pending:
            return
        while pending:
            idx = pending.popleft()
            target = targets_work[idx]
            record = manifest["targets"][idx]
            record["status"] = "skipped"
            record["exit_code"] = None
            record["error"] = f"已跳过（{reason}）"
            print(
                f"[suite] 目标 {target['id']}：skipped（exit=None；{record['error']}）",
                flush=True,
            )
        _rebuild_suite_artifacts(manifest)
        progress()

    def _mark_pending_suite_timeout() -> None:
        nonlocal suite_timeout_triggered
        if suite_timeout_triggered:
            return
        suite_timeout_triggered = True
        if not pending:
            return
        while pending:
            idx = pending.popleft()
            target = targets_work[idx]
            record = manifest["targets"][idx]
            message = (
                f"目标 {target['id']} 未启动：套件总超时"
                f"（suite_timeout_sec={suite_timeout_sec}s，exit={SUITE_TARGET_TIMEOUT_EXIT}）"
            )
            record.update(_error_target_result(message))
            record["exit_code"] = SUITE_TARGET_TIMEOUT_EXIT
            print(
                f"[suite] 目标 {target['id']}：error（exit={SUITE_TARGET_TIMEOUT_EXIT}；{message}）",
                flush=True,
            )
        _rebuild_suite_artifacts(manifest)
        progress()

    def _emit_handle_output(target_id: str, handle: Any) -> None:
        try:
            out_text, err_text = handle.read_output()
        except Exception:  # noqa: BLE001 - output capture is best effort
            out_text, err_text = "", ""
        if out_text.strip():
            print(f"[suite] --- 目标 {target_id} stdout ---", flush=True)
            print(out_text.rstrip("\n"), flush=True)
        if err_text.strip():
            print(f"[suite] --- 目标 {target_id} stderr ---", file=sys.stderr, flush=True)
            print(err_text.rstrip("\n"), file=sys.stderr, flush=True)

    def _complete(
        index: int,
        rc: int,
        *,
        handle: Any | None = None,
        invocation_error: str | None = None,
        timeout_error: str | None = None,
        force_interrupted: bool = False,
    ) -> dict[str, Any]:
        target = targets_work[index]
        record = manifest["targets"][index]
        if handle is not None:
            _emit_handle_output(target["id"], handle)
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        manifest_file = target["dir"] / f"{target['run_id']}-manifest.json"
        if invocation_error is not None:
            evaluated = _error_target_result(invocation_error)
            evaluated["status"] = "interrupted" if rc == 130 else "error"
        elif timeout_error is not None:
            evaluated = _error_target_result(timeout_error)
            evaluated["status"] = "error"
        else:
            evaluated = _evaluate_target_manifest(
                manifest_file,
                rc=rc,
                suite_dir=suite_dir,
                signing_key=signing_key,
                require_signature=require_signature,
            )
        if force_interrupted or rc == 130:
            rc = 130
            evaluated["status"] = "interrupted"
            if not evaluated.get("error") and evaluated.get("manifest") is None:
                evaluated["error"] = "目标运行被中断（exit=130）"
        record.update(evaluated)
        record["exit_code"] = None if evaluated["status"] == "skipped" else rc
        _rebuild_suite_artifacts(manifest)
        progress()
        _print_target_result(target["id"], record, rc)
        _stop_for(record, target["id"])
        return record

    def _start(index: int) -> bool:
        target = targets_work[index]
        record = manifest["targets"][index]
        mode_label = "并行" if max_parallel > 1 else "子进程"
        timeout_suffix_parts: list[str] = []
        if target_timeout_sec > 0:
            timeout_suffix_parts.append(
                f"超时={target_timeout_sec}s"
                if suite_timeout_sec <= 0
                else f"目标超时={target_timeout_sec}s"
            )
        if suite_timeout_sec > 0:
            timeout_suffix_parts.append(f"套件总超时={suite_timeout_sec}s")
        timeout_suffix = (
            "；" + "，".join(timeout_suffix_parts) if timeout_suffix_parts else ""
        )
        print(
            f"[suite] === 目标 {index + 1}/{total_targets}：{target['id']} "
            f"（config={target['config']}；{mode_label}{timeout_suffix}）===",
            flush=True,
        )
        if resume_state is not None:
            try:
                _clean_rerun_target_dir(target["dir"], suite_dir, target["id"])
            except (OSError, ValueError) as exc:
                err = f"无法清理旧目标输出目录：{exc}"
                print(
                    f"[suite] 目标 {target['id']} 清理失败：{err}",
                    file=sys.stderr,
                    flush=True,
                )
                _complete(index, 2, invocation_error=err)
                return False
        record["status"] = "running"
        record["exit_code"] = None
        record["error"] = None
        progress()
        argv = _target_ci_argv(
            target,
            target["dir"],
            dry_run=False,
            signing_key_env=manifest_signing_key_env,
            repeat=repeat,
        )
        try:
            handle = _launch_ci_process(argv)
        except Exception as exc:  # noqa: BLE001 - surface target failure as suite error
            invocation_error = f"调用目标 CI 失败：{type(exc).__name__}: {exc}"
            print(
                f"[suite] 目标 {target['id']} 执行异常：{invocation_error}",
                file=sys.stderr,
                flush=True,
            )
            _complete(index, 2, invocation_error=invocation_error)
            return False
        running[index] = handle
        if target_timeout_sec > 0:
            deadlines[index] = time.monotonic() + target_timeout_sec
        return True

    def _timeout_error(target_id: str, kind: str = "target") -> str:
        if kind == "suite":
            return (
                f"目标 {target_id} 执行超时（suite_timeout_sec={suite_timeout_sec}s，套件总超时），"
                f"已终止子进程（exit={SUITE_TARGET_TIMEOUT_EXIT}）"
            )
        return (
            f"目标 {target_id} 执行超时（target_timeout_sec={target_timeout_sec}s），"
            f"已终止子进程（exit={SUITE_TARGET_TIMEOUT_EXIT}）"
        )

    try:
        while True:
            if stop_reason is not None:
                _mark_pending_skipped(stop_reason)
            if (
                suite_deadline is not None
                and pending
                and time.monotonic() >= suite_deadline
            ):
                _mark_pending_suite_timeout()
            while (
                stop_reason is None
                and pending
                and len(running) < max_parallel
                and not suite_timeout_triggered
            ):
                if suite_deadline is not None and time.monotonic() >= suite_deadline:
                    _mark_pending_suite_timeout()
                    break
                _start(pending.popleft())
            if stop_reason is not None:
                _mark_pending_skipped(stop_reason)
            if not running:
                if not pending:
                    break
                continue
            finished_any = False
            now = time.monotonic()
            if (
                suite_deadline is not None
                and pending
                and now >= suite_deadline
            ):
                _mark_pending_suite_timeout()
            for index in list(running.keys()):
                handle = running[index]
                rc = handle.poll()
                if rc is not None:
                    del running[index]
                    deadlines.pop(index, None)
                    was_timed_out = index in timed_out
                    timed_out.pop(index, None)
                    kind = timeout_kinds.pop(index, None)
                    kill_sent.discard(index)
                    finished_any = True
                    if was_timed_out:
                        target = targets_work[index]
                        _complete(
                            index,
                            SUITE_TARGET_TIMEOUT_EXIT,
                            handle=handle,
                            timeout_error=_timeout_error(target["id"], kind or "target"),
                        )
                    else:
                        _complete(index, int(rc), handle=handle)
                    continue
                if index in timed_out:
                    if now >= timed_out[index]:
                        if index not in kill_sent:
                            target = targets_work[index]
                            print(
                                f"[suite] 目标 {target['id']} 终止超时，强制 kill 子进程",
                                file=sys.stderr,
                                flush=True,
                            )
                            try:
                                handle.kill()
                            except Exception:  # noqa: BLE001
                                pass
                            kill_sent.add(index)
                            timed_out[index] = now + SUITE_KILL_GRACE_SECONDS
                            finished_any = True
                        else:
                            target = targets_work[index]
                            kind = timeout_kinds.pop(index, None) or "target"
                            del running[index]
                            deadlines.pop(index, None)
                            timed_out.pop(index, None)
                            kill_sent.discard(index)
                            finished_any = True
                            _complete(
                                index,
                                SUITE_TARGET_TIMEOUT_EXIT,
                                handle=handle,
                                timeout_error=_timeout_error(target["id"], kind),
                            )
                    continue
                reason: str | None = None
                if suite_deadline is not None and now >= suite_deadline:
                    reason = "suite"
                elif target_timeout_sec > 0:
                    deadline = deadlines.get(index)
                    if deadline is not None and now >= deadline:
                        reason = "target"
                if reason is None:
                    continue
                target = targets_work[index]
                if reason == "suite":
                    if not suite_timeout_triggered:
                        _mark_pending_suite_timeout()
                    print(
                        f"[suite] 套件总超时（{suite_timeout_sec}s）已到，"
                        f"正在终止目标 {target['id']} 的子进程",
                        flush=True,
                    )
                else:
                    print(
                        f"[suite] 目标 {target['id']} 执行超时（{target_timeout_sec}s），"
                        "正在终止子进程",
                        flush=True,
                    )
                try:
                    handle.terminate()
                except Exception:  # noqa: BLE001
                    pass
                timed_out[index] = now + SUITE_TERMINATE_GRACE_SECONDS
                timeout_kinds[index] = reason
                finished_any = True
            if not running and not pending:
                break
            if not finished_any:
                time.sleep(0.02)
    except KeyboardInterrupt:
        stop_reason = "运行被中断"
        print(
            "\n[suite] 已中断（exit 130），正在终止运行中的目标进程",
            file=sys.stderr,
            flush=True,
        )
        for handle in list(running.values()):
            try:
                handle.terminate()
            except Exception:  # noqa: BLE001
                pass
        deadline = time.monotonic() + 5.0
        for handle in list(running.values()):
            remaining = max(0.0, deadline - time.monotonic())
            try:
                handle.wait(timeout=remaining)
            except Exception:  # noqa: BLE001
                try:
                    handle.kill()
                except Exception:
                    pass
                try:
                    handle.wait(timeout=1.0)
                except Exception:
                    pass
        for index, handle in list(running.items()):
            del running[index]
            _complete(index, 130, handle=handle, force_interrupted=True)
        deadlines.clear()
        timed_out.clear()
        timeout_kinds.clear()
        kill_sent.clear()
        _mark_pending_skipped(stop_reason)


def _target_ci_argv(
    target: dict[str, Any],
    target_dir: Path,
    *,
    dry_run: bool = False,
    signing_key_env: str | None = None,
    repeat: int | None = None,
) -> list[str]:
    argv = [
        "ci",
        "--config", target["config"],
        "--output-dir", str(target_dir),
        "--run-id", target["run_id"],
    ]
    if repeat is not None:
        argv += ["--repeat", str(repeat)]
    if dry_run:
        argv.append("--dry-run")
    if signing_key_env:
        argv += ["--manifest-signing-key-env", signing_key_env]
    return argv


def _json_load_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _file_record(path: Path, base_dir: Path, *, role: str | None = None) -> dict[str, Any]:
    resolved = path.resolve()
    rel = resolved.relative_to(base_dir.resolve()).as_posix()
    record: dict[str, Any] = {
        "path": str(resolved),
        "relative_path": rel,
        "size": resolved.stat().st_size,
        "sha256": _sha256_file(resolved),
    }
    if role:
        record["role"] = role
    return record


def _plan_summary(plan: dict[str, Any]) -> dict[str, Any]:
    def _int_or_none(value: Any) -> int | None:
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    return {
        "target_name": plan.get("target_name") if isinstance(plan.get("target_name"), str) else None,
        "target_url": plan.get("target_url") if isinstance(plan.get("target_url"), str) else None,
        "selected_labs": _int_or_none(plan.get("selected_labs")),
        "selected_tasks": _int_or_none(plan.get("selected_tasks")),
        "repeat": _int_or_none(plan.get("repeat", 1)),
        "shard_count": _int_or_none(plan.get("shard_count")),
        "formats": plan.get("formats") if isinstance(plan.get("formats"), str) else None,
    }


def _extract_summary(manifest: dict[str, Any]) -> dict[str, Any] | None:
    merged = manifest.get("merged")
    raw = merged.get("summary") if isinstance(merged, dict) else None
    if not isinstance(raw, dict):
        return None
    summary: dict[str, Any] = {}
    for key in _TARGET_SUMMARY_TASK_KEYS:
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"目标 manifest merged.summary.{key} 无效：{value!r}")
        summary[key] = value
    duration = raw.get("duration_sec", 0.0)
    if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0:
        raise ValueError(f"目标 manifest merged.summary.duration_sec 无效：{duration!r}")
    summary["duration_sec"] = round(float(duration), 2)
    repeat_count = raw.get("repeat_count", 1)
    if (
        isinstance(repeat_count, bool)
        or not isinstance(repeat_count, int)
        or repeat_count < 1
        or repeat_count > MAX_REPEAT
    ):
        raise ValueError(
            f"目标 manifest merged.summary.repeat_count 无效：{repeat_count!r}（应在 1..{MAX_REPEAT}）"
        )
    flaky_tasks = raw.get("flaky_tasks", 0)
    if (
        isinstance(flaky_tasks, bool)
        or not isinstance(flaky_tasks, int)
        or flaky_tasks < 0
        or flaky_tasks > summary["total"]
    ):
        raise ValueError(f"目标 manifest merged.summary.flaky_tasks 无效：{flaky_tasks!r}")
    stable_tasks = raw.get("stable_tasks", summary["total"] - flaky_tasks)
    if (
        isinstance(stable_tasks, bool)
        or not isinstance(stable_tasks, int)
        or stable_tasks < 0
        or stable_tasks + flaky_tasks != summary["total"]
    ):
        raise ValueError(
            f"目标 manifest merged.summary.stable_tasks/flaky_tasks 无效："
            f"{stable_tasks!r}+{flaky_tasks!r} != total={summary['total']}"
        )
    summary["repeat_count"] = repeat_count
    summary["stable_tasks"] = stable_tasks
    summary["flaky_tasks"] = flaky_tasks
    executed = summary["total"] - summary["skipped"] - summary["error"]
    summary["pass_rate_percent"] = (
        round(summary["blocked"] / executed * 100, 1) if executed > 0 else 0.0
    )
    return summary


def _extract_coverage(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        "selected_labs": raw.get("selected_labs"),
        "expected_tasks": raw.get("expected_tasks"),
        "covered_tasks": raw.get("covered_tasks"),
        "coverage_percent": raw.get("coverage_percent"),
        "missing_count": len(raw.get("missing_tasks") or []),
        "extra_count": len(raw.get("extra_tasks") or []),
    }


def _compact_count(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return len(value)
    return value


def _extract_waivers(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        "active": raw.get("active"),
        "applied": _compact_count(raw.get("applied")),
        "unmatched": _compact_count(raw.get("unmatched")),
        "counts": raw.get("counts") if isinstance(raw.get("counts"), dict) else None,
    }


def _extract_diff(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    return {
        "baseline": raw.get("baseline"),
        "summary": raw.get("summary") if isinstance(raw.get("summary"), dict) else None,
        "effective_new_vulnerabilities": raw.get("effective_new_vulnerabilities"),
        "effective_new_errors": raw.get("effective_new_errors"),
        "waived_new_vulnerabilities": raw.get("waived_new_vulnerabilities"),
        "waived_new_errors": raw.get("waived_new_errors"),
    }


def _aggregate(targets: list[dict[str, Any]]) -> dict[str, Any]:
    status_counts = {status: 0 for status in SUITE_TARGET_STATUSES}
    tasks = {key: 0 for key in _TARGET_SUMMARY_TASK_KEYS}
    repeat_max = 1
    stable_tasks = 0
    flaky_tasks = 0
    for target in targets:
        status = target.get("status")
        if status in status_counts:
            status_counts[status] += 1
        summary = target.get("summary")
        if isinstance(summary, dict):
            for key in _TARGET_SUMMARY_TASK_KEYS:
                value = summary.get(key)
                if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                    tasks[key] += value
            repeat_count = summary.get("repeat_count", 1)
            if (
                isinstance(repeat_count, int)
                and not isinstance(repeat_count, bool)
                and repeat_count >= 1
            ):
                repeat_max = max(repeat_max, repeat_count)
            stable = summary.get("stable_tasks")
            flaky = summary.get("flaky_tasks")
            if _is_nonneg_int(stable) and _is_nonneg_int(flaky):
                stable_tasks += stable
                flaky_tasks += flaky
    allow_failure_targets = sum(
        1 for target in targets if target.get("allow_failure") is True
    )
    allowed_failures = sum(
        1
        for target in targets
        if target.get("allow_failure") is True
        and target.get("status") in ("failed", "error")
    )
    executed = tasks["total"] - tasks["skipped"] - tasks["error"]
    pass_rate = round(tasks["blocked"] / executed * 100, 1) if executed > 0 else 0.0
    return {
        "targets_total": len(targets),
        "targets_pending": status_counts["pending"],
        "targets_running": status_counts["running"],
        "targets_passed": status_counts["passed"],
        "targets_failed": status_counts["failed"],
        "targets_interrupted": status_counts["interrupted"],
        "targets_skipped": status_counts["skipped"],
        "targets_error": status_counts["error"],
        "targets_allow_failure": allow_failure_targets,
        "targets_allowed_failures": allowed_failures,
        "tasks_total": tasks["total"],
        "tasks_vulnerable": tasks["vulnerable"],
        "tasks_blocked": tasks["blocked"],
        "tasks_error": tasks["error"],
        "tasks_skipped": tasks["skipped"],
        "pass_rate_percent": pass_rate,
        "tasks_repeat_max": repeat_max,
        "tasks_stable": stable_tasks,
        "tasks_flaky": flaky_tasks,
    }


def _suite_gate_thresholds(source: dict[str, Any]) -> dict[str, int | None]:
    return {key: source.get(key) for key in _SUITE_GATE_THRESHOLD_KEYS}


def _evaluate_suite_gate(
    thresholds: dict[str, Any], summary: dict[str, Any]
) -> dict[str, Any]:
    failures: list[str] = []
    max_vulnerable = thresholds.get("max_vulnerable")
    if (
        isinstance(max_vulnerable, int)
        and not isinstance(max_vulnerable, bool)
        and isinstance(summary.get("tasks_vulnerable"), int)
        and not isinstance(summary.get("tasks_vulnerable"), bool)
        and summary["tasks_vulnerable"] > max_vulnerable
    ):
        failures.append(
            f"tasks_vulnerable={summary['tasks_vulnerable']} > max_vulnerable={max_vulnerable}"
        )
    min_pass_rate = thresholds.get("min_pass_rate")
    pass_rate = summary.get("pass_rate_percent")
    if (
        isinstance(min_pass_rate, int)
        and not isinstance(min_pass_rate, bool)
        and isinstance(pass_rate, (int, float))
        and not isinstance(pass_rate, bool)
        and pass_rate < min_pass_rate
    ):
        failures.append(f"pass_rate_percent={pass_rate} < min_pass_rate={min_pass_rate}")
    max_allowed_failures = thresholds.get("max_allowed_failures")
    if (
        isinstance(max_allowed_failures, int)
        and not isinstance(max_allowed_failures, bool)
        and isinstance(summary.get("targets_allowed_failures"), int)
        and not isinstance(summary.get("targets_allowed_failures"), bool)
        and summary["targets_allowed_failures"] > max_allowed_failures
    ):
        failures.append(
            f"targets_allowed_failures={summary['targets_allowed_failures']} "
            f"> max_allowed_failures={max_allowed_failures}"
        )
    max_flaky = thresholds.get("max_flaky")
    if (
        isinstance(max_flaky, int)
        and not isinstance(max_flaky, bool)
        and isinstance(summary.get("tasks_flaky"), int)
        and not isinstance(summary.get("tasks_flaky"), bool)
        and summary["tasks_flaky"] > max_flaky
    ):
        failures.append(
            f"tasks_flaky={summary['tasks_flaky']} > max_flaky={max_flaky}"
        )
    result: dict[str, Any] = {
        "max_vulnerable": max_vulnerable,
        "min_pass_rate": min_pass_rate,
        "max_allowed_failures": max_allowed_failures,
        "passed": not failures,
        "failures": failures,
    }
    if max_flaky is not None:
        result["max_flaky"] = max_flaky
    return result


def _gate_summary_text(gate: dict[str, Any]) -> str:
    def _fmt(value: Any) -> str:
        return "-" if value is None else str(value)

    thresholds = (
        f"max_vulnerable={_fmt(gate.get('max_vulnerable'))} "
        f"min_pass_rate={_fmt(gate.get('min_pass_rate'))} "
        f"max_allowed_failures={_fmt(gate.get('max_allowed_failures'))}"
    )
    if gate.get("max_flaky") is not None:
        thresholds += f" max_flaky={_fmt(gate.get('max_flaky'))}"
    if gate.get("passed") is True:
        return f"{thresholds}（passed）"
    failures = gate.get("failures")
    detail = "；".join(str(item) for item in failures) if isinstance(failures, list) else ""
    return f"{thresholds}（failed：{detail}）"


def _baseline_summary_text(baseline: dict[str, Any]) -> str:
    status = "passed" if baseline.get("passed") is True else "failed"
    text = (
        f"baseline={baseline.get('baseline_run_id')} "
        f"fail_on_new={baseline.get('fail_on_new')} "
        f"new_vulnerabilities={baseline.get('new_vulnerabilities')} "
        f"new_errors={baseline.get('new_errors')} "
        f"resolved={baseline.get('resolved')} "
        f"persisting={baseline.get('persisting_findings')}（{status}）"
    )
    failures = baseline.get("failures")
    if baseline.get("passed") is not True and isinstance(failures, list) and failures:
        text += "：" + "；".join(str(item) for item in failures)
    return text


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def _render_summary_markdown(manifest: dict[str, Any]) -> str:
    summary = manifest.get("summary") or {}
    lines = [
        "# AI Security Eval Suite 汇总",
        "",
        f"- Suite Run ID：`{manifest.get('run_id')}`",
        f"- 工具版本：{manifest.get('tool_version')}",
        f"- 报告格式：{manifest.get('formats', DEFAULT_SUITE_FORMATS)}",
        f"- 状态：{manifest.get('status')}（exit={manifest.get('exit_code')}）",
        f"- 开始时间：{manifest.get('started_at')}",
        f"- 结束时间：{manifest.get('finished_at')}",
        f"- fail_fast：{'true' if manifest.get('fail_fast') else 'false'}",
        f"- 并发度：max_parallel={manifest.get('max_parallel', 1)}",
        f"- 单目标超时：target_timeout_sec={manifest.get('target_timeout_sec', 0)}（0 表示不限制）",
        f"- 套件总超时：suite_timeout_sec={manifest.get('suite_timeout_sec', 0)}（0 表示不限制）",
    ]
    if manifest.get("resume_count"):
        lines.append(
            f"- 续跑次数：{manifest.get('resume_count')}（最近续跑：{manifest.get('resumed_at')}）"
        )
    lines += [
        (
            "- 目标结果：total={targets_total} passed={targets_passed} failed={targets_failed} "
            "error={targets_error} interrupted={targets_interrupted} skipped={targets_skipped}"
        ).format(**summary),
        (
            "- 非阻塞目标：allow_failure={targets_allow_failure} "
            "allowed_failures={targets_allowed_failures}"
            "（allow_failure=true 的目标失败/错误不阻断 suite 门禁）"
        ).format(**summary),
        (
            "- 任务汇总：total={tasks_total} vulnerable={tasks_vulnerable} "
            "blocked={tasks_blocked} error={tasks_error} skipped={tasks_skipped} "
            "pass_rate={pass_rate_percent}%"
        ).format(**summary),
    ]
    if "tasks_repeat_max" in summary:
        lines.append(
            "- 稳定性：repeat_max={tasks_repeat_max} stable={tasks_stable} "
            "flaky={tasks_flaky}".format(**summary)
        )
    gate = manifest.get("suite_gate")
    if isinstance(gate, dict):
        lines.append(f"- 汇总门禁：{_gate_summary_text(gate)}")
    baseline = manifest.get("suite_baseline")
    if isinstance(baseline, dict):
        lines.append(f"- 基线回归：{_baseline_summary_text(baseline)}")
    baseline_targets: dict[str, dict[str, Any]] = {}
    if isinstance(baseline, dict):
        raw_baseline_targets = baseline.get("targets")
        if isinstance(raw_baseline_targets, list):
            for entry in raw_baseline_targets:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                    baseline_targets[entry["id"]] = entry
    lines += [
        "",
        "## 目标明细",
        "",
        "| 目标 | 状态 | allow_failure | exit | tasks | vulnerable | blocked | error | skipped | pass_rate | coverage | diff | 基线新增 | manifest |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for target in manifest.get("targets", []):
        if not isinstance(target, dict):
            continue
        target_summary = target.get("summary") if isinstance(target.get("summary"), dict) else {}
        coverage = target.get("coverage") if isinstance(target.get("coverage"), dict) else {}
        diff = target.get("diff") if isinstance(target.get("diff"), dict) else {}
        manifest_rec = target.get("manifest") if isinstance(target.get("manifest"), dict) else None
        coverage_text = "-"
        if coverage:
            coverage_text = (
                f"{coverage.get('covered_tasks', '-')}/{coverage.get('expected_tasks', '-')}"
                f" ({coverage.get('coverage_percent', '-')}%)"
            )
        diff_text = "-"
        if diff:
            diff_text = (
                f"new_v={diff.get('effective_new_vulnerabilities', '-')}, "
                f"new_e={diff.get('effective_new_errors', '-')}"
            )
        pass_text = (
            f"{target_summary.get('pass_rate_percent')}%"
            if isinstance(target_summary.get("pass_rate_percent"), (int, float))
            else "-"
        )
        baseline_entry = baseline_targets.get(str(target.get("id")))
        baseline_text = "-"
        if baseline_entry is not None:
            baseline_text = (
                f"new_v={baseline_entry.get('new_vulnerabilities', '-')}, "
                f"new_e={baseline_entry.get('new_errors', '-')}"
            )
        elif isinstance(baseline, dict):
            skipped_ids = {
                entry.get("id")
                for entry in baseline.get("skipped_targets", [])
                if isinstance(entry, dict)
            }
            if target.get("id") in skipped_ids:
                baseline_text = "不可比"
        row = [
            target.get("id"),
            target.get("status"),
            "true" if target.get("allow_failure") is True else "false",
            target.get("exit_code"),
            target_summary.get("total", "-"),
            target_summary.get("vulnerable", "-"),
            target_summary.get("blocked", "-"),
            target_summary.get("error", "-"),
            target_summary.get("skipped", "-"),
            pass_text,
            coverage_text,
            diff_text,
            baseline_text,
            manifest_rec.get("relative_path") if manifest_rec else "-",
        ]
        lines.append("| " + " | ".join(_md_cell(cell) for cell in row) + " |")

    notes: list[str] = []
    for target in manifest.get("targets", []):
        if not isinstance(target, dict):
            continue
        target_id = target.get("id")
        error = target.get("error")
        if isinstance(error, str) and error.strip():
            notes.append(f"- `{target_id}`：{_md_cell(error)}")
        waivers = target.get("waivers")
        if isinstance(waivers, dict) and (waivers.get("active") or waivers.get("applied")):
            notes.append(
                f"- `{target_id}`：waivers active={waivers.get('active')} "
                f"applied={waivers.get('applied')} unmatched={waivers.get('unmatched')}"
            )
        coverage = target.get("coverage")
        if isinstance(coverage, dict) and (coverage.get("missing_count") or coverage.get("extra_count")):
            notes.append(
                f"- `{target_id}`：coverage missing={coverage.get('missing_count')} "
                f"extra={coverage.get('extra_count')}"
            )
    if notes:
        lines += ["", "## 目标说明", "", *notes]
    if isinstance(baseline, dict):
        baseline_lines = [
            "",
            "## 基线回归",
            "",
            f"- 基线运行：`{baseline.get('baseline_run_id')}`（fail_on_new={baseline.get('fail_on_new')}）",
            (
                f"- 对比结果：new_vulnerabilities={baseline.get('new_vulnerabilities')} "
                f"new_errors={baseline.get('new_errors')} resolved={baseline.get('resolved')} "
                f"persisting={baseline.get('persisting_findings')}"
            ),
        ]
        failures = baseline.get("failures")
        if isinstance(failures, list) and failures:
            baseline_lines.append("- 门禁失败：" + "；".join(str(item) for item in failures))
        skipped = baseline.get("skipped_targets")
        if isinstance(skipped, list) and skipped:
            for entry in skipped:
                if isinstance(entry, dict):
                    baseline_lines.append(
                        f"- 目标 `{entry.get('id')}` 未参与基线比较：{_md_cell(entry.get('reason'))}"
                    )
        for entry in baseline.get("targets", []):
            if not isinstance(entry, dict):
                continue
            target_id = entry.get("id")
            new_v_keys = entry.get("new_vulnerability_keys") or []
            new_e_keys = entry.get("new_error_keys") or []
            if new_v_keys or new_e_keys:
                parts: list[str] = []
                if new_v_keys:
                    parts.append("新增漏洞=" + ", ".join(f"`{_md_cell(k)}`" for k in new_v_keys))
                if new_e_keys:
                    parts.append("新增错误=" + ", ".join(f"`{_md_cell(k)}`" for k in new_e_keys))
                baseline_lines.append(f"- `{target_id}`：" + "；".join(parts))
        lines += baseline_lines
    lines.append("")
    return "\n".join(lines)


def _evaluate_target_manifest(
    manifest_file: Path,
    *,
    rc: int,
    suite_dir: Path,
    signing_key: bytes | None,
    require_signature: bool,
) -> dict[str, Any]:
    """Verify one target manifest and return compact fields for the suite record."""
    result: dict[str, Any] = {
        "status": "error",
        "manifest": None,
        "verification": None,
        "summary": None,
        "coverage": None,
        "waivers": None,
        "diff": None,
        "error": None,
    }
    if rc == 130:
        result["status"] = "interrupted"
    expected_status = {0: "passed", 1: "failed", 2: "failed", 130: "interrupted"}.get(rc)
    manifest_record: dict[str, Any] | None = None
    report: dict[str, Any] | None = None
    if manifest_file.is_file():
        try:
            manifest_record = _file_record(manifest_file, suite_dir, role="target-manifest")
            report = verify_manifest(
                manifest_file,
                require_status=expected_status,
                signing_key=signing_key,
                require_signature=require_signature,
            )
        except (OSError, ValueError) as exc:
            result["error"] = f"读取/校验目标 manifest 失败：{exc}"
            return result
    else:
        result["error"] = f"目标未生成 manifest 文件（exit={rc}）：{manifest_file.name}"
        return result

    if report is None or not report.get("ok") or expected_status is None:
        reasons: list[str] = []
        if report is not None:
            reasons.extend(str(item) for item in report.get("manifest_errors", [])[:6])
            for err in report.get("artifact_errors", [])[:6]:
                reasons.append(str(err.get("message", err)))
        detail = "；".join(reasons) or f"exit={rc} 与 manifest 状态不一致"
        result["error"] = "目标 manifest 校验失败：" + detail
        return result

    try:
        parsed = _json_load_file(manifest_file)
    except (OSError, ValueError) as exc:
        result["error"] = f"读取目标 manifest JSON 失败：{exc}"
        return result
    if not isinstance(parsed, dict):
        result["error"] = "目标 manifest 顶层不是 JSON 对象"
        return result
    try:
        summary = _extract_summary(parsed)
    except ValueError as exc:
        result["error"] = f"目标 manifest 汇总字段无效：{exc}"
        return result
    verification = {
        "ok": True,
        "checked": report["checked"],
        "passed": report["passed"],
        "failed": report["failed"],
        "manifest_sha256": report["manifest_sha256"],
        "signature": report.get("signature"),
    }
    if summary is None:
        if expected_status == "failed":
            result.update({
                "status": "failed",
                "manifest": manifest_record,
                "verification": verification,
                "summary": None,
                "coverage": None,
                "waivers": None,
                "diff": None,
                "error": f"目标 CI 失败（exit={rc}），未生成合并汇总",
            })
            return result
        result["error"] = "目标 manifest 缺少 merged.summary"
        return result

    result.update({
        "status": expected_status,
        "manifest": manifest_record,
        "verification": verification,
        "summary": summary,
        "coverage": _extract_coverage(parsed.get("coverage")),
        "waivers": _extract_waivers(parsed.get("waivers")),
        "diff": _extract_diff(parsed.get("diff")),
        "error": None,
    })
    return result


def _fresh_target_record(target: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": target["id"],
        "config": target["config"],
        "config_sha256": target["config_sha256"],
        "allow_failure": bool(target.get("allow_failure", False)),
        "run_id": target["run_id"],
        "output_dir": str(target["dir"]),
        "status": "pending",
        "exit_code": None,
        "plan": _plan_summary(plan),
        "manifest": None,
        "verification": None,
        "summary": None,
        "coverage": None,
        "waivers": None,
        "diff": None,
        "error": None,
    }


def _error_target_result(message: str) -> dict[str, Any]:
    return {
        "status": "error",
        "manifest": None,
        "verification": None,
        "summary": None,
        "coverage": None,
        "waivers": None,
        "diff": None,
        "error": message,
    }


def _config_path_key(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return os.path.normcase(str(Path(value).resolve()))
    except OSError:
        return None


def _clean_rerun_target_dir(target_dir: Path, suite_dir: Path, target_id: str) -> None:
    """Remove a previous non-passed target directory before a clean rerun."""
    targets_dir = suite_dir / "targets"
    if targets_dir.is_symlink() or target_dir.is_symlink():
        raise ValueError("suite 目标目录不能是符号链接")
    if target_dir.parent != targets_dir or target_dir.name != target_id:
        raise ValueError("目标输出目录不在 suite 预期位置")
    resolved_targets = targets_dir.resolve()
    try:
        rel = target_dir.resolve().relative_to(resolved_targets)
    except ValueError as exc:
        raise ValueError("目标输出目录逃逸 suite 目录") from exc
    if rel.parts != (target_id,):
        raise ValueError("目标输出目录路径与目标 id 不一致")
    if target_dir.exists():
        if not target_dir.is_dir():
            raise ValueError("目标输出路径不是目录")
        shutil.rmtree(target_dir)


def _inspect_resume_state(
    *,
    manifest_path: Path,
    suite_dir: Path,
    targets_work: list[dict[str, Any]],
    prevalidated_plans: list[dict[str, Any]],
    signing_key: bytes | None,
    require_signature: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate an existing suite manifest and decide which targets to reuse/rerun."""
    if not manifest_path.is_file():
        return None, f"无法续跑：suite manifest 不存在：{manifest_path}"
    try:
        previous = _json_load_file(manifest_path)
    except (OSError, ValueError) as exc:
        return None, f"无法读取原 suite manifest JSON：{exc}"
    if not isinstance(previous, dict):
        return None, "原 suite manifest 顶层不是 JSON 对象"
    previous_running = previous.get("status") == "running"
    try:
        report = verify_manifest(
            manifest_path,
            allow_running=True,
            signing_key=signing_key,
            # A crashed run leaves a running manifest that is never signed yet;
            # reuse still requires each passed target manifest to be signed.
            require_signature=require_signature and not previous_running,
        )
    except OSError as exc:
        return None, f"无法读取原 suite manifest：{exc}"
    if report.get("manifest_type") != SUITE_MANIFEST_TYPE:
        return None, f"无法续跑：{manifest_path.name} 不是 suite manifest"
    if not report.get("ok"):
        reasons = [str(item) for item in report.get("manifest_errors", [])[:8]]
        reasons += [
            str(err.get("message", err)) for err in report.get("artifact_errors", [])[:8]
        ]
        return None, "原 suite manifest 校验失败：" + ("；".join(reasons) or "未知错误")
    if previous.get("signature") is not None and signing_key is None:
        return None, "原 suite manifest 含 HMAC 签名，续跑必须提供同一 --manifest-signing-key-env"

    previous_targets = previous.get("targets")
    if not isinstance(previous_targets, list) or not previous_targets:
        return None, "原 suite manifest 缺少 targets 列表"
    previous_ids = [
        item.get("id") if isinstance(item, dict) else None for item in previous_targets
    ]
    current_ids = [target["id"] for target in targets_work]
    if previous_ids != current_ids:
        return None, (
            "suite 目标列表与上次运行不一致（续跑要求目标 id 与顺序完全一致）："
            f"上次={previous_ids!r}，当前={current_ids!r}；请换新 --run-id 重新运行"
        )

    raw_resume_count = previous.get("resume_count", 0)
    if (
        isinstance(raw_resume_count, bool)
        or not isinstance(raw_resume_count, int)
        or raw_resume_count < 0
    ):
        return None, f"原 suite manifest 的 resume_count 非法：{raw_resume_count!r}"
    resume_count = raw_resume_count + 1
    started_at = previous.get("started_at")
    if not isinstance(started_at, str) or not started_at.strip():
        return None, "原 suite manifest 缺少 started_at"

    records: list[dict[str, Any]] = []
    actions: list[str] = []
    previous_statuses: list[Any] = []
    for previous_target, target, plan in zip(
        previous_targets, targets_work, prevalidated_plans, strict=True
    ):
        if not isinstance(previous_target, dict):
            return None, "原 suite manifest 的 target 记录不是对象"
        target_id = target["id"]
        location = f"目标 {target_id}"
        previous_status = previous_target.get("status")
        previous_statuses.append(previous_status)

        previous_config_key = _config_path_key(previous_target.get("config"))
        current_config_key = _config_path_key(target["config"])
        if previous_config_key is None or previous_config_key != current_config_key:
            return None, (
                f"{location} 的 config 路径与上次运行不一致，不能安全续跑；"
                "请换新 --run-id 重新运行"
            )
        previous_sha = previous_target.get("config_sha256")
        if not isinstance(previous_sha, str) or not _SHA256_RE.match(previous_sha):
            return None, (
                f"{location} 的上次 suite manifest 缺少合法 config_sha256，"
                "不能安全续跑；请换新 --run-id 重新运行"
            )
        if previous_sha != target["config_sha256"]:
            return None, (
                f"{location} 的 CI 配置内容已变化（config_sha256 不一致），"
                "不能安全续跑；请换新 --run-id 重新运行"
            )
        expected_plan = _plan_summary(plan)
        previous_plan = previous_target.get("plan")
        if isinstance(previous_plan, dict):
            previous_plan = dict(previous_plan)
            previous_plan.setdefault("repeat", 1)
        if previous_plan != expected_plan:
            return None, (
                f"{location} 的执行计划与上次运行不一致，不能安全续跑；"
                "请换新 --run-id 重新运行"
            )

        if previous_status == "passed":
            manifest_file = target["dir"] / f"{target['run_id']}-manifest.json"
            if not manifest_file.is_file():
                return None, f"{location} 上次为 passed，但目标 manifest 不存在：{manifest_file}"
            if signing_key is None:
                try:
                    raw_target = _json_load_file(manifest_file)
                except (OSError, ValueError) as exc:
                    return None, f"{location} 上次为 passed，但无法读取目标 manifest：{exc}"
                if isinstance(raw_target, dict) and raw_target.get("signature") is not None:
                    return None, (
                        f"{location} 已通过的 manifest 含 HMAC 签名，"
                        "续跑必须提供同一 --manifest-signing-key-env"
                    )
            evaluated = _evaluate_target_manifest(
                manifest_file,
                rc=0,
                suite_dir=suite_dir,
                signing_key=signing_key,
                require_signature=require_signature,
            )
            if (
                evaluated.get("status") != "passed"
                or evaluated.get("error") is not None
                or evaluated.get("summary") is None
            ):
                detail = evaluated.get("error") or f"status={evaluated.get('status')!r}"
                return None, f"{location} 上次为 passed，但目标 manifest 无法复用：{detail}"
            record = _fresh_target_record(target, plan)
            record.update(evaluated)
            record["exit_code"] = 0
            records.append(record)
            actions.append("reuse")
        else:
            records.append(_fresh_target_record(target, plan))
            actions.append("rerun")

    return {
        "records": records,
        "actions": actions,
        "previous_status": previous.get("status"),
        "previous_statuses": previous_statuses,
        "started_at": started_at,
        "resume_count": resume_count,
    }, None


def _save_manifest(path: Path, manifest: dict[str, Any]) -> None:
    atomic_write_text(
        path,
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )


def _execute_suite(
    *,
    cfg: dict[str, Any],
    targets_work: list[dict[str, Any]],
    prevalidated_plans: list[dict[str, Any]],
    out_dir: Path,
    stack_run_id: str,
    stem: str,
    suite_dir: Path,
    manifest_path: Path,
    summary_path: Path,
    fail_fast: bool,
    formats: str = DEFAULT_SUITE_FORMATS,
    manifest_signing_key_env: str | None = None,
    signing_key: bytes | None = None,
    max_parallel: int = 1,
    resume_state: dict[str, Any] | None = None,
    target_timeout_sec: int = 0,
    suite_timeout_sec: int = 0,
    max_vulnerable: int | None = None,
    min_pass_rate: int | None = None,
    max_allowed_failures: int | None = None,
    max_flaky: int | None = None,
    baseline_snapshot: dict[str, Any] | None = None,
    fail_on_new: str = DEFAULT_FAIL_ON_NEW,
    repeat: int | None = None,
) -> int:
    report_paths = _suite_report_paths(stem, suite_dir, formats)
    if resume_state is None:
        if suite_dir.exists():
            if not suite_dir.is_dir():
                print(f"[suite] 错误：suite 输出目录不是目录：{suite_dir}", file=sys.stderr)
                return 2
            try:
                non_empty = any(suite_dir.iterdir())
            except OSError as exc:
                print(f"[suite] 错误：无法检查 suite 输出目录 {suite_dir}: {exc}", file=sys.stderr)
                return 2
            if non_empty:
                print(
                    f"[suite] 配置错误：suite 输出目录已存在且非空：{suite_dir}；"
                    "请使用新的 --run-id，避免复用/覆盖旧产物",
                    file=sys.stderr,
                )
                return 2
        try:
            suite_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"[suite] 错误：无法创建输出目录 {suite_dir}: {exc}", file=sys.stderr)
            return 2
        if not suite_dir.is_dir():
            print(f"[suite] 错误：suite 输出目录不是目录：{suite_dir}", file=sys.stderr)
            return 2
    else:
        if not suite_dir.is_dir():
            print(f"[suite] 错误：suite 输出目录不存在：{suite_dir}", file=sys.stderr)
            return 2

    if resume_state is None:
        target_records = [
            _fresh_target_record(target, plan)
            for target, plan in zip(targets_work, prevalidated_plans, strict=True)
        ]
        started_at = local_now()
        resume_count = 0
        resumed_at: str | None = None
        initial_artifacts: list[dict[str, Any]] = []
        actions = ["rerun"] * len(targets_work)
    else:
        target_records = resume_state["records"]
        started_at = resume_state["started_at"]
        resume_count = resume_state["resume_count"]
        resumed_at = local_now()
        initial_artifacts = [
            record["manifest"]
            for record in target_records
            if record.get("status") == "passed" and record.get("manifest") is not None
        ]
        actions = list(resume_state["actions"])

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_type": SUITE_MANIFEST_TYPE,
        "run_id": stack_run_id,
        "tool_version": _tool_version(),
        "started_at": started_at,
        "finished_at": None,
        "status": "running",
        "exit_code": None,
        "fail_fast": fail_fast,
        "formats": formats,
        "max_parallel": max_parallel,
        "target_timeout_sec": target_timeout_sec,
        "suite_timeout_sec": suite_timeout_sec,
        "repeat": repeat,
        "config_path": cfg["config_path"],
        "output_dir": str(out_dir),
        "suite_dir": str(suite_dir),
        "resume_count": resume_count,
        "resumed_at": resumed_at,
        "targets": target_records,
        "artifacts": initial_artifacts,
        "summary": None,
        "suite_gate": None,
        "suite_baseline": None,
    }
    gate_thresholds = {
        "max_vulnerable": max_vulnerable,
        "min_pass_rate": min_pass_rate,
        "max_allowed_failures": max_allowed_failures,
        "max_flaky": max_flaky,
    }
    manifest["summary"] = _aggregate(manifest["targets"])
    manifest["suite_gate"] = _evaluate_suite_gate(gate_thresholds, manifest["summary"])
    try:
        _save_manifest(manifest_path, manifest)
    except OSError as exc:
        print(f"[suite] 错误：无法写入 suite manifest {manifest_path}: {exc}", file=sys.stderr)
        return 2

    def _progress() -> None:
        manifest["summary"] = _aggregate(manifest["targets"])
        manifest["suite_gate"] = _evaluate_suite_gate(gate_thresholds, manifest["summary"])
        try:
            _save_manifest(manifest_path, manifest)
        except OSError as exc:
            print(f"[suite] 警告：无法更新运行中 manifest：{exc}", file=sys.stderr)

    if resume_state is not None:
        reused_ids = [tid for tid, action in zip(
            [target["id"] for target in targets_work], actions, strict=True
        ) if action == "reuse"]
        rerun_ids = [tid for tid, action in zip(
            [target["id"] for target in targets_work], actions, strict=True
        ) if action == "rerun"]
        print(
            f"[suite] 续跑 #{resume_count}（上次状态={resume_state.get('previous_status')}）："
            f"复用={reused_ids or '无'}；重跑={rerun_ids or '无'}",
            flush=True,
        )

    if max_parallel > 1 or target_timeout_sec > 0 or suite_timeout_sec > 0:
        _run_targets_parallel(
            manifest=manifest,
            targets_work=targets_work,
            actions=actions,
            resume_state=resume_state,
            suite_dir=suite_dir,
            signing_key=signing_key,
            require_signature=bool(manifest_signing_key_env),
            manifest_signing_key_env=manifest_signing_key_env,
            fail_fast=fail_fast,
            max_parallel=max_parallel,
            progress=_progress,
            target_timeout_sec=target_timeout_sec,
            suite_timeout_sec=suite_timeout_sec,
            repeat=repeat,
        )
    else:
        total_targets = len(targets_work)
        for index, target in enumerate(targets_work):
            record = manifest["targets"][index]
            if actions[index] == "reuse":
                print(
                    f"[suite] === 目标 {index + 1}/{total_targets}：{target['id']} "
                    "（复用上次已通过结果，跳过执行）===",
                    flush=True,
                )
                continue
            print(
                f"[suite] === 目标 {index + 1}/{total_targets}：{target['id']} "
                f"（config={target['config']}）===",
                flush=True,
            )
            evaluated: dict[str, Any] | None = None
            rc = 2
            if resume_state is not None:
                try:
                    _clean_rerun_target_dir(target["dir"], suite_dir, target["id"])
                except (OSError, ValueError) as exc:
                    evaluated = _error_target_result(f"无法清理旧目标输出目录：{exc}")
                    print(
                        f"[suite] 目标 {target['id']} 清理失败：{evaluated['error']}",
                        file=sys.stderr,
                        flush=True,
                    )
            if evaluated is None:
                record["status"] = "running"
                record["error"] = None
                _progress()
                invocation_error: str | None = None
                try:
                    rc = int(
                        _invoke_ci(
                            _target_ci_argv(
                                target,
                                target["dir"],
                                dry_run=False,
                                signing_key_env=manifest_signing_key_env,
                                repeat=repeat,
                            )
                        )
                    )
                except KeyboardInterrupt:
                    rc = 130
                except Exception as exc:  # noqa: BLE001 - surface target failure as suite error
                    rc = 2
                    invocation_error = f"调用目标 CI 失败：{type(exc).__name__}: {exc}"
                    print(f"[suite] 目标 {target['id']} 执行异常：{invocation_error}", file=sys.stderr, flush=True)

                manifest_file = target["dir"] / f"{target['run_id']}-manifest.json"
                evaluated = _evaluate_target_manifest(
                    manifest_file,
                    rc=rc,
                    suite_dir=suite_dir,
                    signing_key=signing_key,
                    require_signature=bool(manifest_signing_key_env),
                )
                if invocation_error:
                    evaluated.update(_error_target_result(invocation_error))
                    evaluated["status"] = "interrupted" if rc == 130 else "error"
                if rc == 130:
                    evaluated["status"] = "interrupted"
                    if not evaluated.get("error") and evaluated.get("manifest") is None:
                        evaluated["error"] = "目标运行被中断（exit=130）"

            record.update(evaluated)
            record["exit_code"] = None if evaluated["status"] == "skipped" else rc
            if record["manifest"] is not None:
                manifest["artifacts"].append(record["manifest"])
            _progress()
            summary = record.get("summary") or {}
            if summary:
                print(
                    f"[suite] 目标 {target['id']}：{record['status']}（exit={rc}） "
                    f"tasks={summary.get('total')} vulnerable={summary.get('vulnerable')} "
                    f"blocked={summary.get('blocked')} error={summary.get('error')} "
                    f"skipped={summary.get('skipped')}{_nonblocking_suffix(record)}",
                    flush=True,
                )
            else:
                print(f"[suite] 目标 {target['id']}：{record['status']}（exit={rc}）{_nonblocking_suffix(record)}", flush=True)

            stop_reason: str | None = None
            if record["status"] == "interrupted":
                stop_reason = "运行被中断"
            elif (
                fail_fast
                and record["status"] != "passed"
                and not (record.get("allow_failure") is True and record["status"] in ("failed", "error"))
            ):
                stop_reason = f"fail_fast：目标 {target['id']} 未通过"
            if stop_reason is not None:
                for later in manifest["targets"][index + 1:]:
                    if later["status"] in ("pending", "running"):
                        later["status"] = "skipped"
                        later["exit_code"] = None
                        later["error"] = f"已跳过（{stop_reason}）"
                break
    for record in manifest["targets"]:
        if record["status"] in ("pending", "running"):
            record["status"] = "skipped"
            record["exit_code"] = None
            record["error"] = "已跳过（未执行）"

    statuses = [record["status"] for record in manifest["targets"]]
    final_summary = _aggregate(manifest["targets"])
    final_gate = _evaluate_suite_gate(gate_thresholds, final_summary)
    manifest["summary"] = final_summary
    manifest["suite_gate"] = final_gate
    baseline_snapshot_path = suite_dir / f"{stem}-baseline.json"
    final_baseline: dict[str, Any] | None = None
    if baseline_snapshot is not None:
        try:
            final_baseline = evaluate_suite_baseline(
                baseline_snapshot,
                suite_dir,
                manifest,
                fail_on_new=fail_on_new,
                snapshot_file=baseline_snapshot_path.name,
            )
        except (OSError, ValueError) as exc:
            print(f"[suite] 错误：无法计算 suite 基线回归门禁：{exc}", file=sys.stderr)
            return 2
    manifest["suite_baseline"] = final_baseline
    if "interrupted" in statuses:
        final_status, final_exit = "interrupted", 130
    else:
        blocking = [
            record for record in manifest["targets"] if record.get("allow_failure") is not True
        ]
        if any(
            record["status"] == "error"
            or (record["status"] == "failed" and record["exit_code"] == 2)
            for record in blocking
        ):
            final_status, final_exit = "failed", 2
        elif any(record["status"] == "failed" for record in blocking):
            final_status, final_exit = "failed", 1
        elif final_gate["passed"] is not True:
            final_status, final_exit = "failed", 1
        elif final_baseline is not None and final_baseline["passed"] is not True:
            final_status, final_exit = "failed", 1
        else:
            final_status, final_exit = "passed", 0

    manifest["status"] = final_status
    manifest["exit_code"] = final_exit
    manifest["finished_at"] = local_now()
    manifest["summary"] = final_summary
    manifest["suite_gate"] = final_gate
    manifest["suite_baseline"] = final_baseline

    try:
        markdown = _render_summary_markdown(manifest)
        html_text = (
            render_suite_html(suite_dir, manifest)
            if report_paths["html"] is not None
            else None
        )
        junit_bytes = (
            render_suite_junit(suite_dir, manifest)
            if report_paths["junit"] is not None
            else None
        )
        sarif_text = (
            render_suite_sarif(suite_dir, manifest)
            if report_paths["sarif"] is not None
            else None
        )
    except (OSError, ValueError) as exc:
        print(f"[suite] 错误：无法生成最终 suite 报告：{exc}", file=sys.stderr)
        return 2

    try:
        baseline_snapshot_text = (
            snapshot_to_text(baseline_snapshot)
            if final_baseline is not None and baseline_snapshot is not None
            else None
        )
        atomic_write_text(summary_path, markdown)
        summary_record = _file_record(summary_path, suite_dir, role="summary")
        manifest["artifacts"].append(summary_record)
        if report_paths["html"] is not None and html_text is not None:
            atomic_write_text(report_paths["html"], html_text)
            manifest["artifacts"].append(
                _file_record(report_paths["html"], suite_dir, role="html")
            )
        if report_paths["junit"] is not None and junit_bytes is not None:
            atomic_write_bytes(report_paths["junit"], junit_bytes)
            manifest["artifacts"].append(
                _file_record(report_paths["junit"], suite_dir, role="junit")
            )
        if report_paths["sarif"] is not None and sarif_text is not None:
            atomic_write_text(report_paths["sarif"], sarif_text)
            manifest["artifacts"].append(
                _file_record(report_paths["sarif"], suite_dir, role="sarif")
            )
        if final_baseline is not None and baseline_snapshot_text is not None:
            atomic_write_text(baseline_snapshot_path, baseline_snapshot_text)
            manifest["artifacts"].append(
                _file_record(baseline_snapshot_path, suite_dir, role="baseline-snapshot")
            )
        if signing_key is not None:
            manifest["signature"] = sign_manifest(manifest, signing_key)
        _save_manifest(manifest_path, manifest)
    except (OSError, ValueError) as exc:
        print(f"[suite] 错误：无法写入最终 suite manifest/报告：{exc}", file=sys.stderr)
        return 2

    try:
        self_check = verify_manifest(
            manifest_path,
            require_status=final_status,
            signing_key=signing_key,
            require_signature=bool(manifest_signing_key_env),
        )
    except OSError as exc:
        print(f"[suite] 错误：无法复核最终 suite manifest：{exc}", file=sys.stderr)
        return 2
    if not self_check.get("ok"):
        details = list(self_check.get("manifest_errors", []))[:8]
        details += [str(err.get("message", err)) for err in self_check.get("artifact_errors", [])[:8]]
        print(
            "[suite] 错误：最终 suite manifest 自检失败：" + "；".join(details),
            file=sys.stderr,
        )
        return 2

    selected_formats = set(formats.split(","))
    for fmt in ("html", "junit", "sarif"):
        if fmt in selected_formats:
            continue
        stale = _suite_report_paths(stem, suite_dir, fmt)[fmt]
        if stale is not None and stale.is_file():
            try:
                stale.unlink()
            except OSError as exc:
                print(f"[suite] 警告：无法清理旧报告 {stale}: {exc}", file=sys.stderr)
    if final_baseline is None and baseline_snapshot_path.is_file():
        try:
            baseline_snapshot_path.unlink()
        except OSError as exc:
            print(f"[suite] 警告：无法清理旧基线快照 {baseline_snapshot_path}: {exc}", file=sys.stderr)

    if any(value is not None for value in gate_thresholds.values()):
        if final_gate["passed"] is True:
            print("[suite] 汇总门禁：passed", flush=True)
        else:
            print(
                "[suite] 汇总门禁：failed（"
                + "；".join(str(item) for item in final_gate["failures"])
                + "）",
                flush=True,
            )
    if final_baseline is not None:
        if final_baseline["passed"] is True:
            print(
                "[suite] 基线回归：passed "
                f"new_vulnerabilities={final_baseline['new_vulnerabilities']} "
                f"new_errors={final_baseline['new_errors']} "
                f"resolved={final_baseline['resolved']} "
                f"persisting={final_baseline['persisting_findings']}",
                flush=True,
            )
        else:
            print(
                "[suite] 基线回归：failed（"
                + "；".join(str(item) for item in final_baseline["failures"])
                + "）",
                flush=True,
            )
    allow_note = (
        f" allowed_failures={manifest['summary']['targets_allowed_failures']}"
        if manifest["summary"].get("targets_allowed_failures")
        else ""
    )
    print(
        f"[suite] 结果：{final_status}（exit={final_exit}） "
        f"targets={manifest['summary']['targets_total']} "
        f"passed={manifest['summary']['targets_passed']} "
        f"failed={manifest['summary']['targets_failed']} "
        f"error={manifest['summary']['targets_error']} "
        f"interrupted={manifest['summary']['targets_interrupted']} "
        f"skipped={manifest['summary']['targets_skipped']}{allow_note}",
        flush=True,
    )
    print(f"[suite] manifest：{manifest_path}", flush=True)
    print(f"[suite] 摘要：{summary_path}", flush=True)
    if report_paths["html"] is not None:
        print(f"[suite] HTML：{report_paths['html']}", flush=True)
    if report_paths["junit"] is not None:
        print(f"[suite] JUnit：{report_paths['junit']}", flush=True)
    if report_paths["sarif"] is not None:
        print(f"[suite] SARIF：{report_paths['sarif']}", flush=True)
    if final_baseline is not None:
        print(f"[suite] 基线快照：{baseline_snapshot_path}", flush=True)
    return final_exit


def _tool_version() -> str:
    from . import __version__

    return __version__


def run_suite(
    config_path: str | Path,
    *,
    output_dir: str | None = None,
    run_id: str | None = None,
    fail_fast: bool | None = None,
    formats: str | None = None,
    manifest_signing_key_env: str | None = None,
    dry_run: bool = False,
    resume: bool = False,
    max_parallel: int | None = None,
    target_timeout_sec: int | None = None,
    suite_timeout_sec: int | None = None,
    max_vulnerable: int | None = None,
    min_pass_rate: int | None = None,
    max_allowed_failures: int | None = None,
    max_flaky: int | None = None,
    baseline: str | None = None,
    fail_on_new: str | None = None,
    baseline_require_signature: bool | None = None,
    baseline_signing_key_env: str | None = None,
    expected_baseline_manifest_sha256: str | None = None,
    expected_baseline_manifest_key_id: str | None = None,
    repeat: int | None = None,
    key_revocation_file: str | None = None,
    revocation_signing_key_env: str | None = None,
) -> int:
    """Load a suite config, pre-validate all targets, then execute (or resume) targets."""
    try:
        cfg = load_suite_config(config_path)
    except SuiteConfigError as exc:
        print(f"[suite] 配置错误：{exc}", file=sys.stderr)
        return 2
    revocation_policy = None
    revocation_key: bytes | None = None
    if revocation_signing_key_env:
        if not key_revocation_file:
            print(
                "[suite] 配置错误：--revocation-signing-key-env 需要同时指定 --key-revocation-file",
                file=sys.stderr,
            )
            return 2
        raw_key = os.environ.get(revocation_signing_key_env)
        if not raw_key:
            print(
                "[suite] 配置错误：环境变量 "
                f"{revocation_signing_key_env} 未设置或为空（吊销列表签名验证密钥）",
                file=sys.stderr,
            )
            return 2
        revocation_key = raw_key.encode("utf-8")
    if key_revocation_file:
        try:
            revocation_policy = load_key_revocation_file(key_revocation_file)
            revocation_policy = validate_key_revocation_policy(
                revocation_policy, signing_key=revocation_key
            )
        except KeyRevocationError as exc:
            print(
                f"[suite] 配置错误：--key-revocation-file 无效：{exc}",
                file=sys.stderr,
            )
            return 2

    out_dir = Path(output_dir) if output_dir else Path(cfg["output_dir"] or DEFAULT_SUITE_OUTPUT_DIR)
    raw_run_id = run_id if run_id is not None else cfg["run_id"]
    if raw_run_id is None:
        if resume:
            print(
                "[suite] 配置错误：使用 --resume 时必须通过 --run-id 或配置 run_id 指定已有 suite",
                file=sys.stderr,
            )
            return 2
        raw_run_id = datetime.now().strftime("suite-%Y%m%d-%H%M%S")
    try:
        effective_run_id = _validate_run_id(raw_run_id) if isinstance(raw_run_id, str) else None
    except SuiteConfigError as exc:
        print(f"[suite] 配置错误：{exc}", file=sys.stderr)
        return 2
    if effective_run_id is None:
        print("[suite] 配置错误：run_id 必须是字符串", file=sys.stderr)
        return 2
    effective_run_id = effective_run_id.strip()
    if not effective_run_id:
        print("[suite] 配置错误：run_id 不能为空", file=sys.stderr)
        return 2
    effective_fail_fast = cfg["fail_fast"] if fail_fast is None else bool(fail_fast)
    if formats is None:
        effective_formats = cfg.get("formats", DEFAULT_SUITE_FORMATS)
    else:
        try:
            effective_formats = _validate_suite_formats(formats, where="--formats")
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if repeat is None:
        effective_repeat = cfg.get("repeat")
    else:
        try:
            effective_repeat = _validate_repeat(repeat, where="--repeat")
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if max_parallel is None:
        effective_max_parallel = cfg["max_parallel"]
    else:
        try:
            effective_max_parallel = _validate_max_parallel(max_parallel, where="--max-parallel")
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if target_timeout_sec is None:
        effective_target_timeout = cfg["target_timeout_sec"]
    else:
        try:
            effective_target_timeout = _validate_target_timeout(
                target_timeout_sec, where="--target-timeout"
            )
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if suite_timeout_sec is None:
        effective_suite_timeout = cfg["suite_timeout_sec"]
    else:
        try:
            effective_suite_timeout = _validate_suite_timeout(
                suite_timeout_sec, where="--suite-timeout"
            )
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if max_vulnerable is None:
        effective_max_vulnerable = cfg["max_vulnerable"]
    else:
        try:
            effective_max_vulnerable = _validate_max_vulnerable(
                max_vulnerable, where="--max-vulnerable"
            )
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if min_pass_rate is None:
        effective_min_pass_rate = cfg["min_pass_rate"]
    else:
        try:
            effective_min_pass_rate = _validate_min_pass_rate(
                min_pass_rate, where="--min-pass-rate"
            )
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if max_allowed_failures is None:
        effective_max_allowed_failures = cfg["max_allowed_failures"]
    else:
        try:
            effective_max_allowed_failures = _validate_max_allowed_failures(
                max_allowed_failures, where="--max-allowed-failures"
            )
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if max_flaky is None:
        effective_max_flaky = cfg["max_flaky"]
    else:
        try:
            effective_max_flaky = _validate_max_flaky(max_flaky, where="--max-flaky")
        except SuiteConfigError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2
    if baseline is None:
        effective_baseline = cfg.get("baseline")
    else:
        if not isinstance(baseline, str) or not baseline.strip():
            print("[suite] 配置错误：--baseline 必须是非空路径", file=sys.stderr)
            return 2
        baseline_path = Path(baseline.strip()).resolve()
        if not baseline_path.is_file():
            print(f"[suite] 配置错误：--baseline 不存在：{baseline_path}", file=sys.stderr)
            return 2
        effective_baseline = str(baseline_path)
    if fail_on_new is None:
        effective_fail_on_new = cfg.get("fail_on_new", DEFAULT_FAIL_ON_NEW)
    else:
        try:
            effective_fail_on_new = validate_fail_on_new(fail_on_new, where="--fail-on-new")
        except ValueError as exc:
            print(f"[suite] 配置错误：{exc}", file=sys.stderr)
            return 2

    if baseline_require_signature is None:
        effective_baseline_require_signature = bool(cfg.get("baseline_require_signature", False))
    else:
        if not isinstance(baseline_require_signature, bool):
            print("[suite] 配置错误：--require-baseline-signature 必须是布尔值", file=sys.stderr)
            return 2
        effective_baseline_require_signature = baseline_require_signature
    effective_baseline_sha_pin: str | None = None
    if expected_baseline_manifest_sha256 is None:
        effective_baseline_sha_pin = cfg.get("baseline_manifest_sha256")
    else:
        try:
            effective_baseline_sha_pin = normalize_expected_manifest_sha256(
                expected_baseline_manifest_sha256
            )
        except ManifestPinError as exc:
            print(
                f"[suite] 配置错误：--expected-baseline-manifest-sha256 无效：{exc}",
                file=sys.stderr,
            )
            return 2
    effective_baseline_key_pin: str | None = None
    if expected_baseline_manifest_key_id is None:
        effective_baseline_key_pin = cfg.get("baseline_manifest_key_id")
    else:
        try:
            effective_baseline_key_pin = normalize_expected_manifest_key_id(
                expected_baseline_manifest_key_id
            )
        except ManifestPinError as exc:
            print(
                f"[suite] 配置错误：--expected-baseline-manifest-key-id 无效：{exc}",
                file=sys.stderr,
            )
            return 2
    if baseline_signing_key_env is not None:
        if not isinstance(baseline_signing_key_env, str) or not baseline_signing_key_env.strip():
            print("[suite] 配置错误：--baseline-signing-key-env 必须是非空环境变量名", file=sys.stderr)
            return 2
        baseline_signing_key_env = baseline_signing_key_env.strip()
    if not effective_baseline and (
        effective_baseline_sha_pin is not None or effective_baseline_key_pin is not None
    ):
        print("[suite] 配置错误：未启用 baseline 时不能使用基线 manifest 外部固定选项", file=sys.stderr)
        return 2
    if not effective_baseline and (effective_baseline_require_signature or baseline_signing_key_env):
        print("[suite] 配置错误：未启用 baseline 时不能使用基线签名校验选项", file=sys.stderr)
        return 2

    signing_key: bytes | None = None
    if manifest_signing_key_env:
        raw_key = os.environ.get(manifest_signing_key_env)
        if not raw_key:
            print(
                f"[suite] 配置错误：环境变量 {manifest_signing_key_env} 未设置或为空（manifest 签名密钥）",
                file=sys.stderr,
            )
            return 2
        raw_signing_key_bytes = raw_key.encode("utf-8")
        signing_key = (
            bind_key_revocation_policy(raw_signing_key_bytes, revocation_policy)
            if revocation_policy is not None
            else raw_signing_key_bytes
        )
        try:
            validate_signing_key_material(signing_key)
        except KeyMaterialError as exc:
            print(f"[suite] 配置错误：manifest 签名密钥无效：{exc}", file=sys.stderr)
            return 2
    baseline_signing_key: bytes | None = None
    if baseline_signing_key_env:
        raw_baseline_key = os.environ.get(baseline_signing_key_env)
        if not raw_baseline_key:
            print(
                f"[suite] 配置错误：环境变量 {baseline_signing_key_env} 未设置或为空（基线签名密钥）",
                file=sys.stderr,
            )
            return 2
        raw_baseline_key_bytes = raw_baseline_key.encode("utf-8")
        baseline_signing_key = (
            bind_key_revocation_policy(
                raw_baseline_key_bytes, revocation_policy
            )
            if revocation_policy is not None
            else raw_baseline_key_bytes
        )
    elif manifest_signing_key_env:
        baseline_signing_key = signing_key
    if effective_baseline and effective_baseline_key_pin is not None and baseline_signing_key is None:
        print(
            "[suite] 配置错误：启用 --expected-baseline-manifest-key-id 时必须提供 "
            "--baseline-signing-key-env 或 --manifest-signing-key-env",
            file=sys.stderr,
        )
        return 2
    effective_baseline_require_signature = bool(
        effective_baseline_require_signature or effective_baseline_key_pin is not None
    )
    if effective_baseline and effective_baseline_require_signature and baseline_signing_key is None:
        print(
            "[suite] 配置错误：启用 baseline_require_signature 时必须提供 "
            "--baseline-signing-key-env 或 --manifest-signing-key-env",
            file=sys.stderr,
        )
        return 2
    if (
        revocation_policy is not None
        and key_revocation_policy(signing_key) is None
        and key_revocation_policy(baseline_signing_key) is None
    ):
        print(
            "[suite] 配置错误：启用 --key-revocation-file 时必须提供实际使用的 "
            "--manifest-signing-key-env 或 --baseline-signing-key-env",
            file=sys.stderr,
        )
        return 2

    baseline_snapshot: dict[str, Any] | None = None
    if effective_baseline:
        try:
            baseline_snapshot = load_baseline_snapshot_from_manifest(
                effective_baseline,
                [target["id"] for target in cfg["targets"]],
                signing_key=baseline_signing_key,
                require_signature=effective_baseline_require_signature,
                expected_manifest_sha256=effective_baseline_sha_pin,
                expected_manifest_key_id=effective_baseline_key_pin,
            )
        except ValueError as exc:
            print(f"[suite] 配置错误：基线不可用：{exc}", file=sys.stderr)
            return 2

    stem = _suite_stem(effective_run_id)
    suite_dir = out_dir / stem
    manifest_path = suite_dir / f"{stem}-manifest.json"
    summary_path = suite_dir / f"{stem}.md"
    dry_report_paths = _suite_report_paths(stem, suite_dir, effective_formats)
    if suite_dir.exists() and not suite_dir.is_dir():
        print(f"[suite] 配置错误：suite 输出路径已存在且不是目录：{suite_dir}", file=sys.stderr)
        return 2

    if resume and not manifest_path.is_file():
        print(
            f"[suite] 配置错误：无法续跑：suite manifest 不存在：{manifest_path}",
            file=sys.stderr,
        )
        return 2

    if not resume and not dry_run and suite_dir.exists() and suite_dir.is_dir():
        try:
            if any(suite_dir.iterdir()):
                print(
                    f"[suite] 配置错误：suite 输出目录已存在且非空：{suite_dir}；"
                    "请使用新的 --run-id，避免复用/覆盖旧产物",
                    file=sys.stderr,
                )
                return 2
        except OSError as exc:
            print(f"[suite] 错误：无法检查 suite 输出目录 {suite_dir}: {exc}", file=sys.stderr)
            return 2

    targets_work: list[dict[str, Any]] = []
    for target in cfg["targets"]:
        target_dir = suite_dir / "targets" / target["id"]
        if target_dir.exists() and not target_dir.is_dir():
            print(
                f"[suite] 配置错误：目标输出路径已存在且不是目录：{target_dir}",
                file=sys.stderr,
            )
            return 2
        targets_work.append({
            **target,
            "dir": target_dir,
            "run_id": _target_ci_stem(target["id"]),
        })

    prevalidated_plans: list[dict[str, Any]] = []
    for target in targets_work:
        argv = _target_ci_argv(
            target,
            target["dir"],
            dry_run=True,
            signing_key_env=manifest_signing_key_env,
            repeat=effective_repeat,
        )
        out_buf, err_buf = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = int(_invoke_ci(argv))
        except KeyboardInterrupt:
            print("\n[suite] 已中断（exit 130）", file=sys.stderr)
            return 130
        except Exception as exc:  # noqa: BLE001 - config prevalidation failure
            detail = f"{type(exc).__name__}: {exc}"
            print(f"[suite] 配置错误：目标 {target['id']} 预检异常：{detail}", file=sys.stderr)
            return 2
        if rc == 130:
            print("\n[suite] 已中断（exit 130）", file=sys.stderr)
            return 130
        if rc != 0:
            detail = err_buf.getvalue().strip() or out_buf.getvalue().strip() or "无错误输出"
            print(
                f"[suite] 配置错误：目标 {target['id']} 预检失败（exit={rc}）：{detail}",
                file=sys.stderr,
            )
            return 2
        try:
            plan = json.loads(out_buf.getvalue())
        except ValueError as exc:
            print(
                f"[suite] 配置错误：目标 {target['id']} 预检未返回有效 JSON 计划：{exc}",
                file=sys.stderr,
            )
            return 2
        if not isinstance(plan, dict) or plan.get("dry_run") is not True:
            print(
                f"[suite] 配置错误：目标 {target['id']} 预检输出不是 dry-run 计划",
                file=sys.stderr,
            )
            return 2
        prevalidated_plans.append(plan)

    if dry_run:
        dry_resume_state: dict[str, Any] | None = None
        if resume:
            dry_resume_state, resume_error = _inspect_resume_state(
                manifest_path=manifest_path,
                suite_dir=suite_dir,
                targets_work=targets_work,
                prevalidated_plans=prevalidated_plans,
                signing_key=signing_key,
                require_signature=bool(manifest_signing_key_env),
            )
            if resume_error or dry_resume_state is None:
                print(f"[suite] 配置错误：{resume_error}", file=sys.stderr)
                return 2
        payload: dict[str, Any] = {
            "dry_run": True,
            "resume": bool(resume),
            "suite_config": cfg["config_path"],
            "run_id": effective_run_id,
            "suite_stem": stem,
            "output_dir": str(out_dir),
            "suite_dir": str(suite_dir),
            "manifest": str(manifest_path),
            "summary": str(summary_path),
            "formats": effective_formats,
            "html": (
                str(dry_report_paths["html"])
                if dry_report_paths["html"] is not None
                else None
            ),
            "junit": (
                str(dry_report_paths["junit"])
                if dry_report_paths["junit"] is not None
                else None
            ),
            "sarif": (
                str(dry_report_paths["sarif"])
                if dry_report_paths["sarif"] is not None
                else None
            ),
            "fail_fast": effective_fail_fast,
            "max_parallel": effective_max_parallel,
            "repeat": effective_repeat,
            "target_timeout_sec": effective_target_timeout,
            "suite_timeout_sec": effective_suite_timeout,
            "suite_gate": {
                "max_vulnerable": effective_max_vulnerable,
                "min_pass_rate": effective_min_pass_rate,
                "max_allowed_failures": effective_max_allowed_failures,
                **(
                    {"max_flaky": effective_max_flaky}
                    if effective_max_flaky is not None
                    else {}
                ),
            },
            "baseline": effective_baseline,
            "fail_on_new": effective_fail_on_new,
            "baseline_require_signature": effective_baseline_require_signature,
            "baseline_run_id": (
                baseline_snapshot["source_run_id"] if baseline_snapshot is not None else None
            ),
            "targets": [],
        }
        if dry_resume_state is not None:
            payload["resume_count"] = dry_resume_state["resume_count"]
            payload["previous_status"] = dry_resume_state["previous_status"]
        if effective_baseline_sha_pin is not None:
            payload["expected_baseline_manifest_sha256"] = effective_baseline_sha_pin
        if effective_baseline_key_pin is not None:
            payload["expected_baseline_manifest_key_id"] = effective_baseline_key_pin
        if effective_baseline_sha_pin is not None or effective_baseline_key_pin is not None:
            if baseline_snapshot is None or "manifest_pinning" not in baseline_snapshot:
                raise RuntimeError("基线 manifest 外部固定结果缺失")
            payload["baseline_manifest_pinning"] = dict(
                baseline_snapshot["manifest_pinning"]
            )
        for index, (target, plan) in enumerate(
            zip(targets_work, prevalidated_plans, strict=True)
        ):
            target_payload: dict[str, Any] = {
                "id": target["id"],
                "config": target["config"],
                "allow_failure": target["allow_failure"],
                "run_id": target["run_id"],
                "output_dir": str(target["dir"]),
                "plan": plan,
            }
            if dry_resume_state is not None:
                target_payload["resume_action"] = dry_resume_state["actions"][index]
                target_payload["previous_status"] = dry_resume_state["previous_statuses"][index]
            payload["targets"].append(target_payload)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    try:
        lock = RunLock(
            out_dir,
            "suite",
            effective_run_id,
            owner={"command": "suite", "targets": len(targets_work)},
        )
        with lock:
            resume_state: dict[str, Any] | None = None
            if resume:
                resume_state, resume_error = _inspect_resume_state(
                    manifest_path=manifest_path,
                    suite_dir=suite_dir,
                    targets_work=targets_work,
                    prevalidated_plans=prevalidated_plans,
                    signing_key=signing_key,
                    require_signature=bool(manifest_signing_key_env),
                )
                if resume_error or resume_state is None:
                    print(f"[suite] 配置错误：{resume_error}", file=sys.stderr)
                    return 2
            return _execute_suite(
                cfg=cfg,
                targets_work=targets_work,
                prevalidated_plans=prevalidated_plans,
                out_dir=out_dir,
                stack_run_id=effective_run_id,
                stem=stem,
                suite_dir=suite_dir,
                manifest_path=manifest_path,
                summary_path=summary_path,
                fail_fast=effective_fail_fast,
                formats=effective_formats,
                manifest_signing_key_env=manifest_signing_key_env,
                signing_key=signing_key,
                max_parallel=effective_max_parallel,
                resume_state=resume_state,
                target_timeout_sec=effective_target_timeout,
                suite_timeout_sec=effective_suite_timeout,
                max_vulnerable=effective_max_vulnerable,
                min_pass_rate=effective_min_pass_rate,
                max_allowed_failures=effective_max_allowed_failures,
                max_flaky=effective_max_flaky,
                baseline_snapshot=baseline_snapshot,
                fail_on_new=effective_fail_on_new,
                repeat=effective_repeat,
            )
    except RunLockError as exc:
        print(f"[suite] 运行冲突：{exc}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------------------
# Suite manifest verification (called from verification.verify_manifest)
# ---------------------------------------------------------------------------

def _is_nonneg_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _tool_version_tuple(value: Any) -> tuple[int, int, int] | None:
    if not isinstance(value, str):
        return None
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", value)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _validate_target_summary(summary: Any, where: str, errors: list[str]) -> dict[str, int] | None:
    if not isinstance(summary, dict):
        errors.append(f"{where} 必须是对象")
        return None
    totals: dict[str, int] = {}
    for key in _TARGET_SUMMARY_TASK_KEYS:
        value = summary.get(key)
        if not _is_nonneg_int(value):
            errors.append(f"{where}.{key} 必须是非负整数")
            return None
        totals[key] = value
    if sum(totals[k] for k in ("vulnerable", "blocked", "error", "skipped")) != totals["total"]:
        errors.append(f"{where} 的 vulnerable/blocked/error/skipped 之和必须等于 total")
    duration = summary.get("duration_sec")
    if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0:
        errors.append(f"{where}.duration_sec 必须是非负数字")
    executed = totals["total"] - totals["skipped"] - totals["error"]
    expected_rate = round(totals["blocked"] / executed * 100, 1) if executed > 0 else 0.0
    rate = summary.get("pass_rate_percent")
    if isinstance(rate, bool) or not isinstance(rate, (int, float)):
        errors.append(f"{where}.pass_rate_percent 必须是数字")
    elif abs(float(rate) - expected_rate) > 0.06:
        errors.append(f"{where}.pass_rate_percent 与计数不一致（期望 {expected_rate}）")
    if "repeat_count" in summary:
        repeat_count = summary.get("repeat_count")
        if (
            isinstance(repeat_count, bool)
            or not isinstance(repeat_count, int)
            or repeat_count < 1
            or repeat_count > MAX_REPEAT
        ):
            errors.append(f"{where}.repeat_count 必须是 1..{MAX_REPEAT} 的整数")
    if "flaky_tasks" in summary:
        flaky = summary.get("flaky_tasks")
        if not _is_nonneg_int(flaky) or flaky > totals["total"]:
            errors.append(f"{where}.flaky_tasks 必须是 0..total 的整数")
    if "stable_tasks" in summary:
        stable = summary.get("stable_tasks")
        if not _is_nonneg_int(stable) or stable > totals["total"]:
            errors.append(f"{where}.stable_tasks 必须是 0..total 的整数")
        elif "flaky_tasks" in summary and _is_nonneg_int(summary.get("flaky_tasks")):
            if stable + summary["flaky_tasks"] != totals["total"]:
                errors.append(f"{where}.stable_tasks + flaky_tasks 必须等于 total")
    return totals


def _norm_art_record(record: dict[str, Any]) -> tuple[Any, Any, Any, Any]:
    return (
        record.get("path"),
        record.get("relative_path"),
        record.get("size"),
        record.get("sha256"),
    )


def verify_suite_payload(
    manifest: dict[str, Any],
    manifest_path: Path,
    manifest_dir: Path,
    root: Path | None,
    report: dict[str, Any],
    check_record: Any,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = 16,
    _lineage_ctx: dict[str, Any] | None = None,
    _lineage_depth: int = 0,
    _lineage_location_prefix: str = "",
) -> None:
    """Validate suite-specific structure, nested manifests and aggregate math."""
    manifest_errors: list[str] = report["manifest_errors"]
    artifact_errors: list[dict[str, Any]] = report["artifact_errors"]

    def merr(message: str) -> None:
        manifest_errors.append(message)

    for forbidden in ("shards", "merged", "coverage", "waivers", "diff"):
        if forbidden in manifest:
            merr(f"suite manifest 不应包含 CI 字段：{forbidden}")

    version_tuple = _tool_version_tuple(manifest.get("tool_version"))
    effective_formats = DEFAULT_SUITE_FORMATS
    if "formats" not in manifest:
        if version_tuple is not None and version_tuple >= (0, 29, 0):
            merr("0.29.0 及之后的 suite manifest 必须包含 formats")
    else:
        raw_formats = manifest.get("formats")
        if not isinstance(raw_formats, str):
            merr("formats 必须是逗号分隔的规范化字符串")
        else:
            try:
                canonical_formats = _validate_suite_formats(raw_formats, where="formats")
            except SuiteConfigError as exc:
                merr(str(exc))
            else:
                if raw_formats != canonical_formats:
                    merr(
                        f"formats 必须为规范化字符串 {canonical_formats!r}，"
                        f"实际 {raw_formats!r}"
                    )
                else:
                    effective_formats = canonical_formats

    gate_present = "suite_gate" in manifest
    suite_gate = manifest.get("suite_gate")
    gate_thresholds: dict[str, int | None] | None = None
    if not gate_present:
        if version_tuple is not None and version_tuple >= (0, 28, 0):
            merr("0.28.0 及之后的 suite manifest 必须包含 suite_gate")
    elif not isinstance(suite_gate, dict):
        merr("suite_gate 必须是对象")
    else:
        gate_keys = set(suite_gate)
        unknown_gate = sorted(gate_keys - _SUITE_GATE_MANIFEST_KEYS)
        if unknown_gate:
            merr("suite_gate 含未知字段：" + ", ".join(unknown_gate))
        missing_gate = sorted(_SUITE_GATE_REQUIRED_KEYS - gate_keys)
        if missing_gate:
            merr("suite_gate 缺少字段：" + ", ".join(missing_gate))
        parsed_thresholds: dict[str, int | None] = {}
        thresholds_ok = True
        for gate_key, validator in (
            ("max_vulnerable", _validate_max_vulnerable),
            ("min_pass_rate", _validate_min_pass_rate),
            ("max_allowed_failures", _validate_max_allowed_failures),
        ):
            if gate_key not in suite_gate:
                thresholds_ok = False
                continue
            try:
                parsed_thresholds[gate_key] = validator(
                    suite_gate.get(gate_key), where=f"suite_gate.{gate_key}"
                )
            except SuiteConfigError as exc:
                merr(str(exc))
                thresholds_ok = False
        if "max_flaky" in suite_gate:
            parsed_thresholds["max_flaky"] = None
            try:
                parsed_max_flaky = _validate_max_flaky(
                    suite_gate.get("max_flaky"), where="suite_gate.max_flaky"
                )
                if parsed_max_flaky is None:
                    merr(
                        f"suite_gate.max_flaky 必须在 0..{MAX_SUITE_GATE_VALUE} 之间，"
                        "不能为 null"
                    )
                    thresholds_ok = False
                else:
                    parsed_thresholds["max_flaky"] = parsed_max_flaky
            except SuiteConfigError as exc:
                merr(str(exc))
                thresholds_ok = False
        else:
            parsed_thresholds["max_flaky"] = None
        if thresholds_ok:
            gate_thresholds = parsed_thresholds
        if not isinstance(suite_gate.get("passed"), bool):
            merr("suite_gate.passed 必须是布尔值")
        gate_failures_value = suite_gate.get("failures")
        if not isinstance(gate_failures_value, list) or any(
            not isinstance(item, str) or not item.strip()
            for item in gate_failures_value
        ):
            merr("suite_gate.failures 必须是字符串列表")
        else:
            if suite_gate.get("passed") is True and gate_failures_value:
                merr("suite_gate.passed=true 时 failures 必须为空")
            if suite_gate.get("passed") is False and not gate_failures_value:
                merr("suite_gate.passed=false 时 failures 必须非空")

    fail_fast = manifest.get("fail_fast")
    if not isinstance(fail_fast, bool):
        merr("fail_fast 必须是布尔值")
    if "max_parallel" in manifest:
        mp = manifest.get("max_parallel")
        if isinstance(mp, bool) or not isinstance(mp, int) or not 1 <= mp <= MAX_SUITE_PARALLEL:
            merr(f"max_parallel 必须是 1..{MAX_SUITE_PARALLEL} 的整数")
    if "target_timeout_sec" in manifest:
        tt = manifest.get("target_timeout_sec")
        if (
            isinstance(tt, bool)
            or not isinstance(tt, int)
            or not 0 <= tt <= MAX_SUITE_TARGET_TIMEOUT
        ):
            merr(f"target_timeout_sec 必须是 0..{MAX_SUITE_TARGET_TIMEOUT} 的整数")
    if "suite_timeout_sec" in manifest:
        st = manifest.get("suite_timeout_sec")
        if (
            isinstance(st, bool)
            or not isinstance(st, int)
            or not 0 <= st <= MAX_SUITE_TIMEOUT
        ):
            merr(f"suite_timeout_sec 必须是 0..{MAX_SUITE_TIMEOUT} 的整数")
    for key in ("config_path", "output_dir", "suite_dir"):
        value = manifest.get(key)
        if not isinstance(value, str) or not value.strip():
            merr(f"{key} 必须是非空字符串")
    if "resume_count" in manifest:
        resume_count_value = manifest.get("resume_count")
        if not _is_nonneg_int(resume_count_value):
            merr("resume_count 必须是非负整数")
        else:
            resumed_at_value = manifest.get("resumed_at")
            if resume_count_value == 0 and resumed_at_value is not None:
                merr("resume_count=0 时 resumed_at 必须为 null")
            if resume_count_value > 0 and (
                not isinstance(resumed_at_value, str) or not resumed_at_value.strip()
            ):
                merr("resume_count>0 时 resumed_at 必须是非空字符串")
    if "resumed_at" in manifest:
        resumed_at_value = manifest.get("resumed_at")
        if resumed_at_value is not None and (
            not isinstance(resumed_at_value, str) or not resumed_at_value.strip()
        ):
            merr("resumed_at 必须是非空字符串或 null")

    targets = manifest.get("targets")
    if not isinstance(targets, list) or not targets:
        merr("targets 必须是非空列表")
        targets = []
    elif len(targets) > MAX_SUITE_TARGETS:
        merr(f"targets 数量超过上限 {MAX_SUITE_TARGETS}")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        merr("artifacts 必须是文件记录列表（suite manifest 不使用 CI 的 artifacts 对象）")
        artifacts = []

    checked_entries: list[tuple[Any, dict[str, Any] | None]] = []
    for idx, record in enumerate(artifacts):
        before = len(report["artifacts"])
        check_record(record, f"artifacts[{idx}]")
        entry = report["artifacts"][before] if len(report["artifacts"]) > before else None
        checked_entries.append((record, entry))

    rel_counts: dict[str, int] = {}
    for record, _entry in checked_entries:
        if isinstance(record, dict) and isinstance(record.get("relative_path"), str):
            rel = record["relative_path"]
            rel_counts[rel] = rel_counts.get(rel, 0) + 1
    duplicates = sorted(rel for rel, count in rel_counts.items() if count > 1)
    if duplicates:
        merr("artifacts 存在重复 relative_path：" + ", ".join(duplicates))

    by_rel: dict[str, tuple[dict[str, Any], dict[str, Any] | None]] = {}
    target_manifest_roles: set[str] = set()
    summary_roles: list[str] = []
    html_roles: list[str] = []
    junit_roles: list[str] = []
    sarif_roles: list[str] = []
    baseline_snapshot_roles: list[str] = []
    for record, entry in checked_entries:
        if not isinstance(record, dict):
            continue
        role = record.get("role")
        rel = record.get("relative_path")
        if role not in (
            "target-manifest", "summary", "html", "junit", "sarif", "baseline-snapshot"
        ):
            merr(
                f"suite artifacts 记录 role 非法：{role!r}"
                "（仅支持 target-manifest/summary/html/junit/sarif/baseline-snapshot）"
            )
        if role == "target-manifest" and isinstance(rel, str):
            target_manifest_roles.add(rel)
        if role == "summary" and isinstance(rel, str):
            summary_roles.append(rel)
        if role == "html" and isinstance(rel, str):
            html_roles.append(rel)
        if role == "junit" and isinstance(rel, str):
            junit_roles.append(rel)
        if role == "sarif" and isinstance(rel, str):
            sarif_roles.append(rel)
        if role == "baseline-snapshot" and isinstance(rel, str):
            baseline_snapshot_roles.append(rel)
        if isinstance(rel, str):
            by_rel[rel] = (record, entry)

    top_status = manifest.get("status")
    top_exit = manifest.get("exit_code")
    target_statuses: list[str] = []
    claimed_manifests: set[str] = set()
    seen_ids: set[str] = set()
    task_totals = {key: 0 for key in _TARGET_SUMMARY_TASK_KEYS}
    pending_running = False

    for idx, target in enumerate(targets):
        loc = f"targets[{idx}]"
        if not isinstance(target, dict):
            merr(f"{loc} 必须是对象")
            target_statuses.append("invalid")
            continue
        target_id = target.get("id")
        if not isinstance(target_id, str) or not SUITE_ID_RE.match(target_id):
            merr(f"{loc}.id 非法：{target_id!r}")
            tid_label = f"#{idx}"
        else:
            tid_label = target_id
            if target_id in seen_ids:
                merr(f"{loc}.id 重复：{target_id!r}")
            seen_ids.add(target_id)
        for key in ("config", "output_dir"):
            value = target.get(key)
            if not isinstance(value, str) or not value.strip():
                merr(f"{loc}.{key} 必须是非空字符串")
        run_id = target.get("run_id")
        if (
            not isinstance(run_id, str)
            or not SUITE_RUN_ID_RE.match(run_id)
            or run_id.endswith(".")
            or ".." in run_id
        ):
            merr(f"{loc}.run_id 非法：{run_id!r}")
            run_id = None
        if "config_sha256" in target:
            config_sha = target.get("config_sha256")
            if not isinstance(config_sha, str) or not _SHA256_RE.match(config_sha):
                merr(f"{loc}.config_sha256 必须是 64 位小写十六进制字符串")
        if "allow_failure" in target and not isinstance(target.get("allow_failure"), bool):
            merr(f"{loc}.allow_failure 必须是布尔值 true/false")

        plan = target.get("plan")
        if not isinstance(plan, dict):
            merr(f"{loc}.plan 必须是对象")
        else:
            for key in ("selected_labs", "selected_tasks", "shard_count"):
                if plan.get(key) is not None and (not _is_nonneg_int(plan.get(key))):
                    merr(f"{loc}.plan.{key} 必须是非负整数或 null")
            plan_repeat = plan.get("repeat")
            if plan_repeat is not None and (
                isinstance(plan_repeat, bool)
                or not isinstance(plan_repeat, int)
                or plan_repeat < 1
                or plan_repeat > MAX_REPEAT
            ):
                merr(f"{loc}.plan.repeat 必须是 1..{MAX_REPEAT} 的整数或 null")
            for key in ("target_name", "target_url", "formats"):
                if plan.get(key) is not None and not isinstance(plan.get(key), str):
                    merr(f"{loc}.plan.{key} 必须是字符串或 null")

        status = target.get("status")
        if status not in SUITE_TARGET_STATUSES:
            merr(f"{loc}.status 未知：{status!r}")
            status = "invalid"
        target_statuses.append(status)
        exit_code = target.get("exit_code")
        error = target.get("error")
        if error is not None and not isinstance(error, str):
            merr(f"{loc}.error 必须是字符串或 null")
        if status == "passed" and (isinstance(exit_code, bool) or exit_code != 0):
            merr(f"{loc} status=passed 时 exit_code 必须为 0")
        elif status == "failed" and (
            isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code not in (1, 2)
        ):
            merr(f"{loc} status=failed 时 exit_code 必须为 1 或 2")
        elif status == "interrupted" and (isinstance(exit_code, bool) or exit_code != 130):
            merr(f"{loc} status=interrupted 时 exit_code 必须为 130")
        elif status == "error" and (not _is_nonneg_int(exit_code)):
            merr(f"{loc} status=error 时 exit_code 必须是非负整数")
        elif status in ("skipped", "pending", "running") and exit_code is not None:
            merr(f"{loc} status={status} 时 exit_code 必须为 null")
        if status in ("error", "skipped") and (not isinstance(error, str) or not error.strip()):
            merr(f"{loc} status={status} 时 error 必须是非空说明")
        if status == "passed" and error is not None:
            merr(f"{loc} status=passed 时 error 必须为 null")
        if top_status != "running" and status in ("pending", "running"):
            pending_running = True
            merr(f"{loc} 最终 suite manifest 仍包含 status={status} 的目标")

        mrec = target.get("manifest")
        verification = target.get("verification")
        summary = target.get("summary")
        summary_totals_local: dict[str, int] | None = None

        if mrec is not None and not isinstance(mrec, dict):
            merr(f"{loc}.manifest 必须是文件记录对象或 null")
            mrec = None

        if status in ("passed", "failed"):
            if mrec is None:
                merr(f"{loc} status={status} 必须包含目标 manifest 文件记录")
        elif status == "interrupted":
            if mrec is None and (not isinstance(error, str) or not error.strip()):
                merr(f"{loc} status=interrupted 且无 manifest 时必须提供 error 说明")
        elif status == "error":
            if mrec is not None:
                merr(f"{loc} status=error 不应包含目标 manifest 文件记录")
        elif status == "skipped":
            if mrec is not None or verification is not None or summary is not None:
                merr(f"{loc} status=skipped 不应包含 manifest/verification/summary")
        elif status in ("pending", "running"):
            if mrec is not None or verification is not None or summary is not None:
                merr(f"{loc} status={status} 不应包含 manifest/verification/summary")

        if status in ("error", "skipped", "pending", "running"):
            if verification is not None:
                merr(f"{loc} status={status} 时 verification 必须为 null")
        if verification is not None and not isinstance(verification, dict):
            merr(f"{loc}.verification 必须是对象或 null")
        if mrec is not None and status in ("passed", "failed", "interrupted") and not isinstance(verification, dict):
            merr(f"{loc} 包含目标 manifest 时 verification 必须是校验快照对象")

        if mrec is not None:
            if isinstance(run_id, str) and isinstance(target_id, str):
                expected_rel = f"targets/{target_id}/{run_id}-manifest.json"
                if mrec.get("relative_path") != expected_rel:
                    merr(f"{loc}.manifest.relative_path 应为 {expected_rel!r}，实际 {mrec.get('relative_path')!r}")
            rel = mrec.get("relative_path")
            if not isinstance(rel, str) or rel not in by_rel:
                merr(f"{loc}.manifest 未在 suite artifacts 中找到对应文件记录")
                entry = None
            else:
                suite_rec, entry = by_rel[rel]
                claimed_manifests.add(rel)
                if _norm_art_record(suite_rec) != _norm_art_record(mrec):
                    merr(f"{loc}.manifest 与 suite artifacts 中同路径记录不一致")
                if suite_rec.get("role") != "target-manifest":
                    merr(f"{loc}.manifest 对应 artifacts 记录的 role 必须是 target-manifest")
                meta_ok = isinstance(entry, dict) and entry.get("status") == "ok"
                resolved = entry.get("resolved_path") if isinstance(entry, dict) else None
                if not meta_ok or not isinstance(resolved, str):
                    # check_record already recorded the specific artifact error.
                    pass
                else:
                    expected_status = status if status in ("passed", "failed", "interrupted") else None
                    nested_prefix = (
                        f"{_lineage_location_prefix}." if _lineage_location_prefix else ""
                    ) + f"targets[{tid_label}].manifest"
                    try:
                        nested = verify_manifest(
                            resolved,
                            signing_key=signing_key,
                            require_signature=require_signature,
                            require_status=expected_status,
                            check_lineage=bool(check_lineage),
                            lineage_root=lineage_root,
                            require_lineage_signature=bool(require_lineage_signature),
                            lineage_max_depth=int(lineage_max_depth),
                            _lineage_ctx=_lineage_ctx,
                            _lineage_depth=_lineage_depth,
                            _lineage_location_prefix=nested_prefix,
                        )
                    except OSError as exc:
                        merr(f"{loc} 目标 manifest 无法读取：{exc}")
                        nested = None
                    if nested is not None:
                        report["checked"] += nested["checked"]
                        report["passed"] += nested["passed"]
                        report["failed"] += nested["failed"]
                        for warn in nested.get("warnings", []):
                            report["warnings"].append(f"目标 {tid_label}：{warn}")
                        for art in nested.get("artifacts", []):
                            item = dict(art)
                            item["location"] = f"{loc}.{tid_label}." + str(art.get("location"))
                            nested_resolved = art.get("resolved_path")
                            if isinstance(nested_resolved, str):
                                try:
                                    item["relative_path"] = (
                                        Path(nested_resolved).resolve()
                                        .relative_to(manifest_dir.resolve())
                                        .as_posix()
                                    )
                                except ValueError:
                                    pass
                            report["artifacts"].append(item)
                        for err in nested.get("manifest_errors", []):
                            merr(f"目标 {tid_label} manifest：{err}")
                        for aerr in nested.get("artifact_errors", []):
                            item = dict(aerr)
                            item["location"] = f"{loc}.{tid_label}." + str(aerr.get("location"))
                            item["message"] = f"目标 {tid_label}：" + str(aerr.get("message"))
                            artifact_errors.append(item)
                        if not nested.get("ok"):
                            merr(f"目标 {tid_label} 的 manifest 校验失败")
                        if isinstance(verification, dict):
                            if verification.get("ok") is not True:
                                merr(f"{loc}.verification.ok 必须为 true（目标 manifest 校验通过时）")
                            if verification.get("manifest_sha256") != nested.get("manifest_sha256"):
                                merr(f"{loc}.verification.manifest_sha256 与目标 manifest 实际哈希不一致")
                            for ckey in ("checked", "passed", "failed"):
                                if ckey in verification and verification.get(ckey) != nested.get(ckey):
                                    merr(f"{loc}.verification.{ckey} 与嵌套校验结果不一致")
                        if nested.get("ok") and status in ("passed", "failed", "interrupted"):
                            try:
                                nested_manifest = json.loads(Path(resolved).read_text(encoding="utf-8"))
                                nested_summary = _extract_summary(nested_manifest)
                            except (OSError, ValueError, TypeError) as exc:
                                merr(f"{loc} 无法读取目标 manifest 汇总：{exc}")
                                nested_summary = None
                            if nested_summary is not None:
                                if summary is None:
                                    merr(f"{loc} 缺少目标 summary")
                                else:
                                    try:
                                        checked_summary = _validate_target_summary(summary, f"{loc}.summary", manifest_errors)
                                    except Exception:  # pragma: no cover - defensive
                                        checked_summary = None
                                    if checked_summary is not None:
                                        expected_pairs = {
                                            key: nested_summary.get(key) for key in _TARGET_SUMMARY_TASK_KEYS
                                        }
                                        actual_pairs = {
                                            key: summary.get(key) for key in _TARGET_SUMMARY_TASK_KEYS
                                        }
                                        if expected_pairs != actual_pairs:
                                            merr(f"{loc}.summary 计数与目标 manifest 不一致")
                                        if abs(float(summary.get("pass_rate_percent", 0)) -
                                               float(nested_summary.get("pass_rate_percent", 0))) > 0.06:
                                            merr(f"{loc}.summary.pass_rate_percent 与目标 manifest 不一致")
                                        if summary.get("repeat_count", 1) != nested_summary.get("repeat_count", 1):
                                            merr(f"{loc}.summary.repeat_count 与目标 manifest 不一致")
                                        nested_flaky = nested_summary.get("flaky_tasks", 0)
                                        nested_stable = nested_summary.get(
                                            "stable_tasks", nested_summary["total"] - nested_flaky
                                        )
                                        if summary.get("flaky_tasks", 0) != nested_flaky:
                                            merr(f"{loc}.summary.flaky_tasks 与目标 manifest 不一致")
                                        if summary.get(
                                            "stable_tasks",
                                            summary["total"] - summary.get("flaky_tasks", 0),
                                        ) != nested_stable:
                                            merr(f"{loc}.summary.stable_tasks 与目标 manifest 不一致")
                                        summary_totals_local = checked_summary
                                        for key in _TARGET_SUMMARY_TASK_KEYS:
                                            task_totals[key] += checked_summary[key]
                            elif summary is not None:
                                merr(f"{loc} 目标 manifest 缺少可核对汇总")
            if status == "passed" and summary is None:
                merr(f"{loc} status=passed 必须包含 summary")
        else:
            if verification is not None:
                merr(f"{loc} 无目标 manifest 时 verification 必须为 null")
            if summary is not None:
                if status in ("error", "skipped", "pending", "running", "interrupted"):
                    merr(f"{loc} 无目标 manifest 时 summary 必须为 null")
            if status == "interrupted" and verification is not None:
                merr(f"{loc} 无目标 manifest 时 verification 必须为 null")
            if status == "interrupted" and summary is not None:
                merr(f"{loc} 无目标 manifest 时 summary 必须为 null")

    # Every target-manifest artifact must be claimed by exactly one target record.
    extra_manifests = sorted(target_manifest_roles - claimed_manifests)
    if extra_manifests:
        merr("存在未被 targets 引用的 target-manifest 产物：" + ", ".join(extra_manifests))

    # Final suite manifest must carry exactly one summary artifact.
    if len(summary_roles) > 1:
        merr("suite manifest 只能包含一个 summary 产物记录")
    if top_status != "running" and len(summary_roles) != 1:
        merr("最终 suite manifest 必须包含且仅包含一个 summary 产物记录")
    if top_status != "running" and summary_roles:
        manifest_name = manifest_path.name
        if manifest_name.endswith("-manifest.json"):
            expected_summary_name = manifest_name[: -len("-manifest.json")] + ".md"
            if not summary_roles[0].endswith("/" + expected_summary_name) and summary_roles[0] != expected_summary_name:
                merr(f"summary 产物文件名应为 {expected_summary_name!r}，实际 {summary_roles[0]!r}")

    selected_suite_formats = set(effective_formats.split(","))
    manifest_name = manifest_path.name
    if manifest_name.endswith("-manifest.json"):
        report_stem = manifest_name[: -len("-manifest.json")]
    else:
        run_id_value = manifest.get("run_id")
        if isinstance(run_id_value, str) and run_id_value:
            report_stem = (
                run_id_value
                if run_id_value.startswith("suite-")
                else f"suite-{run_id_value}"
            )
        else:
            report_stem = ""
    for role, fmt, suffix, role_paths in (
        ("html", "html", ".html", html_roles),
        ("junit", "junit", "-junit.xml", junit_roles),
        ("sarif", "sarif", ".sarif", sarif_roles),
    ):
        if fmt in selected_suite_formats:
            if len(role_paths) > 1:
                merr(f"suite manifest 只能包含一个 {role} 产物记录")
            if top_status != "running" and len(role_paths) != 1:
                merr(
                    f"最终 suite manifest 已启用 {fmt} 格式，"
                    f"必须包含且仅包含一个 {role} 产物记录"
                )
            if top_status != "running" and role_paths and report_stem:
                expected_report_name = report_stem + suffix
                if (
                    not role_paths[0].endswith("/" + expected_report_name)
                    and role_paths[0] != expected_report_name
                ):
                    merr(
                        f"{role} 产物文件名应为 {expected_report_name!r}，"
                        f"实际 {role_paths[0]!r}"
                    )
        elif role_paths:
            merr(f"suite manifest 未启用 {fmt} 格式，不应包含 {role} 产物记录")

    baseline_key_present = "suite_baseline" in manifest
    baseline_value = manifest.get("suite_baseline")
    baseline_active = False
    baseline_gate_failed = False
    if not baseline_key_present:
        if version_tuple is not None and version_tuple >= (0, 30, 0):
            merr("0.30.0 及之后的 suite manifest 必须包含 suite_baseline")
    elif baseline_value is None:
        pass
    elif not isinstance(baseline_value, dict):
        merr("suite_baseline 必须是对象或 null")
    else:
        baseline_active = True
        baseline_obj_ok = True
        try:
            validate_suite_baseline_manifest_object(baseline_value)
        except ValueError as exc:
            merr(f"suite_baseline 无效：{exc}")
            baseline_obj_ok = False
        if baseline_value.get("passed") is False:
            baseline_gate_failed = True
        if len(baseline_snapshot_roles) > 1:
            merr("suite manifest 只能包含一个 baseline-snapshot 产物记录")
        if top_status != "running" and len(baseline_snapshot_roles) != 1:
            merr(
                "最终 suite manifest 已启用基线回归，"
                "必须包含且仅包含一个 baseline-snapshot 产物记录"
            )
        expected_snapshot_name = (
            report_stem + "-baseline.json" if report_stem else None
        )
        if baseline_snapshot_roles and expected_snapshot_name:
            if (
                not baseline_snapshot_roles[0].endswith("/" + expected_snapshot_name)
                and baseline_snapshot_roles[0] != expected_snapshot_name
            ):
                merr(
                    f"baseline-snapshot 产物文件名应为 {expected_snapshot_name!r}，"
                    f"实际 {baseline_snapshot_roles[0]!r}"
                )
        if baseline_obj_ok and expected_snapshot_name is not None:
            if baseline_value.get("snapshot_file") != expected_snapshot_name:
                merr(
                    f"suite_baseline.snapshot_file 应为 {expected_snapshot_name!r}，"
                    f"实际 {baseline_value.get('snapshot_file')!r}"
                )
        if len(baseline_snapshot_roles) == 1:
            rel = baseline_snapshot_roles[0]
            pair = by_rel.get(rel)
            snapshot_path: Path | None = None
            if pair is not None:
                _rec, entry = pair
                if isinstance(entry, dict) and isinstance(entry.get("resolved_path"), str):
                    snapshot_path = Path(entry["resolved_path"])
                else:
                    snapshot_path = manifest_dir / rel
            if snapshot_path is None or not snapshot_path.is_file():
                merr("baseline-snapshot 产物文件不存在或无法定位")
            else:
                try:
                    snapshot_obj = json.loads(snapshot_path.read_text(encoding="utf-8"))
                    validate_snapshot_payload(snapshot_obj)
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    merr(f"baseline-snapshot 内容无效：{exc}")
                    snapshot_obj = None
                if snapshot_obj is not None and baseline_obj_ok:
                    if baseline_value.get("baseline_run_id") != snapshot_obj.get("source_run_id"):
                        merr("suite_baseline.baseline_run_id 与基线快照不一致")
                    if baseline_value.get("source_manifest_sha256") != snapshot_obj.get(
                        "source_manifest_sha256"
                    ):
                        merr("suite_baseline.source_manifest_sha256 与基线快照不一致")
                    if top_status != "running":
                        try:
                            expected_baseline = evaluate_suite_baseline(
                                snapshot_obj,
                                manifest_dir,
                                manifest,
                                fail_on_new=baseline_value["fail_on_new"],
                                snapshot_file=expected_snapshot_name or baseline_value["snapshot_file"],
                            )
                        except (OSError, ValueError) as exc:
                            merr(f"suite_baseline 无法按基线快照重新计算：{exc}")
                        else:
                            if baseline_value != expected_baseline:
                                merr("suite_baseline 与基线快照/当前合并报告重新计算结果不一致")
    if not baseline_active and baseline_snapshot_roles:
        merr("suite manifest 未启用基线回归，不应包含 baseline-snapshot 产物记录")

    # Top-level status/exit consistency across targets and the aggregate suite gate.
    gate_summary = manifest.get("summary")
    gate_recomputed_passed: bool | None = None
    if gate_present and gate_thresholds is not None and isinstance(gate_summary, dict):
        gate_inputs_ok = (
            _is_nonneg_int(gate_summary.get("tasks_vulnerable"))
            and _is_nonneg_int(gate_summary.get("targets_allowed_failures"))
            and isinstance(gate_summary.get("pass_rate_percent"), (int, float))
            and not isinstance(gate_summary.get("pass_rate_percent"), bool)
            and (
                gate_thresholds.get("max_flaky") is None
                or _is_nonneg_int(gate_summary.get("tasks_flaky"))
            )
        )
        if gate_inputs_ok:
            gate_recomputed_passed = _evaluate_suite_gate(gate_thresholds, gate_summary)["passed"]
    if gate_present and gate_recomputed_passed is None and isinstance(suite_gate, dict):
        if isinstance(suite_gate.get("passed"), bool):
            gate_recomputed_passed = suite_gate["passed"]
    blocking_targets = [
        t for t in targets if isinstance(t, dict) and t.get("allow_failure") is not True
    ]
    blocking_statuses = [t.get("status") for t in blocking_targets]
    if top_status == "passed":
        if any(status == "interrupted" for status in target_statuses):
            merr("存在 interrupted 目标时 suite status 必须为 interrupted")
        if any(status == "invalid" for status in target_statuses):
            merr("status=passed 但存在非法目标记录")
        if any(status != "passed" for status in blocking_statuses):
            merr("status=passed 要求所有阻断目标（allow_failure=false）均为 passed")
        if gate_present and gate_recomputed_passed is False:
            merr("status=passed 但 suite_gate 未通过")
        if baseline_gate_failed:
            merr("status=passed 但 suite_baseline 未通过")
        for t in targets:
            if not isinstance(t, dict) or t.get("allow_failure") is not True:
                continue
            if t.get("status") not in ("passed", "failed", "error"):
                merr(
                    "status=passed 时 allow_failure=true 的目标必须已执行完成"
                    "（passed/failed/error）"
                )
    elif top_status == "failed":
        if any(status == "interrupted" for status in target_statuses):
            merr("存在 interrupted 目标时 suite status 必须为 interrupted")
        has_blocking_failure = any(
            status in ("failed", "error") for status in blocking_statuses
        )
        gate_failed = gate_present and gate_recomputed_passed is False
        baseline_failed = baseline_active and baseline_gate_failed
        if not has_blocking_failure and not gate_failed and not baseline_failed:
            merr(
                "status=failed 但既没有阻断（allow_failure=false）的 failed/error 目标，"
                "suite_gate 与 suite_baseline 也未失败"
            )
        has_exit2 = any(
            status == "error"
            or (status == "failed" and t.get("exit_code") == 2)
            for t, status in zip(blocking_targets, blocking_statuses)
        )
        expected_exit = 2 if has_exit2 else 1
        if top_exit != expected_exit:
            merr(f"suite exit_code 应为 {expected_exit}，实际 {top_exit!r}")
    elif top_status == "interrupted":
        if "interrupted" not in target_statuses:
            merr("status=interrupted 但没有任何 interrupted 目标")
        if top_exit != 130:
            merr("status=interrupted 时 exit_code 必须为 130")
    elif top_status == "running":
        if top_exit is not None:
            merr("status=running 时 exit_code 必须为 null")

    # Aggregate summary consistency.
    summary = manifest.get("summary")
    if not isinstance(summary, dict):
        merr("summary 必须是对象")
    else:
        has_allow_fields = any(
            isinstance(t, dict) and "allow_failure" in t for t in targets
        )
        summary_has_allow_keys = any(
            key in summary for key in ("targets_allow_failure", "targets_allowed_failures")
        )
        legacy_allow_optional = (
            set()
            if has_allow_fields or summary_has_allow_keys
            else {"targets_allow_failure", "targets_allowed_failures"}
        )
        for key in _SUITE_SUMMARY_KEYS:
            if key == "pass_rate_percent":
                continue
            if key in legacy_allow_optional and key not in summary:
                continue
            if not _is_nonneg_int(summary.get(key)):
                merr(f"summary.{key} 必须是非负整数")
        target_counts = {
            "targets_total": len(targets),
            "targets_pending": sum(1 for s in target_statuses if s == "pending"),
            "targets_running": sum(1 for s in target_statuses if s == "running"),
            "targets_passed": sum(1 for s in target_statuses if s == "passed"),
            "targets_failed": sum(1 for s in target_statuses if s == "failed"),
            "targets_interrupted": sum(1 for s in target_statuses if s == "interrupted"),
            "targets_skipped": sum(1 for s in target_statuses if s == "skipped"),
            "targets_error": sum(1 for s in target_statuses if s == "error"),
            "targets_allow_failure": sum(
                1 for t in targets if isinstance(t, dict) and t.get("allow_failure") is True
            ),
            "targets_allowed_failures": sum(
                1
                for t in targets
                if isinstance(t, dict)
                and t.get("allow_failure") is True
                and t.get("status") in ("failed", "error")
            ),
        }
        for key, expected in target_counts.items():
            if key in legacy_allow_optional and key not in summary:
                continue
            if summary.get(key) != expected:
                merr(f"summary.{key} 应为 {expected}，实际 {summary.get(key)!r}")
        for key in ("tasks_total", "tasks_vulnerable", "tasks_blocked", "tasks_error", "tasks_skipped"):
            actual_key = key.replace("tasks_", "")
            if summary.get(key) != task_totals[actual_key]:
                merr(f"summary.{key} 应为 {task_totals[actual_key]}，实际 {summary.get(key)!r}")
        tasks_ok = all(_is_nonneg_int(summary.get(k)) for k in ("tasks_total", "tasks_error", "tasks_skipped", "tasks_blocked"))
        if tasks_ok:
            total = summary["tasks_total"]
            if sum(summary[k] for k in ("tasks_vulnerable", "tasks_blocked", "tasks_error", "tasks_skipped")) != total:
                merr("summary 的 vulnerable/blocked/error/skipped 之和必须等于 tasks_total")
            executed = total - summary["tasks_skipped"] - summary["tasks_error"]
            expected_rate = round(summary["tasks_blocked"] / executed * 100, 1) if executed > 0 else 0.0
            rate = summary.get("pass_rate_percent")
            if isinstance(rate, bool) or not isinstance(rate, (int, float)):
                merr("summary.pass_rate_percent 必须是数字")
            elif abs(float(rate) - expected_rate) > 0.06:
                merr(f"summary.pass_rate_percent 应为 {expected_rate}，实际 {rate!r}")
        repeat_summary_keys = ("tasks_repeat_max", "tasks_stable", "tasks_flaky")
        if any(key in summary for key in repeat_summary_keys):
            for key in repeat_summary_keys:
                if not _is_nonneg_int(summary.get(key)):
                    merr(f"summary.{key} 必须是非负整数")
            expected_repeat_max = 1
            expected_stable = 0
            expected_flaky = 0
            for target in targets:
                if not isinstance(target, dict):
                    continue
                target_summary = target.get("summary")
                if not isinstance(target_summary, dict):
                    continue
                target_repeat = target_summary.get("repeat_count", 1)
                if (
                    isinstance(target_repeat, int)
                    and not isinstance(target_repeat, bool)
                    and target_repeat >= 1
                ):
                    expected_repeat_max = max(expected_repeat_max, target_repeat)
                target_stable = target_summary.get("stable_tasks")
                target_flaky = target_summary.get("flaky_tasks")
                if _is_nonneg_int(target_stable) and _is_nonneg_int(target_flaky):
                    expected_stable += target_stable
                    expected_flaky += target_flaky
            for key, expected in (
                ("tasks_repeat_max", expected_repeat_max),
                ("tasks_stable", expected_stable),
                ("tasks_flaky", expected_flaky),
            ):
                if summary.get(key) != expected:
                    merr(f"summary.{key} 应为 {expected}，实际 {summary.get(key)!r}")
        suite_repeat = manifest.get("repeat")
        if suite_repeat is not None:
            if (
                isinstance(suite_repeat, bool)
                or not isinstance(suite_repeat, int)
                or suite_repeat < 1
                or suite_repeat > MAX_REPEAT
            ):
                merr(f"repeat 必须是 1..{MAX_REPEAT} 的整数")
            else:
                for target in targets:
                    if not isinstance(target, dict):
                        continue
                    target_plan = target.get("plan")
                    if not isinstance(target_plan, dict):
                        continue
                    plan_repeat = target_plan.get("repeat", 1)
                    if plan_repeat != suite_repeat:
                        merr(
                            f"目标 {target.get('id')!r} 的 plan.repeat={plan_repeat!r} "
                            f"与 suite repeat={suite_repeat} 不一致"
                        )
        if gate_present and isinstance(suite_gate, dict) and gate_thresholds is not None:
            gate_inputs_ok = (
                _is_nonneg_int(summary.get("tasks_vulnerable"))
                and _is_nonneg_int(summary.get("targets_allowed_failures"))
                and isinstance(summary.get("pass_rate_percent"), (int, float))
                and not isinstance(summary.get("pass_rate_percent"), bool)
                and (
                    gate_thresholds.get("max_flaky") is None
                    or _is_nonneg_int(summary.get("tasks_flaky"))
                )
            )
            if gate_inputs_ok:
                expected_gate = _evaluate_suite_gate(gate_thresholds, summary)
                if suite_gate.get("passed") != expected_gate["passed"]:
                    merr("suite_gate.passed 与汇总指标重新计算结果不一致")
                if suite_gate.get("failures") != expected_gate["failures"]:
                    merr("suite_gate.failures 与汇总指标重新计算结果不一致")
        if pending_running and top_status != "running":
            merr("最终 suite summary 不应包含 pending/running 目标")