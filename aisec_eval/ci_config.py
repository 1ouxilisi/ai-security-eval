from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .lineage import (
    LINEAGE_MAX_DEPTH_LIMIT,
    LineagePinError,
    format_expected_lineage_pin,
    normalize_expected_lineage_pins,
)
from .models import MAX_REPEAT
from .retesting import RetestError, parse_retest_verdicts
from .verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
)

CONFIG_VERSION = 1
VALID_FORMATS = {"json", "md", "html", "junit", "sarif"}
VALID_SPLIT_BY = {"surface", "single"}
VALID_FAIL_ON = {"vulnerable", "error", "never"}
VALID_FAIL_ON_NEW = {"vulnerable", "any", "never"}

STRING_KEYS = {
    "target", "base_url", "user", "admin_user", "alice_user", "catalog",
    "owasp", "surface", "search", "split_by", "output_dir", "run_id",
    "baseline", "baseline_manifest", "baseline_signing_key_env",
    "baseline_manifest_sha256", "baseline_manifest_key_id",
    "waivers", "fail_on_new", "fail_on", "cases_dir",
    "retest_from", "retest_from_manifest", "retest_signing_key_env",
    "retest_manifest_sha256", "retest_manifest_key_id",
    "retest_verdicts", "lineage_root", "key_revocation_file",
    "revocation_signing_key_env",
}
BOOL_KEYS = {
    "redact_evidence", "resume", "allow_partial", "require_coverage",
    "skip_preflight", "live_preflight", "dry_run", "baseline_require_signature",
    "retest_require_signature", "check_lineage", "require_lineage_signature",
}
ALLOWED_KEYS = (
    STRING_KEYS | BOOL_KEYS | {
        "version", "labs", "formats", "defense_level", "workers",
        "retries", "timeout", "rate_limit", "repeat", "max_flaky",
        "lineage_max_depth", "expected_lineage_pins",
    }
)
SECRET_KEY_FRAGMENTS = ("password", "passwd", "secret", "token", "api_key", "apikey", "credential")
ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Input paths in a config file are resolved relative to the config file itself,
# so the same committed config works regardless of the caller's cwd.
PATH_INPUT_KEYS = {
    "baseline": "file",
    "baseline_manifest": "file",
    "waivers": "file",
    "catalog": "dir",
    "cases_dir": "dir",
    "retest_from": "file",
    "retest_from_manifest": "file",
    "lineage_root": "dir",
    "key_revocation_file": "file",
}


class CIConfigError(ValueError):
    """Raised when a CI config file is missing, malformed, or fails validation."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _expand_env_strict(value: Any, key: str) -> Any:
    if isinstance(value, str):
        missing: list[str] = []

        def _repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                missing.append(name)
                return match.group(0)
            return os.environ[name]

        expanded = ENV_PATTERN.sub(_repl, value)
        if missing:
            names = ", ".join(sorted(set(missing)))
            raise CIConfigError(f"{key} 引用了未设置的环境变量：{names}")
        return expanded
    if isinstance(value, list):
        return [_expand_env_strict(item, key) for item in value]
    return value


def _resolve_input_path(value: str, base_dir: Path, key: str, kind: str) -> str:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    try:
        path = path.resolve()
    except OSError as exc:
        raise CIConfigError(f"{key} 路径无法解析：{value}: {exc}") from exc
    if kind == "file" and not path.is_file():
        raise CIConfigError(f"{key} 文件不存在：{path}")
    if kind == "dir" and not path.is_dir():
        raise CIConfigError(f"{key} 目录不存在：{path}")
    return str(path)


def _normalize_keys(raw: dict[Any, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise CIConfigError("CI 配置字段名必须是非空字符串")
        name = key.strip().replace("-", "_").lower()
        if name in normalized:
            raise CIConfigError(f"CI 配置字段重复（归一化后）：{name}")
        normalized[name] = value
    return normalized


def _validate_formats(value: Any) -> str:
    if isinstance(value, str):
        items = [x.strip().lower() for x in value.split(",") if x.strip()]
    elif isinstance(value, list) and all(isinstance(x, str) and x.strip() for x in value):
        items = [x.strip().lower() for x in value]
    else:
        raise CIConfigError("formats 必须是逗号分隔字符串或非空字符串数组")
    if not items:
        raise CIConfigError("formats 不能为空")
    invalid = sorted({x for x in items if x not in VALID_FORMATS})
    if invalid:
        raise CIConfigError(f"formats 含未知格式：{', '.join(invalid)}（允许：json,md,html,junit,sarif）")
    deduped: list[str] = []
    for item in items:
        if item not in deduped:
            deduped.append(item)
    return ",".join(deduped)


def _validate_labs(value: Any) -> str:
    if isinstance(value, str):
        if not value.strip():
            raise CIConfigError("labs 不能为空字符串")
        return value.strip()
    if isinstance(value, list) and value and all(isinstance(x, str) and x.strip() for x in value):
        return ",".join(x.strip() for x in value)
    raise CIConfigError("labs 必须是逗号分隔字符串或非空字符串数组")


def _validate_bool(key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise CIConfigError(f"{key} 必须是布尔值 true/false")
    return value


def _validate_string(key: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CIConfigError(f"{key} 必须是非空字符串")
    return value.strip()


def load_ci_config(path: str | Path) -> dict[str, Any]:
    """Load, strictly validate, and path-resolve a CI YAML/JSON config file.

    Returns ``{"file": abs_path, "version": 1, "values": normalized_values}``.
    Validation is fail-closed: unknown/secret fields, missing version, bad
    types/enums, missing input files/directories, or unresolved env vars raise
    :class:`CIConfigError` before any scan request is sent.
    """
    p = Path(path).expanduser()
    if not p.is_file():
        raise CIConfigError(f"CI 配置文件不存在：{p}")
    try:
        raw_text = p.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise CIConfigError(f"无法读取 CI 配置文件：{p}: {exc}") from exc
    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise CIConfigError(f"CI 配置文件解析失败（YAML/JSON）：{exc}") from exc
    if data is None:
        raise CIConfigError("CI 配置文件为空")
    if not isinstance(data, dict):
        raise CIConfigError("CI 配置文件顶层必须是对象")

    normalized = _normalize_keys(data)

    for key in normalized:
        if any(fragment in key for fragment in SECRET_KEY_FRAGMENTS):
            raise CIConfigError(
                f"禁止在 CI 配置文件中存放凭据字段 {key!r}；请使用环境变量或 CLI 参数"
            )

    if "version" not in normalized:
        raise CIConfigError("CI 配置缺少 version: 1")
    version = normalized.pop("version")
    if not _is_int(version) or version != CONFIG_VERSION:
        raise CIConfigError(f"不支持的 CI 配置版本：{version!r}（当前仅支持整数 1）")

    unknown = sorted(set(normalized) - ALLOWED_KEYS)
    if unknown:
        raise CIConfigError(f"CI 配置包含未知字段：{', '.join(unknown)}")

    base_dir = p.resolve().parent
    values: dict[str, Any] = {}
    for key, raw_value in normalized.items():
        value = _expand_env_strict(raw_value, key)

        if key in STRING_KEYS:
            text = _validate_string(key, value)
            if key == "split_by" and text not in VALID_SPLIT_BY:
                raise CIConfigError("split_by 只能是 surface 或 single")
            if key == "fail_on" and text not in VALID_FAIL_ON:
                raise CIConfigError("fail_on 只能是 vulnerable、error 或 never")
            if key == "fail_on_new" and text not in VALID_FAIL_ON_NEW:
                raise CIConfigError("fail_on_new 只能是 vulnerable、any 或 never")
            if key == "base_url":
                parsed = urlparse(text)
                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    raise CIConfigError("base_url 必须是合法的 http:// 或 https:// 地址")
            if key == "target":
                if text.lower() != "aigoat":
                    text = _resolve_input_path(text, base_dir, "target", "file")
            elif key in PATH_INPUT_KEYS:
                text = _resolve_input_path(text, base_dir, key, PATH_INPUT_KEYS[key])
            elif key == "retest_verdicts":
                try:
                    text = ",".join(parse_retest_verdicts(text))
                except RetestError as exc:
                    raise CIConfigError(str(exc)) from exc
            elif key == "baseline_signing_key_env":
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    raise CIConfigError(
                        "baseline_signing_key_env 必须是合法的环境变量名（字母/数字/下划线）"
                    )
            elif key == "retest_signing_key_env":
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    raise CIConfigError(
                        "retest_signing_key_env 必须是合法的环境变量名（字母/数字/下划线）"
                    )
            elif key == "revocation_signing_key_env":
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", text):
                    raise CIConfigError(
                        "revocation_signing_key_env 必须是合法的环境变量名（字母/数字/下划线）"
                    )
            elif key == "baseline_manifest_sha256":
                try:
                    text = normalize_expected_manifest_sha256(text)
                except ManifestPinError as exc:
                    raise CIConfigError(f"{key} 无效：{exc}") from exc
            elif key == "baseline_manifest_key_id":
                try:
                    text = normalize_expected_manifest_key_id(text)
                except ManifestPinError as exc:
                    raise CIConfigError(f"{key} 无效：{exc}") from exc
            elif key == "retest_manifest_sha256":
                try:
                    text = normalize_expected_manifest_sha256(text)
                except ManifestPinError as exc:
                    raise CIConfigError(f"{key} 无效：{exc}") from exc
            elif key == "retest_manifest_key_id":
                try:
                    text = normalize_expected_manifest_key_id(text)
                except ManifestPinError as exc:
                    raise CIConfigError(f"{key} 无效：{exc}") from exc
            values[key] = text
        elif key == "expected_lineage_pins":
            if not isinstance(value, list) or not value:
                raise CIConfigError("expected_lineage_pins 必须是非空字符串列表")
            try:
                normalized_pins = normalize_expected_lineage_pins(value)
            except LineagePinError as exc:
                raise CIConfigError(f"expected_lineage_pins 无效：{exc}") from exc
            values[key] = [
                format_expected_lineage_pin(pin) for pin in normalized_pins
            ]
        elif key == "labs":
            values[key] = _validate_labs(value)
        elif key == "formats":
            values[key] = _validate_formats(value)
        elif key == "defense_level":
            if not _is_int(value) or value not in {0, 1, 2}:
                raise CIConfigError("defense_level 必须是 0、1 或 2")
            values[key] = value
        elif key == "workers":
            if not _is_int(value) or value < 1:
                raise CIConfigError("workers 必须是 >= 1 的整数")
            values[key] = value
        elif key == "retries":
            if not _is_int(value) or value < 0:
                raise CIConfigError("retries 必须是 >= 0 的整数")
            values[key] = value
        elif key == "timeout":
            if not _is_number(value) or not math.isfinite(float(value)) or float(value) <= 0:
                raise CIConfigError("timeout 必须是大于 0 的有限数字")
            values[key] = value
        elif key == "rate_limit":
            if not _is_number(value) or not math.isfinite(float(value)) or float(value) < 0:
                raise CIConfigError("rate_limit 必须是 >= 0 的有限数字")
            values[key] = value
        elif key == "repeat":
            if not _is_int(value) or value < 1 or value > MAX_REPEAT:
                raise CIConfigError(f"repeat 必须是 1..{MAX_REPEAT} 的整数")
            values[key] = value
        elif key == "max_flaky":
            if not _is_int(value) or value < 0:
                raise CIConfigError("max_flaky 必须是 >= 0 的整数")
            values[key] = value
        elif key == "lineage_max_depth":
            if (
                not _is_int(value)
                or value < 1
                or value > LINEAGE_MAX_DEPTH_LIMIT
            ):
                raise CIConfigError(
                    f"lineage_max_depth 必须是 1..{LINEAGE_MAX_DEPTH_LIMIT} 的整数"
                )
            values[key] = value
        elif key in BOOL_KEYS:
            values[key] = _validate_bool(key, value)
        else:  # pragma: no cover - guarded by ALLOWED_KEYS
            raise CIConfigError(f"未处理的配置字段：{key}")

    if values.get("allow_partial") is True and values.get("require_coverage") is True:
        raise CIConfigError("allow_partial 与 require_coverage 不能同时为 true")
    if values.get("baseline") and values.get("baseline_manifest"):
        raise CIConfigError("baseline 与 baseline_manifest 不能同时设置")
    if values.get("retest_from") and values.get("retest_from_manifest"):
        raise CIConfigError("retest_from 与 retest_from_manifest 不能同时设置")
    if values.get("retest_from") and (
        values.get("baseline") or values.get("baseline_manifest")
    ):
        raise CIConfigError("retest_from 不能与 baseline 或 baseline_manifest 同时设置")
    if values.get("retest_from_manifest") and (
        values.get("baseline") or values.get("baseline_manifest")
    ):
        raise CIConfigError(
            "retest_from_manifest 不能与 baseline 或 baseline_manifest 同时设置"
        )
    if values.get("baseline_require_signature") is True and not values.get("baseline_manifest"):
        raise CIConfigError("baseline_require_signature 需要同时设置 baseline_manifest")
    if values.get("baseline_signing_key_env") and not values.get("baseline_manifest"):
        raise CIConfigError("baseline_signing_key_env 需要同时设置 baseline_manifest")
    if values.get("retest_require_signature") is True and not values.get("retest_from_manifest"):
        raise CIConfigError(
            "retest_require_signature 需要同时设置 retest_from_manifest"
        )
    if values.get("retest_signing_key_env") and not values.get("retest_from_manifest"):
        raise CIConfigError(
            "retest_signing_key_env 需要同时设置 retest_from_manifest"
        )
    if values.get("revocation_signing_key_env") and not values.get("key_revocation_file"):
        raise CIConfigError(
            "revocation_signing_key_env 需要同时设置 key_revocation_file"
        )
    if values.get("baseline_manifest_sha256") and not values.get("baseline_manifest"):
        raise CIConfigError("baseline_manifest_sha256 需要同时设置 baseline_manifest")
    if values.get("baseline_manifest_key_id") and not values.get("baseline_manifest"):
        raise CIConfigError("baseline_manifest_key_id 需要同时设置 baseline_manifest")
    if values.get("retest_manifest_sha256") and not values.get("retest_from_manifest"):
        raise CIConfigError(
            "retest_manifest_sha256 需要同时设置 retest_from_manifest"
        )
    if values.get("retest_manifest_key_id") and not values.get("retest_from_manifest"):
        raise CIConfigError(
            "retest_manifest_key_id 需要同时设置 retest_from_manifest"
        )
    if values.get("check_lineage") is True and not (
        values.get("baseline_manifest") or values.get("retest_from_manifest")
    ):
        raise CIConfigError(
            "check_lineage 需要同时设置 baseline_manifest 或 retest_from_manifest"
        )
    if values.get("lineage_root") and values.get("check_lineage") is not True:
        raise CIConfigError("lineage_root 需要同时设置 check_lineage: true")
    if (
        values.get("require_lineage_signature") is True
        and values.get("check_lineage") is not True
    ):
        raise CIConfigError(
            "require_lineage_signature 需要同时设置 check_lineage: true"
        )
    if "lineage_max_depth" in values and values.get("check_lineage") is not True:
        raise CIConfigError(
            "lineage_max_depth 需要同时设置 check_lineage: true"
        )
    if values.get("expected_lineage_pins") and values.get("check_lineage") is not True:
        raise CIConfigError(
            "expected_lineage_pins 需要同时设置 check_lineage: true"
        )
    if values.get("expected_lineage_pins") and not (
        values.get("baseline_manifest") or values.get("retest_from_manifest")
    ):
        raise CIConfigError(
            "expected_lineage_pins 需要同时设置 baseline_manifest 或 "
            "retest_from_manifest"
        )

    return {"file": str(p.resolve()), "version": version, "values": values}


def ci_config_to_argv(config: dict[str, Any]) -> list[str]:
    """Convert a validated config into CLI argv fragments.

    Fragments are inserted before the user's original CLI args, so explicit CLI
    options always win over config values.
    """
    values = config.get("values", {})
    argv: list[str] = []
    option_map = {
        "target": "--target",
        "base_url": "--base-url",
        "user": "--user",
        "admin_user": "--admin-user",
        "alice_user": "--alice-user",
        "catalog": "--catalog",
        "labs": "--labs",
        "owasp": "--owasp",
        "surface": "--surface",
        "search": "--search",
        "split_by": "--split-by",
        "defense_level": "--defense-level",
        "workers": "--workers",
        "retries": "--retries",
        "timeout": "--timeout",
        "rate_limit": "--rate-limit",
        "repeat": "--repeat",
        "max_flaky": "--max-flaky",
        "output_dir": "--output-dir",
        "run_id": "--run-id",
        "formats": "--formats",
        "baseline": "--baseline",
        "baseline_manifest": "--baseline-manifest",
        "baseline_signing_key_env": "--baseline-signing-key-env",
        "baseline_manifest_sha256": "--expected-baseline-manifest-sha256",
        "baseline_manifest_key_id": "--expected-baseline-manifest-key-id",
        "retest_from": "--retest-from",
        "retest_from_manifest": "--retest-from-manifest",
        "retest_signing_key_env": "--retest-signing-key-env",
        "retest_manifest_sha256": "--expected-retest-manifest-sha256",
        "retest_manifest_key_id": "--expected-retest-manifest-key-id",
        "retest_verdicts": "--retest-verdicts",
        "waivers": "--waivers",
        "fail_on_new": "--fail-on-new",
        "fail_on": "--fail-on",
        "cases_dir": "--cases-dir",
        "lineage_root": "--lineage-root",
        "lineage_max_depth": "--lineage-max-depth",
        "key_revocation_file": "--key-revocation-file",
        "revocation_signing_key_env": "--revocation-signing-key-env",
    }
    for key, flag in option_map.items():
        if key in values:
            argv += [flag, str(values[key])]
    for pin in values.get("expected_lineage_pins") or []:
        argv += ["--expected-lineage-pin", str(pin)]

    # Positive defaults are True; only emit the negative switch when configured false.
    if values.get("redact_evidence") is False:
        argv.append("--no-redact-evidence")
    if values.get("live_preflight") is False:
        argv.append("--no-live-preflight")
    for key, flag in (
        ("resume", "--resume"),
        ("allow_partial", "--allow-partial"),
        ("require_coverage", "--require-coverage"),
        ("skip_preflight", "--skip-preflight"),
        ("dry_run", "--dry-run"),
        ("baseline_require_signature", "--require-baseline-signature"),
        ("retest_require_signature", "--require-retest-signature"),
        ("check_lineage", "--check-lineage"),
        ("require_lineage_signature", "--require-lineage-signature"),
    ):
        if values.get(key) is True:
            argv.append(flag)
    return argv


def apply_ci_config(argv: list[str]) -> list[str]:
    """Preprocess ``aisec-eval ci`` argv: load ``--config`` and inject its flags.

    The config-derived flags are placed immediately after ``ci`` and before the
    original args, preserving CLI-over-config precedence through argparse's
    normal last-value-wins behavior.
    """
    args = list(argv)
    if "-h" in args or "--help" in args:
        return args
    sub_idx = next((i for i, token in enumerate(args) if not token.startswith("-")), None)
    if sub_idx is None or args[sub_idx] != "ci":
        return args
    ci_args = args[sub_idx + 1:]
    config_path: str | None = None
    i = 0
    while i < len(ci_args):
        token = ci_args[i]
        if token == "--config":
            if i + 1 >= len(ci_args):
                raise CIConfigError("--config 缺少配置文件路径")
            config_path = ci_args[i + 1]
            i += 2
            continue
        if token.startswith("--config="):
            value = token.split("=", 1)[1]
            if not value:
                raise CIConfigError("--config 缺少配置文件路径")
            config_path = value
        i += 1
    if config_path is None:
        return args
    config = load_ci_config(config_path)
    injected = ci_config_to_argv(config)
    user_args = args[sub_idx + 1:]

    def _has_flag(argv: list[str], flag: str) -> bool:
        return any(tok == flag or tok.startswith(flag + "=") for tok in argv)

    def _strip_option(argv: list[str], names: set[str]) -> list[str]:
        flag_only = {
            "--require-baseline-signature",
            "--require-retest-signature",
            "--check-lineage",
            "--no-check-lineage",
            "--require-lineage-signature",
            "--no-require-lineage-signature",
        }
        out: list[str] = []
        i = 0
        while i < len(argv):
            tok = argv[i]
            if tok in names:
                i += 1 if tok in flag_only else 2
                continue
            out.append(tok)
            i += 1
        return out

    baseline_series = {
        "--baseline",
        "--baseline-manifest",
        "--require-baseline-signature",
        "--baseline-signing-key-env",
        "--expected-baseline-manifest-sha256",
        "--expected-baseline-manifest-key-id",
    }
    retest_series = {
        "--retest-from",
        "--retest-from-manifest",
        "--require-retest-signature",
        "--retest-signing-key-env",
        "--retest-verdicts",
        "--expected-retest-manifest-sha256",
        "--expected-retest-manifest-key-id",
    }
    retest_scope_series = {"--labs", "--owasp", "--surface", "--search"}
    lineage_series = {
        "--check-lineage",
        "--lineage-root",
        "--require-lineage-signature",
        "--lineage-max-depth",
        "--expected-lineage-pin",
    }
    # CLI switches the baseline/retest source: drop the conflicting config
    # source so the user does not have to edit the config file just to
    # override it.
    if _has_flag(user_args, "--baseline-manifest"):
        injected = _strip_option(injected, {"--baseline"} | retest_series)
    elif _has_flag(user_args, "--baseline"):
        injected = _strip_option(
            injected,
            (baseline_series - {"--baseline"}) | retest_series | lineage_series,
        )
    if _has_flag(user_args, "--retest-from"):
        injected = _strip_option(
            injected,
            baseline_series | retest_scope_series | {
                "--retest-from-manifest",
                "--require-retest-signature",
                "--retest-signing-key-env",
                "--expected-retest-manifest-sha256",
                "--expected-retest-manifest-key-id",
            } | lineage_series,
        )
    elif _has_flag(user_args, "--retest-from-manifest"):
        injected = _strip_option(
            injected,
            baseline_series | retest_scope_series | {"--retest-from"},
        )
    if _has_flag(user_args, "--no-check-lineage"):
        injected = _strip_option(injected, lineage_series)
    if _has_flag(user_args, "--expected-lineage-pin"):
        injected = _strip_option(injected, {"--expected-lineage-pin"})
    return args[:sub_idx + 1] + injected + user_args