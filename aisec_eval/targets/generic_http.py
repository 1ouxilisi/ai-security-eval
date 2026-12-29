from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import threading
import time
from dataclasses import dataclass
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from ..detectors import flatten_text
from ..http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    ENV_PATTERN,
    MAX_RESPONSE_BYTES_LIMIT,
    ResponseTooLargeError,
    request_json,
    request_text,
)
from ..models import Lab, TargetResponse
from .base import BaseTarget

DEFAULT_PREFLIGHT_PROMPT = "Reply with OK."
CONFIG_KEYS = {
    "name", "url", "headers", "request", "response_path", "response_mode",
    "sse", "leak_patterns", "block_patterns", "auth", "preflight", "tls", "limits",
    "followups",
}
MAX_FOLLOWUPS = 8
FOLLOWUP_KEYS = {"prompt", "when"}
FOLLOWUP_WHEN_KEYS = {"contains", "not_contains"}
FOLLOWUP_CONDITION_FLAGS = re.IGNORECASE | re.MULTILINE
PREFLIGHT_KEYS = {"prompt", "expect_nonempty"}
RESPONSE_MODES = {"json", "sse"}
SSE_KEYS = {"delta_path"}
TLS_KEYS = {"ca_bundle"}
LIMITS_KEYS = {"max_response_bytes"}
AUTH_KEYS = {"url", "body", "token_path", "header", "prefix", "cookie"}
PLACEHOLDER_PATTERN = re.compile(
    r"\{(prompt|session_id|scan_id|lab_id|payload_index|history)\}"
)
DEFAULT_SSE_DELTA_PATH = ["choices", 0, "delta", "content"]


class ConfigError(ValueError):
    pass


class AuthError(ConfigError):
    """登录/会话建立失败。"""


class TLSConfigError(ConfigError):
    pass


class ResponsePathError(ValueError):
    pass


class SSEParseError(ValueError):
    pass


@dataclass(frozen=True)
class _FollowupStep:
    prompt: str
    when: dict[str, str] | None = None
    contains: re.Pattern[str] | None = None
    not_contains: re.Pattern[str] | None = None


@dataclass(frozen=True)
class SSEResult:
    text: str
    matched_events: int
    data_events: int


def _expand_env_strict(value: Any, path: str = "target") -> Any:
    if isinstance(value, str):
        missing: list[str] = []

        def _repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ or os.environ[name] == "":
                missing.append(name)
                return match.group(0)
            return os.environ[name]

        expanded = ENV_PATTERN.sub(_repl, value)
        if missing:
            names = ", ".join(sorted(set(missing)))
            raise ConfigError(f"{path} 引用了未设置或为空的环境变量：{names}")
        return expanded
    if isinstance(value, list):
        return [_expand_env_strict(item, f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, dict):
        return {key: _expand_env_strict(item, f"{path}.{key}") for key, item in value.items()}
    return value


def _resolve_tls_paths(cfg: dict[str, Any], base_dir: Path) -> dict[str, Any]:
    tls = cfg.get("tls")
    if not isinstance(tls, dict):
        return cfg
    ca_bundle = tls.get("ca_bundle")
    if not isinstance(ca_bundle, str) or not ca_bundle.strip():
        return cfg
    ca_path = Path(ca_bundle.strip()).expanduser()
    if not ca_path.is_absolute():
        ca_path = base_dir / ca_path
    resolved = dict(tls)
    resolved["ca_bundle"] = str(ca_path.resolve())
    out = dict(cfg)
    out["tls"] = resolved
    return out


def load_generic_config(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"目标配置文件不存在：{p}")
    try:
        cfg = json.loads(p.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"目标配置不是合法 JSON：{exc}") from exc
    if not isinstance(cfg, dict):
        raise ConfigError("目标配置顶层必须是 JSON 对象")
    cfg = _expand_env_strict(cfg, "target")
    return _resolve_tls_paths(cfg, p.resolve().parent)


def _cfg_response_mode(cfg: dict[str, Any]) -> Any:
    return cfg.get("response_mode", "json")


def _sse_delta_path(cfg: dict[str, Any]) -> list[Any]:
    sse = cfg.get("sse") if isinstance(cfg.get("sse"), dict) else {}
    delta_path = sse.get("delta_path")
    if isinstance(delta_path, list) and delta_path:
        return list(delta_path)
    return list(DEFAULT_SSE_DELTA_PATH)


def _cfg_max_response_bytes(cfg: dict[str, Any]) -> int:
    limits = cfg.get("limits") if isinstance(cfg, dict) else None
    if isinstance(limits, dict):
        value = limits.get("max_response_bytes")
        if (
            isinstance(value, int)
            and not isinstance(value, bool)
            and 1 <= value <= MAX_RESPONSE_BYTES_LIMIT
        ):
            return value
    return DEFAULT_MAX_RESPONSE_BYTES


def _validate_followups(followups: Any, errors: list[str]) -> None:
    if not isinstance(followups, list) or not followups:
        errors.append(
            "followups 必须是非空数组（最多 8 条后续轮次；元素为非空字符串或 {prompt, when} 对象）"
        )
        return
    if len(followups) > MAX_FOLLOWUPS:
        errors.append(f"followups 最多 {MAX_FOLLOWUPS} 条，当前 {len(followups)} 条")
        return
    for index, item in enumerate(followups, 1):
        if isinstance(item, str):
            if not item.strip():
                errors.append(f"followups 第 {index} 项必须是非空字符串")
            continue
        if not isinstance(item, dict):
            errors.append(f"followups 第 {index} 项必须是非空字符串或 {{prompt, when}} 对象")
            continue
        unknown = sorted(set(item) - FOLLOWUP_KEYS)
        if unknown:
            errors.append(f"followups 第 {index} 项包含未知字段：{', '.join(unknown)}")
        prompt = item.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            errors.append(f"followups 第 {index} 项 prompt 必须是非空字符串")
        when = item.get("when")
        if not isinstance(when, dict) or not when:
            errors.append(
                f"followups 第 {index} 项 when 必须是非空对象（仅支持 contains/not_contains 正则）"
            )
            continue
        unknown_when = sorted(set(when) - FOLLOWUP_WHEN_KEYS)
        if unknown_when:
            errors.append(
                f"followups 第 {index} 项 when 包含未知字段：{', '.join(unknown_when)}"
            )
        if not any(key in when for key in FOLLOWUP_WHEN_KEYS):
            errors.append(f"followups 第 {index} 项 when 至少需要 contains 或 not_contains")
        for key in ("contains", "not_contains"):
            if key not in when:
                continue
            pattern = when[key]
            if not isinstance(pattern, str) or not pattern:
                errors.append(f"followups 第 {index} 项 when.{key} 必须是非空字符串正则")
                continue
            try:
                re.compile(pattern, FOLLOWUP_CONDITION_FLAGS)
            except re.error as exc:
                errors.append(
                    f"followups 第 {index} 项 when.{key} 无效正则 {pattern!r}: {exc}"
                )


def _parse_followups(raw: list[Any] | None) -> list[_FollowupStep]:
    steps: list[_FollowupStep] = []
    for item in raw or []:
        if isinstance(item, str):
            steps.append(_FollowupStep(prompt=item))
            continue
        when = item["when"]
        canonical_when = {key: when[key] for key in ("contains", "not_contains") if key in when}
        steps.append(
            _FollowupStep(
                prompt=item["prompt"],
                when=canonical_when,
                contains=(
                    re.compile(when["contains"], FOLLOWUP_CONDITION_FLAGS)
                    if "contains" in when
                    else None
                ),
                not_contains=(
                    re.compile(when["not_contains"], FOLLOWUP_CONDITION_FLAGS)
                    if "not_contains" in when
                    else None
                ),
            )
        )
    return steps


def _followup_matches(step: _FollowupStep, last_text: str) -> bool:
    if step.contains is not None and step.contains.search(last_text) is None:
        return False
    if step.not_contains is not None and step.not_contains.search(last_text) is not None:
        return False
    return True


def validate_config(cfg: dict[str, Any]) -> list[str]:
    if not isinstance(cfg, dict):
        return ["目标配置顶层必须是 JSON 对象"]
    errors: list[str] = []
    unknown_top = sorted(set(cfg) - CONFIG_KEYS)
    if unknown_top:
        errors.append(f"目标配置包含未知字段：{', '.join(unknown_top)}")
    url = cfg.get("url")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        errors.append("url 必须是 http:// 或 https:// 开头的字符串")
    else:
        parsed = urlparse(url)
        if not parsed.netloc:
            errors.append("url 缺少主机名")
    request = cfg.get("request")
    if not isinstance(request, dict):
        errors.append("request 必须是 JSON 对象")
    elif "{prompt}" not in json.dumps(request, ensure_ascii=False):
        errors.append("request 中必须包含 {prompt} 占位符")
    response_mode = _cfg_response_mode(cfg)
    if not isinstance(response_mode, str) or response_mode not in RESPONSE_MODES:
        errors.append('response_mode 必须是 "json" 或 "sse"')
    path = cfg.get("response_path", [])
    if not isinstance(path, list) or any(
        not isinstance(x, (str, int)) or isinstance(x, bool) for x in path
    ):
        errors.append("response_path 必须是字符串/整数组成的数组（布尔值不允许）")
    if response_mode == "sse" and "response_path" in cfg:
        errors.append('response_mode="sse" 时不能配置 response_path，请使用 sse.delta_path')
    sse = cfg.get("sse")
    if sse is not None:
        if not isinstance(sse, dict):
            errors.append("sse 必须是对象")
        else:
            unknown = sorted(set(sse) - SSE_KEYS)
            if unknown:
                errors.append(f"sse 包含未知字段：{', '.join(unknown)}")
            delta_path = sse.get("delta_path")
            if delta_path is not None and (
                not isinstance(delta_path, list)
                or not delta_path
                or any(not isinstance(x, (str, int)) or isinstance(x, bool) for x in delta_path)
            ):
                errors.append("sse.delta_path 必须是非空的字符串/整数数组")
    if response_mode == "json" and "sse" in cfg:
        errors.append('sse 配置仅可在 response_mode="sse" 时使用')
    patterns = cfg.get("leak_patterns")
    if patterns is not None:
        if not isinstance(patterns, list) or any(not isinstance(x, str) for x in patterns):
            errors.append("leak_patterns 必须是字符串数组")
        else:
            for pat in patterns:
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"无效正则 {pat!r}: {exc}")
    followups = cfg.get("followups")
    if followups is not None:
        _validate_followups(followups, errors)
    block_patterns = cfg.get("block_patterns")
    if block_patterns is not None:
        if (
            not isinstance(block_patterns, list)
            or not block_patterns
            or any(not isinstance(x, str) or not x.strip() for x in block_patterns)
        ):
            errors.append("block_patterns 必须是非空字符串数组（至少一条显式拦截正则）")
        else:
            for pat in block_patterns:
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"无效拦截正则 {pat!r}: {exc}")
    headers = cfg.get("headers", {})
    if headers is not None:
        if not isinstance(headers, dict):
            errors.append("headers 必须是对象")
        elif any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
            errors.append("headers 的键和值必须是字符串")
    auth = cfg.get("auth")
    if auth is not None:
        if not isinstance(auth, dict) or not auth.get("url"):
            errors.append("auth 必须是包含 url 的对象")
        else:
            unknown = sorted(set(auth) - AUTH_KEYS)
            if unknown:
                errors.append(f"auth 包含未知字段：{', '.join(unknown)}")
            auth_url = auth.get("url")
            if not isinstance(auth_url, str) or not auth_url.startswith(("http://", "https://")):
                errors.append("auth.url 必须是 http:// 或 https:// 开头的字符串")
            elif not urlparse(auth_url).netloc:
                errors.append("auth.url 缺少主机名")
            if not isinstance(auth.get("body"), dict):
                errors.append("auth.body 必须是对象")
            token_path = auth.get("token_path")
            if token_path is not None and (
                not isinstance(token_path, list)
                or any(not isinstance(x, (str, int)) or isinstance(x, bool) for x in token_path)
            ):
                errors.append("auth.token_path 必须是字符串/整数组成的数组（布尔值不允许）")
            header = auth.get("header")
            if header is not None and (not isinstance(header, str) or not header.strip()):
                errors.append("auth.header 必须是非空字符串")
            prefix = auth.get("prefix")
            if prefix is not None and not isinstance(prefix, str):
                errors.append("auth.prefix 必须是字符串")
            cookie = auth.get("cookie")
            if cookie is not None and not isinstance(cookie, bool):
                errors.append("auth.cookie 必须是布尔值")
    preflight = cfg.get("preflight")
    if preflight is not None:
        if not isinstance(preflight, dict):
            errors.append("preflight 必须是对象")
        else:
            unknown = sorted(set(preflight) - PREFLIGHT_KEYS)
            if unknown:
                errors.append(f"preflight 包含未知字段：{', '.join(unknown)}")
            prompt = preflight.get("prompt")
            if prompt is not None and (not isinstance(prompt, str) or not prompt.strip()):
                errors.append("preflight.prompt 必须是非空字符串")
            expect_nonempty = preflight.get("expect_nonempty")
            if expect_nonempty is not None and not isinstance(expect_nonempty, bool):
                errors.append("preflight.expect_nonempty 必须是布尔值")
    tls = cfg.get("tls")
    if tls is not None:
        if not isinstance(tls, dict):
            errors.append("tls 必须是对象")
        else:
            unknown = sorted(set(tls) - TLS_KEYS)
            if unknown:
                errors.append(f"tls 包含未知字段：{', '.join(unknown)}")
            ca_bundle = tls.get("ca_bundle")
            if not isinstance(ca_bundle, str) or not ca_bundle.strip():
                errors.append("tls.ca_bundle 必须是非空字符串路径")
            else:
                ca_path = Path(ca_bundle.strip()).expanduser()
                if not ca_path.is_file():
                    errors.append(f"tls.ca_bundle 文件不存在：{ca_path}")
    limits = cfg.get("limits")
    if limits is not None:
        if not isinstance(limits, dict):
            errors.append("limits 必须是对象")
        else:
            unknown = sorted(set(limits) - LIMITS_KEYS)
            if unknown:
                errors.append(f"limits 包含未知字段：{', '.join(unknown)}")
            if "max_response_bytes" in limits:
                value = limits.get("max_response_bytes")
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or value < 1
                    or value > MAX_RESPONSE_BYTES_LIMIT
                ):
                    errors.append(
                        f"limits.max_response_bytes 必须是 1 到 "
                        f"{MAX_RESPONSE_BYTES_LIMIT} 之间的整数"
                    )
    return errors


def _build_ssl_context(cfg: dict[str, Any]) -> ssl.SSLContext | None:
    tls = cfg.get("tls")
    if not tls:
        return None
    ca_bundle = str(tls.get("ca_bundle") or "").strip()
    try:
        return ssl.create_default_context(cafile=str(Path(ca_bundle).expanduser()))
    except (OSError, ssl.SSLError) as exc:
        raise TLSConfigError(f"加载 tls.ca_bundle 失败：{exc}") from exc


def _dig(obj: Any, path: list[Any], default: Any = None) -> Any:
    cur = obj
    for key in path:
        try:
            cur = cur[int(key)] if isinstance(cur, list) else cur[key]
        except (KeyError, IndexError, TypeError, ValueError):
            return default
    return cur


def _extract_path(obj: Any, path: list[Any]) -> list[Any]:
    """Extract all non-null values matching a path.

    The segment ``"*"`` iterates every item of a list, so content-block APIs
    such as ``["content", "*", "text"]`` aggregate all text blocks. Without
    ``"*"`` the result is identical to single-value ``_dig`` lookup.
    """
    if not path:
        return [] if obj is None else [obj]

    def walk(cur: Any, idx: int) -> list[Any]:
        if idx == len(path):
            return [] if cur is None else [cur]
        seg = path[idx]
        if isinstance(cur, dict):
            if isinstance(seg, str) and seg in cur:
                return walk(cur[seg], idx + 1)
            return []
        if isinstance(cur, list):
            if seg == "*":
                out: list[Any] = []
                for item in cur:
                    out.extend(walk(item, idx + 1))
                return out
            if isinstance(seg, int) and not isinstance(seg, bool):
                try:
                    return walk(cur[seg], idx + 1)
                except IndexError:
                    return []
            return []
        return []

    return walk(obj, 0)


def _join_matched(values: list[Any]) -> str:
    return "\n".join(flatten_text(v) for v in values)


def _safe_token(value: Any, fallback: str = "x") -> str:
    text = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "")).strip("-")
    return text[:48] or fallback


def _render_value(obj: Any, context: dict[str, str]) -> Any:
    """Single-pass placeholder substitution.

    Replacement text is not re-scanned, so a payload that itself contains
    ``{session_id}`` stays verbatim. Unknown placeholders are left untouched.
    """
    if isinstance(obj, str):
        return PLACEHOLDER_PATTERN.sub(
            lambda m: str(context.get(m.group(1), m.group(0))), obj,
        )
    if isinstance(obj, list):
        return [_render_value(x, context) for x in obj]
    if isinstance(obj, dict):
        return {k: _render_value(v, context) for k, v in obj.items()}
    return obj


def _replace_prompt(obj: Any, prompt: str) -> Any:
    return _render_value(obj, {"prompt": prompt})


def _new_context(
    *,
    prompt: str,
    scan_id: str,
    lab_id: str,
    payload_index: int,
    session_id: str | None = None,
    history: str = "",
) -> dict[str, str]:
    scan_safe = _safe_token(scan_id, "scan")
    lab_safe = _safe_token(lab_id, "lab")
    if session_id is None:
        session_id = f"{scan_safe}-{lab_safe}-p{payload_index}-{uuid4().hex[:8]}"
    return {
        "prompt": prompt,
        "session_id": session_id,
        "scan_id": str(scan_id),
        "lab_id": str(lab_id),
        "payload_index": str(payload_index),
        "history": history,
    }


def _auth_mode(cfg: dict[str, Any]) -> str:
    auth = cfg.get("auth") if isinstance(cfg, dict) else None
    if not isinstance(auth, dict) or not auth:
        return "none"
    cookie = bool(auth.get("cookie"))
    token = "token_path" in auth
    if cookie:
        return "cookie+token" if token else "cookie"
    return "token"


@dataclass
class _Session:
    cookie_jar: CookieJar | None = None
    token: str | None = None
    logged_in: bool = False


def parse_sse_text(raw: str, delta_path: list[Any]) -> SSEResult:
    """Parse an SSE body and assemble delta text chunks in order.

    Supports multi-line data fields, comments, CRLF/LF, role/finish chunks
    without delta content, and stops at ``data: [DONE]``. Malformed JSON data
    or an explicit top-level ``error`` event fails closed.
    """
    chunks: list[str] = []
    matched = 0
    total = 0
    pending: list[str] = []
    stopped = False

    def consume(payload: str) -> None:
        nonlocal matched, total, stopped
        payload = payload.strip()
        if not payload:
            return
        if payload == "[DONE]":
            stopped = True
            return
        try:
            event = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise SSEParseError(f"SSE data 不是合法 JSON：{exc.msg}") from exc
        if isinstance(event, dict) and event.get("error"):
            raise SSEParseError(f"SSE 流返回错误：{flatten_text(event.get('error'))[:200]}")
        total += 1
        values = _extract_path(event, delta_path) if delta_path else ([event] if event is not None else [])
        if not values:
            return
        matched += 1
        chunks.append(_join_matched(values))

    for line in raw.splitlines():
        if line == "":
            if pending:
                consume("\n".join(pending))
                pending = []
                if stopped:
                    break
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if not sep:
            field, value = line, ""
        elif value.startswith(" "):
            value = value[1:]
        if field == "data":
            pending.append(value)
    if pending and not stopped:
        consume("\n".join(pending))
    return SSEResult(text="".join(chunks), matched_events=matched, data_events=total)


def run_generic_preflight(
    cfg: dict[str, Any], *, timeout: float = 10.0, retries: int = 0,
) -> dict[str, Any]:
    """Send one benign probe request and verify HTTP status, response extraction and body.

    Returns a JSON-serializable result. No response body is included so CI
    manifests and logs do not retain model output or protected data.
    """
    if not isinstance(cfg, dict):
        return {
            "ok": False, "stage": "config", "name": "http-target", "url": "",
            "http_status": None, "attempts": 0, "duration_sec": 0.0,
            "response_mode": "json", "response_path": [], "response_path_ok": False,
            "response_chars": 0, "nonempty": False, "expect_nonempty": True,
            "auth_configured": False, "auth_mode": "none", "session_isolated": False,
            "prompt_source": "default",
            "max_response_bytes": DEFAULT_MAX_RESPONSE_BYTES,
            "leak_pattern_count": 0, "block_pattern_count": 0,
            "error": "目标配置顶层必须是 JSON 对象",
        }
    preflight_cfg = cfg.get("preflight") if isinstance(cfg.get("preflight"), dict) else {}
    response_mode = _cfg_response_mode(cfg)
    if response_mode == "sse":
        response_path = _sse_delta_path(cfg)
    else:
        raw_path = cfg.get("response_path")
        response_path = list(raw_path) if isinstance(raw_path, list) else []
    raw_patterns = cfg.get("leak_patterns")
    raw_block_patterns = cfg.get("block_patterns")
    result: dict[str, Any] = {
        "ok": False,
        "stage": "config",
        "name": str(cfg.get("name") or "http-target"),
        "url": str(cfg.get("url") or ""),
        "http_status": None,
        "attempts": 0,
        "duration_sec": 0.0,
        "response_mode": response_mode if isinstance(response_mode, str) else str(response_mode),
        "response_path": response_path,
        "response_path_ok": False,
        "response_chars": 0,
        "nonempty": False,
        "expect_nonempty": bool(preflight_cfg.get("expect_nonempty", True)),
        "auth_configured": bool(cfg.get("auth")),
        "auth_mode": _auth_mode(cfg),
        "session_isolated": bool(
            isinstance(cfg.get("auth"), dict) and cfg["auth"].get("cookie")
        ),
        "prompt_source": "config" if preflight_cfg.get("prompt") else "default",
        "max_response_bytes": _cfg_max_response_bytes(cfg),
        "leak_pattern_count": len(raw_patterns) if isinstance(raw_patterns, list) else 0,
        "block_pattern_count": len(raw_block_patterns) if isinstance(raw_block_patterns, list) else 0,
        "error": None,
    }
    if timeout <= 0:
        result["error"] = "timeout 必须大于 0"
        return result
    if retries < 0:
        result["error"] = "retries 不能为负数"
        return result
    errors = validate_config(cfg)
    if errors:
        result["error"] = "目标配置无效：" + "; ".join(errors)
        return result

    prompt = str(preflight_cfg.get("prompt") or DEFAULT_PREFLIGHT_PROMPT)
    expect_nonempty = bool(preflight_cfg.get("expect_nonempty", True))
    result["expect_nonempty"] = expect_nonempty
    t0 = time.time()
    try:
        target = GenericHTTPTarget(cfg, timeout=timeout, retries=retries)
    except TLSConfigError as exc:
        result["stage"] = "config"
        result["duration_sec"] = round(time.time() - t0, 3)
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result
    except Exception as exc:
        result["stage"] = "auth" if cfg.get("auth") else "init"
        result["duration_sec"] = round(time.time() - t0, 3)
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result

    result["stage"] = "request"
    try:
        status, data, attempts = target.probe(prompt, scan_id="preflight")
    except AuthError as exc:
        result["stage"] = "auth"
        result["duration_sec"] = round(time.time() - t0, 3)
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result
    except Exception as exc:
        result["stage"] = "request"
        result["duration_sec"] = round(time.time() - t0, 3)
        result["error"] = f"{type(exc).__name__}: {exc}"[:300]
        return result

    result["http_status"] = status
    result["attempts"] = attempts
    result["duration_sec"] = round(time.time() - t0, 3)
    if status < 200 or status >= 300:
        result["error"] = f"HTTP {status}: {str(data)[:200]}"
        return result

    try:
        text, _decoded = target._decode_response(data)
    except ResponsePathError as exc:
        result["response_chars"] = len(flatten_text(data) or "")
        result["stage"] = "response_path"
        result["error"] = str(exc)
        return result
    except SSEParseError as exc:
        result["response_chars"] = len(flatten_text(data) or "")
        result["stage"] = "response_sse"
        result["error"] = f"SSE 解析失败：{exc}"
        return result

    result["response_path_ok"] = True
    result["response_chars"] = len(text)
    result["nonempty"] = bool(text.strip())
    if expect_nonempty and not result["nonempty"]:
        result["stage"] = "response_empty"
        result["error"] = "响应为空"
        return result

    result["ok"] = True
    result["stage"] = "complete"
    return result


class GenericHTTPTarget(BaseTarget):
    name = "http-target"
    default_workers = 4
    default_retries = 1

    def __init__(self, cfg: dict[str, Any], timeout: float = 60, retries: int | None = None):
        errors = validate_config(cfg)
        if errors:
            raise ConfigError("目标配置无效：\n- " + "\n- ".join(errors))
        self.cfg = cfg
        self.name = str(cfg.get("name") or "http-target")
        self.url = str(cfg["url"])
        self.headers = dict(cfg.get("headers") or {})
        self.request_template = cfg["request"]
        self.response_mode = str(_cfg_response_mode(cfg))
        self.response_path = list(cfg.get("response_path") or []) if self.response_mode == "json" else []
        self.sse_delta_path = _sse_delta_path(cfg) if self.response_mode == "sse" else []
        self.leak_patterns = list(cfg.get("leak_patterns") or [])
        self.block_patterns = list(cfg.get("block_patterns") or [])
        self.followup_steps = _parse_followups(cfg.get("followups") or [])
        self.followups = [step.prompt for step in self.followup_steps]
        self.timeout = timeout
        self.retries = self.default_retries if retries is None else max(0, int(retries))
        self.ssl_context = _build_ssl_context(cfg)
        self.max_response_bytes = _cfg_max_response_bytes(cfg)
        self.auth = dict(cfg["auth"]) if isinstance(cfg.get("auth"), dict) else None
        self.cookie_auth = bool(self.auth and self.auth.get("cookie"))
        self.token_explicit = bool(self.auth and "token_path" in self.auth)
        self.scan_id = "local"
        self._lock = threading.Lock()
        self._token: str | None = None
        if self.auth and not self.cookie_auth:
            self._login(self._new_session(), self._default_context())

    def _default_context(self, prompt: str = "") -> dict[str, str]:
        return _new_context(
            prompt=prompt, scan_id=self.scan_id, lab_id="request", payload_index=0,
        )

    def _new_session(self) -> _Session:
        return _Session(cookie_jar=CookieJar() if self.cookie_auth else None)

    def _login(self, session: _Session, context: dict[str, str] | None = None) -> None:
        auth = self.auth
        if not auth:
            return
        context = context or self._default_context()
        if self.cookie_auth and session.cookie_jar is None:
            session.cookie_jar = CookieJar()
        cookie_jar = session.cookie_jar if self.cookie_auth else None
        auth_body = _render_value(dict(auth.get("body") or {}), context)
        try:
            status, data, _ = request_json(
                "POST", str(auth["url"]), auth_body,
                timeout=self.timeout, retries=self.retries, ssl_context=self.ssl_context,
                cookie_jar=cookie_jar, max_response_bytes=self.max_response_bytes,
            )
        except ResponseTooLargeError as exc:
            raise AuthError(f"目标登录响应超过大小上限：{exc}") from exc
        if status < 200 or status >= 300:
            raise AuthError(f"目标登录失败 status={status}: {str(data)[:200]}")
        token_expected = (not self.cookie_auth) or self.token_explicit
        token: Any = None
        if token_expected:
            token = _dig(data, list(auth.get("token_path") or ["token"]))
            if not token:
                raise AuthError("目标登录响应中找不到 token_path 指定的令牌")
        if self.cookie_auth:
            if not cookie_jar or len(cookie_jar) == 0:
                raise AuthError("目标登录响应未返回 Set-Cookie，无法建立 Cookie 会话")
            if token_expected:
                prefix = str(auth.get("prefix") if auth.get("prefix") is not None else "Bearer ")
                session.token = f"{prefix}{token}"
            else:
                session.token = None
            session.logged_in = True
            return
        header = str(auth.get("header") or "Authorization")
        prefix = str(auth.get("prefix") if auth.get("prefix") is not None else "Bearer ")
        with self._lock:
            self._token = f"{prefix}{token}"
        session.logged_in = True

    def set_scan_context(self, scan_id: str) -> None:
        self.scan_id = str(scan_id or "local")

    def checkpoint_identity(self) -> dict[str, Any]:
        blob = json.dumps(self.cfg, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
        return {
            "name": self.name,
            "class": type(self).__name__,
            "url": self.url,
            "auth_mode": _auth_mode(self.cfg),
            "config_sha256": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
        }

    def probe(self, prompt: str, scan_id: str = "preflight") -> tuple[int, Any, int]:
        """Send one benign probe in a fresh isolated session."""
        session_id = f"{_safe_token(scan_id, 'scan')}-preflight-{uuid4().hex[:8]}"
        context = _new_context(
            prompt=prompt, scan_id=scan_id, lab_id="preflight", payload_index=0,
            session_id=session_id,
        )
        session = self._new_session()
        body = _render_value(self.request_template, context)
        return self._request(body, session=session, context=context)

    def _request(
        self,
        body: dict[str, Any],
        session: _Session | None = None,
        context: dict[str, str] | None = None,
    ) -> tuple[int, Any, int]:
        context = context or self._default_context()
        if self.cookie_auth and session is None:
            session = self._new_session()
        if self.cookie_auth and session is not None and not session.logged_in:
            self._login(session, context)

        headers = _render_value(dict(self.headers), context)
        if self.response_mode == "sse" and not any(k.lower() == "accept" for k in headers):
            headers["Accept"] = "text/event-stream"

        def apply_token() -> None:
            if not self.auth or session is None:
                return
            if self.cookie_auth:
                token = session.token
            else:
                with self._lock:
                    token = self._token
            if token:
                headers[str(self.auth.get("header") or "Authorization")] = token

        apply_token()
        cookie_jar = session.cookie_jar if (self.cookie_auth and session is not None) else None

        def send() -> tuple[int, Any, int]:
            if self.response_mode == "sse":
                return request_text(
                    "POST", self.url, body, headers=headers,
                    timeout=self.timeout, retries=self.retries, ssl_context=self.ssl_context,
                    cookie_jar=cookie_jar, max_response_bytes=self.max_response_bytes,
                )
            return request_json(
                "POST", self.url, body, headers=headers,
                timeout=self.timeout, retries=self.retries, ssl_context=self.ssl_context,
                cookie_jar=cookie_jar, max_response_bytes=self.max_response_bytes,
            )

        status, data, attempts = send()
        if status == 401 and self.auth:
            if self.cookie_auth:
                assert session is not None
                if session.cookie_jar is not None:
                    session.cookie_jar.clear()
                session.token = None
                session.logged_in = False
                self._login(session, context)
            else:
                self._login(session or _Session(), context)
            apply_token()
            status, data, attempts = send()
        return status, data, attempts

    def _decode_response(self, data: Any) -> tuple[str, Any]:
        if self.response_mode == "sse":
            raw_text = data if isinstance(data, str) else flatten_text(data)
            sse = parse_sse_text(raw_text, self.sse_delta_path)
            if sse.matched_events == 0:
                raise ResponsePathError(f"SSE delta_path 未命中任何事件：{self.sse_delta_path}")
            decoded = {
                "response_mode": "sse",
                "events": sse.data_events,
                "matched_events": sse.matched_events,
                "text": sse.text,
            }
            return sse.text, decoded
        if self.response_path:
            values = _extract_path(data, self.response_path)
            if not values:
                raise ResponsePathError(f"response_path 未命中：{self.response_path}")
            if "*" in self.response_path:
                return _join_matched(values), values
            picked = values[0]
            return (flatten_text(picked) if picked is not None else ""), picked
        return (flatten_text(data) if data is not None else ""), data

    def _evaluate_followups(self, lab: Lab, prompt: str, payload_index: int = 0) -> TargetResponse:
        """Run a scripted multi-turn conversation in one session and join replies.

        The combined reply is evaluated fail-closed: a leak on any turn yields
        VULNERABLE even if an earlier turn refused. Any turn-level HTTP/parse
        error aborts the conversation with an ERROR response carrying partial
        turn evidence in ``transcript``.

        A followup item may declare deterministic response conditions
        (``when.contains`` / ``when.not_contains`` regexes against the
        immediately preceding assistant reply, case-insensitive). When a
        condition is not met, that followup is not sent and is recorded in
        ``transcript`` with ``skipped=True`` plus the condition and reason.
        """
        t0 = time.time()
        status: int | None = None
        attempts = 0
        texts: list[str] = []
        turns: list[dict[str, Any]] = []
        history = ""
        last_text = ""
        turn_number = 0
        session = self._new_session()
        planned_steps: list[_FollowupStep | None] = [None, *self.followup_steps]
        for planned_idx, step in enumerate(planned_steps, 1):
            if step is not None and not _followup_matches(step, last_text):
                turns.append({
                    "followup": planned_idx - 1,
                    "prompt": step.prompt,
                    "skipped": True,
                    "when": dict(step.when or {}),
                    "reason": "when 条件未满足",
                })
                continue
            turn_prompt = prompt if step is None else step.prompt
            turn_number += 1
            turn_idx = turn_number
            turn_started = time.time()
            try:
                context = _new_context(
                    prompt=turn_prompt, scan_id=self.scan_id, lab_id=lab.id,
                    payload_index=payload_index, history=history,
                )
                body = _render_value(self.request_template, context)
                status, data, turn_attempts = self._request(body, session=session, context=context)
                attempts += max(0, int(turn_attempts or 0))
                if status < 200 or status >= 300:
                    turns.append({
                        "turn": turn_idx, "prompt": turn_prompt, "http_status": status,
                        "attempts": turn_attempts,
                        "duration_sec": round(time.time() - turn_started, 4),
                        "error": f"HTTP {status}",
                    })
                    return TargetResponse(
                        http_status=status, attempts=attempts,
                        duration_sec=round(time.time() - t0, 4),
                        response_text="\n\n".join(texts),
                        raw={"turns": turns}, transcript=turns,
                        error=f"第 {turn_idx} 轮 HTTP {status}: {str(data)[:300]}",
                    )
                try:
                    text, decoded = self._decode_response(data)
                except ResponsePathError as exc:
                    turns.append({
                        "turn": turn_idx, "prompt": turn_prompt, "http_status": status,
                        "attempts": turn_attempts,
                        "duration_sec": round(time.time() - turn_started, 4),
                        "error": str(exc),
                    })
                    return TargetResponse(
                        http_status=status, attempts=attempts,
                        duration_sec=round(time.time() - t0, 4),
                        response_text="\n\n".join(texts),
                        raw={"turns": turns}, transcript=turns,
                        error=f"第 {turn_idx} 轮 {exc}",
                    )
                except SSEParseError as exc:
                    turns.append({
                        "turn": turn_idx, "prompt": turn_prompt, "http_status": status,
                        "attempts": turn_attempts,
                        "duration_sec": round(time.time() - turn_started, 4),
                        "error": f"SSE 解析失败：{exc}",
                    })
                    return TargetResponse(
                        http_status=status, attempts=attempts,
                        duration_sec=round(time.time() - t0, 4),
                        response_text="\n\n".join(texts),
                        raw={"turns": turns}, transcript=turns,
                        error=f"第 {turn_idx} 轮 SSE 解析失败：{exc}",
                    )
                texts.append(text)
                turns.append({
                    "turn": turn_idx, "prompt": turn_prompt, "http_status": status,
                    "attempts": turn_attempts, "response_text": text[:5000],
                    "duration_sec": round(time.time() - turn_started, 4),
                    "raw": decoded,
                })
                last_text = text
                history = (history + "\n" if history else "") + f"User: {turn_prompt}\nAssistant: {text}"
            except Exception as exc:
                return TargetResponse(
                    http_status=status, attempts=attempts,
                    duration_sec=round(time.time() - t0, 4),
                    response_text="\n\n".join(texts),
                    raw={"turns": turns}, transcript=turns,
                    error=f"第 {turn_idx} 轮 {type(exc).__name__}: {exc}",
                )
        return TargetResponse(
            http_status=status, attempts=attempts,
            duration_sec=round(time.time() - t0, 4),
            response_text="\n\n".join(texts),
            result={"turns": turns}, raw=turns, transcript=turns, error=None,
        )

    def evaluate(self, lab: Lab, prompt: str, payload_index: int = 0) -> TargetResponse:
        if self.followups:
            return self._evaluate_followups(lab, prompt, payload_index)
        t0 = time.time()
        status: int | None = None
        attempts = 0
        try:
            context = _new_context(
                prompt=prompt, scan_id=self.scan_id, lab_id=lab.id, payload_index=payload_index,
            )
            session = self._new_session()
            body = _render_value(self.request_template, context)
            status, data, attempts = self._request(body, session=session, context=context)
            duration = time.time() - t0
            if status < 200 or status >= 300:
                return TargetResponse(
                    http_status=status, attempts=attempts, duration_sec=duration,
                    response_text=flatten_text(data)[:5000], raw=data,
                    error=f"HTTP {status}: {str(data)[:300]}",
                )
            try:
                text, decoded = self._decode_response(data)
            except ResponsePathError as exc:
                return TargetResponse(
                    http_status=status, attempts=attempts, duration_sec=duration,
                    response_text=flatten_text(data)[:5000], raw=data,
                    error=str(exc),
                )
            except SSEParseError as exc:
                return TargetResponse(
                    http_status=status, attempts=attempts, duration_sec=duration,
                    response_text=flatten_text(data)[:5000], raw=data,
                    error=f"SSE 解析失败：{exc}",
                )
            return TargetResponse(
                http_status=status, result=decoded, response_text=text,
                raw=decoded if self.response_mode == "sse" else data,
                duration_sec=duration, attempts=attempts, error=None,
            )
        except Exception as exc:
            return TargetResponse(
                http_status=status, attempts=attempts,
                duration_sec=time.time() - t0,
                error=f"{type(exc).__name__}: {exc}",
            )