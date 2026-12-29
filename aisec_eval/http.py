from __future__ import annotations

import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookiejar import CookieJar
from typing import Any

USER_AGENT = "ai-security-eval/0.32 (+local)"
ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_RETRY_AFTER_SEC = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES_LIMIT = 64 * 1024 * 1024
READ_CHUNK_BYTES = 65536


class ResponseTooLargeError(RuntimeError):
    """HTTP 响应体超过配置的大小上限（fail-closed，防止内存耗尽）。"""


class UnsafeRedirectError(RuntimeError):
    """HTTP 重定向到不同源（scheme/host/port）时 fail-closed，防止凭据跨源转发。"""


def _validate_max_response_bytes(max_response_bytes: int) -> int:
    if (
        isinstance(max_response_bytes, bool)
        or not isinstance(max_response_bytes, int)
        or max_response_bytes < 1
        or max_response_bytes > MAX_RESPONSE_BYTES_LIMIT
    ):
        raise ValueError(
            f"max_response_bytes 必须是 1 到 {MAX_RESPONSE_BYTES_LIMIT} 之间的整数"
        )
    return max_response_bytes


def _content_length(resp: Any) -> int | None:
    headers = getattr(resp, "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = headers.get("Content-Length")
    if raw is None:
        return None
    try:
        size = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return size if size >= 0 else None


def _read_response_limited(resp: Any, max_bytes: int) -> bytes:
    """Read a response in chunks and fail closed once it exceeds max_bytes.

    Falls back to a single no-arg read() for simple test doubles; a
    Content-Length header above the limit is rejected before reading any body.
    """
    declared = _content_length(resp)
    if declared is not None and declared > max_bytes:
        raise ResponseTooLargeError(
            f"响应体声明大小 {declared} 字节超过上限 {max_bytes} 字节"
        )
    read = getattr(resp, "read")
    try:
        chunk = read(READ_CHUNK_BYTES)
    except TypeError:
        raw = read()
        if len(raw) > max_bytes:
            raise ResponseTooLargeError(
                f"响应体超过大小上限 {max_bytes} 字节"
            ) from None
        return raw
    chunks: list[bytes] = []
    total = 0
    while chunk:
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(f"响应体超过大小上限 {max_bytes} 字节")
        chunks.append(chunk)
        chunk = read(READ_CHUNK_BYTES)
    return b"".join(chunks)


def _read_error_body(exc: urllib.error.HTTPError, max_bytes: int) -> str:
    """Read at most max_bytes of an HTTP error body without raising on size."""
    if not getattr(exc, "fp", None):
        return ""
    read = getattr(exc, "read", None)
    if not callable(read):
        return ""
    try:
        raw = read(max_bytes + 1)
    except TypeError:
        raw = read()
    if not raw:
        return ""
    return raw[:max_bytes].decode("utf-8", errors="replace")


def expand_env(value: Any) -> Any:
    if isinstance(value, str):
        return ENV_PATTERN.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    return value


def _retry_delay(backoff: float, attempt: int, retry_after: str | None) -> float:
    delay = backoff * attempt
    if not retry_after:
        return delay
    text = str(retry_after).strip()
    seconds: float | None = None
    try:
        seconds = float(text)
    except ValueError:
        try:
            when = parsedate_to_datetime(text)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            seconds = (when - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError, OverflowError):
            seconds = None
    if seconds is None:
        return delay
    return max(delay, min(max(seconds, 0.0), MAX_RETRY_AFTER_SEC))


def _origin_parts(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        if scheme == "https":
            port = 443
        elif scheme == "http":
            port = 80
    return scheme, host, port


def _same_origin(old_url: str, new_url: str) -> bool:
    old_origin = _origin_parts(old_url)
    new_origin = _origin_parts(new_url)
    return (
        old_origin[0] in {"http", "https"}
        and old_origin == new_origin
        and bool(old_origin[1])
        and old_origin[2] is not None
    )


def _display_origin(url: str) -> str:
    scheme, host, port = _origin_parts(url)
    scheme = scheme or "?"
    host = host or "?"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port is None:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block redirects to a different scheme/host/port before credentials can be forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _same_origin(req.full_url, newurl):
            raise UnsafeRedirectError(
                f"拒绝跨源重定向：{_display_origin(req.full_url)} -> "
                f"{_display_origin(newurl)}（状态码 {code}）"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(
    ssl_context: ssl.SSLContext | None,
    cookie_jar: CookieJar | None,
) -> urllib.request.OpenerDirector:
    handlers: list[Any] = [_SafeRedirectHandler()]
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    if ssl_context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_context))
    return urllib.request.build_opener(*handlers)


def _open_url(
    req: urllib.request.Request,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
    cookie_jar: CookieJar | None,
):
    return _build_opener(ssl_context, cookie_jar).open(req, timeout=timeout)


def _send_request(
    method: str,
    url: str,
    payload: dict[str, Any] | None,
    headers: dict[str, str] | None,
    timeout: float,
    retries: int,
    backoff: float,
    ssl_context: ssl.SSLContext | None,
    cookie_jar: CookieJar | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[int, str, int]:
    max_response_bytes = _validate_max_response_bytes(max_response_bytes)
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    hdrs = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if data is not None:
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    hdrs.update(headers or {})

    last_error: Exception | None = None
    for attempt in range(1, retries + 2):
        req = urllib.request.Request(url, data=data, method=method.upper(), headers=hdrs)
        try:
            resp_ctx = _open_url(req, timeout, ssl_context, cookie_jar)
            with resp_ctx as resp:
                raw = _read_response_limited(resp, max_response_bytes).decode(
                    "utf-8", errors="replace",
                )
                return resp.status, raw, attempt
        except urllib.error.HTTPError as exc:
            raw = _read_error_body(exc, max_response_bytes)
            if exc.code == 429 or 500 <= exc.code < 600:
                if attempt <= retries:
                    exc_headers = getattr(exc, "headers", None)
                    retry_after = exc_headers.get("Retry-After") if exc_headers else None
                    close = getattr(exc, "close", None)
                    if callable(close):
                        close()
                    time.sleep(_retry_delay(backoff, attempt, retry_after))
                    continue
            close = getattr(exc, "close", None)
            if callable(close):
                close()
            return exc.code, raw, attempt
        except (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError, OSError) as exc:
            last_error = exc
            if attempt <= retries:
                time.sleep(backoff * attempt)
                continue
    raise RuntimeError(f"请求失败 {method} {url}: {last_error!r}") from last_error


def request_text(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30,
    retries: int = 0,
    backoff: float = 0.8,
    ssl_context: ssl.SSLContext | None = None,
    cookie_jar: CookieJar | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[int, str, int]:
    """发送 JSON 请求并返回 (status, raw_text, attempts)，用于 SSE 等非 JSON 响应体。

    响应体按 max_response_bytes 分块读取并限制大小，超限抛 ResponseTooLargeError。
    """
    return _send_request(
        method, url, payload, headers, timeout, retries, backoff, ssl_context, cookie_jar,
        max_response_bytes=max_response_bytes,
    )


def request_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30,
    retries: int = 0,
    backoff: float = 0.8,
    ssl_context: ssl.SSLContext | None = None,
    cookie_jar: CookieJar | None = None,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[int, Any, int]:
    """发送 JSON 请求并返回 (status, parsed_body, attempts)。

    - 4xx 不重试（429 除外）；
    - 5xx、429、连接错误、超时按 retries 重试；
    - 429/5xx 带 Retry-After 时优先遵守（秒数或 HTTP-date，单次等待上限 30s）；
    - 提供 cookie_jar 时使用带 CookieProcessor 的 opener，自动保存并发送 Set-Cookie；
    - 响应体按 max_response_bytes 分块读取并限制大小，超限抛 ResponseTooLargeError
      （不重试，避免放大的响应被重复拉取）；HTTP 错误响应正文最多保留 max_response_bytes；
    - 重定向仅允许同源（scheme/host/port 一致），跨源重定向抛 UnsafeRedirectError，
      不会把 Authorization/Cookie 等请求头转发到其他源；
    - 重试耗尽后抛出 RuntimeError，调用方会记录为 ERROR。
    """
    status, raw, attempts = _send_request(
        method, url, payload, headers, timeout, retries, backoff, ssl_context,
        cookie_jar=cookie_jar, max_response_bytes=max_response_bytes,
    )
    return status, _parse_json(raw), attempts


def _parse_json(raw: str) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw
