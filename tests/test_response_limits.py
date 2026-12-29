import io
import json
import threading
import urllib.error
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    MAX_RESPONSE_BYTES_LIMIT,
    ResponseTooLargeError,
    request_json,
    request_text,
)
from aisec_eval.models import Lab
from aisec_eval.targets.generic_http import (
    AuthError,
    GenericHTTPTarget,
    run_generic_preflight,
    validate_config,
)


def _base_cfg(**overrides):
    cfg = {
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
    }
    cfg.update(overrides)
    return cfg


class _ChunkedResponse:
    status = 200

    def __init__(self, chunks, content_length=None):
        self._chunks = [bytes(c) for c in chunks]
        self.headers = {}
        if content_length is not None:
            self.headers["Content-Length"] = str(content_length)
        self.read_calls = []

    def read(self, amt=None):
        self.read_calls.append(amt)
        if amt is None:
            out = b"".join(self._chunks)
            self._chunks = []
            return out
        out = bytearray()
        while self._chunks and len(out) < amt:
            chunk = self._chunks.pop(0)
            take = min(len(chunk), amt - len(out))
            out.extend(chunk[:take])
            if take < len(chunk):
                self._chunks.insert(0, chunk[take:])
        return bytes(out)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _NoArgResponse:
    status = 200

    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_unknown_top_level_and_limits_validation():
    assert validate_config(_base_cfg()) == []
    errors = validate_config(_base_cfg(block_pattern=["I cannot"]))
    assert any("未知字段" in e and "block_pattern" in e for e in errors), errors
    errors = validate_config(_base_cfg(limits={"max_response_bytes": 1024}))
    assert errors == []
    errors = validate_config(_base_cfg(limits={"max_bytes": 1024}))
    assert any("limits 包含未知字段" in e for e in errors), errors
    errors = validate_config(_base_cfg(limits="bad"))
    assert any("limits 必须是对象" in e for e in errors), errors
    for bad in (True, False, 0, -1, 1.5, "1024", None, MAX_RESPONSE_BYTES_LIMIT + 1):
        errors = validate_config(_base_cfg(limits={"max_response_bytes": bad}))
        assert any("limits.max_response_bytes" in e for e in errors), (bad, errors)
    target = GenericHTTPTarget(_base_cfg(limits={"max_response_bytes": 1024}))
    assert target.max_response_bytes == 1024
    assert GenericHTTPTarget(_base_cfg()).max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES


def test_cli_rejects_unknown_top_level_key(tmp_path, capsys):
    path = tmp_path / "typo-target.json"
    path.write_text(
        json.dumps(_base_cfg(block_pattern=["I cannot"])),
        encoding="utf-8",
    )
    assert main(["validate-target", str(path), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert any("block_pattern" in e for e in out["errors"]), out


def test_transport_stream_limit_exact_and_over(monkeypatch):
    body = b'{"ok": true}'

    def open_exact(*args, **kwargs):
        return _ChunkedResponse([body[:4], body[4:9], body[9:]], content_length=len(body))

    monkeypatch.setattr("aisec_eval.http._open_url", open_exact)
    status, data, attempts = request_json(
        "POST", "http://example.invalid/chat", {}, max_response_bytes=len(body),
    )
    assert (status, data, attempts) == (200, {"ok": True}, 1)

    calls = []

    def open_over(req, timeout, ssl_context, cookie_jar):
        calls.append(req.full_url)
        return _ChunkedResponse([b"12345", b"67890"], content_length=None)

    monkeypatch.setattr("aisec_eval.http._open_url", open_over)
    with pytest.raises(ResponseTooLargeError, match="超过大小上限 8"):
        request_json(
            "POST", "http://example.invalid/chat", {}, retries=2, max_response_bytes=8,
        )
    assert len(calls) == 1, "oversized responses must not be retried"


def test_transport_rejects_declared_content_length_without_reading(monkeypatch):
    response = _ChunkedResponse([b"small"], content_length=9999)

    def open_declared(*args, **kwargs):
        return response

    monkeypatch.setattr("aisec_eval.http._open_url", open_declared)
    with pytest.raises(ResponseTooLargeError, match="声明大小 9999"):
        request_text("POST", "http://example.invalid/chat", {}, max_response_bytes=16)
    assert response.read_calls == []


def test_transport_no_arg_read_fallback_and_invalid_limit(monkeypatch):
    monkeypatch.setattr(
        "aisec_eval.http._open_url",
        lambda *args, **kwargs: _NoArgResponse(b'{"ok": true}'),
    )
    status, data, attempts = request_text(
        "POST", "http://example.invalid/chat", {}, max_response_bytes=12,
    )
    assert status == 200 and data == '{"ok": true}' and attempts == 1
    with pytest.raises(ResponseTooLargeError):
        request_text(
            "POST", "http://example.invalid/chat", {}, max_response_bytes=11,
        )
    for bad in (True, 0, -1, 1.5, MAX_RESPONSE_BYTES_LIMIT + 1):
        with pytest.raises(ValueError, match="max_response_bytes"):
            request_text("POST", "http://example.invalid/chat", {}, max_response_bytes=bad)


def test_http_error_body_is_truncated_and_retry_still_works(monkeypatch):
    headers = Message()

    def open_400(req, timeout, ssl_context, cookie_jar):
        raise urllib.error.HTTPError(
            req.full_url, 400, "Bad Request", headers, io.BytesIO(b"E" * 500),
        )

    monkeypatch.setattr("aisec_eval.http._open_url", open_400)
    status, raw, attempts = request_text(
        "POST", "http://example.invalid/chat", {}, max_response_bytes=16,
    )
    assert status == 400 and raw == "E" * 16 and attempts == 1

    sleeps = []
    state = {"calls": 0}
    monkeypatch.setattr("aisec_eval.http.time.sleep", lambda seconds: sleeps.append(seconds))

    def open_503_then_ok(req, timeout, ssl_context, cookie_jar):
        state["calls"] += 1
        if state["calls"] == 1:
            retry_headers = Message()
            retry_headers["Retry-After"] = "1"
            raise urllib.error.HTTPError(
                req.full_url, 503, "Unavailable", retry_headers, io.BytesIO(b"X" * 500),
            )
        return _NoArgResponse(b'{"ok": true}')

    monkeypatch.setattr("aisec_eval.http._open_url", open_503_then_ok)
    status, data, attempts = request_json(
        "POST", "http://example.invalid/chat", {}, retries=1, max_response_bytes=32,
    )
    assert status == 200 and data == {"ok": True} and attempts == 2
    assert sleeps == [1.0]


class _LimitHandler(BaseHTTPRequestHandler):
    def _send_bytes(self, code, data, content_type="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code, payload):
        self._send_bytes(code, json.dumps(payload).encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.server.paths.append(self.path)
        if self.path == "/huge":
            self._send_json(200, {"reply": "A" * 2048})
            return
        if self.path == "/login-huge":
            self._send_json(200, {"token": "tok", "padding": "B" * 2048})
            return
        if self.path == "/sse-huge":
            event = {"choices": [{"delta": {"content": "C" * 2048}}]}
            self._send_bytes(
                200,
                f"data: {json.dumps(event)}\n\n".encode("utf-8"),
                "text/event-stream; charset=utf-8",
            )
            return
        if self.path == "/login":
            self._send_json(200, {"token": "tok"})
            return
        self._send_json(200, {"reply": "fine"})

    def log_message(self, *args):
        pass


@pytest.fixture()
def limit_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LimitHandler)
    httpd.paths = []
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _base_url(httpd):
    return f"http://127.0.0.1:{httpd.server_address[1]}"


def _lab():
    return Lab(id="llm01-1", name="huge", owasp="LLM01", surface="chat.cracky")


def test_preflight_and_evaluate_fail_closed_on_oversized_json(limit_server):
    cfg = {
        "name": "huge-json",
        "url": _base_url(limit_server) + "/huge",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "limits": {"max_response_bytes": 128},
    }
    result = run_generic_preflight(cfg, timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "request"
    assert result["max_response_bytes"] == 128
    assert "ResponseTooLargeError" in result["error"]
    assert "AAAA" not in result["error"]
    target = GenericHTTPTarget(cfg, timeout=2, retries=0)
    response = target.evaluate(_lab(), "hello")
    assert "ResponseTooLargeError" in response.error
    assert response.response_text == ""
    assert response.http_status is None
    assert response.attempts == 0


def test_preflight_and_evaluate_fail_closed_on_oversized_sse(limit_server):
    cfg = {
        "name": "huge-sse",
        "url": _base_url(limit_server) + "/sse-huge",
        "request": {"message": "{prompt}"},
        "response_mode": "sse",
        "sse": {"delta_path": ["choices", 0, "delta", "content"]},
        "limits": {"max_response_bytes": 128},
    }
    result = run_generic_preflight(cfg, timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "request"
    assert result["max_response_bytes"] == 128
    assert "ResponseTooLargeError" in result["error"]
    response = GenericHTTPTarget(cfg, timeout=2, retries=0).evaluate(_lab(), "hello")
    assert "ResponseTooLargeError" in response.error
    assert response.response_text == ""


def test_login_oversized_response_is_auth_error(limit_server):
    cfg = {
        "name": "huge-login",
        "url": _base_url(limit_server) + "/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "auth": {
            "url": _base_url(limit_server) + "/login-huge",
            "body": {"user": "tester"},
            "token_path": ["token"],
        },
        "limits": {"max_response_bytes": 128},
    }
    with pytest.raises(AuthError, match="超过大小上限"):
        GenericHTTPTarget(cfg, timeout=2, retries=0)
    result = run_generic_preflight(cfg, timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "auth"
    assert "AuthError" in result["error"]
    assert "超过大小上限" in result["error"]


def test_cli_validate_and_scan_overlimit_fail_closed(limit_server, tmp_path, capsys):
    cfg_path = tmp_path / "huge-target.json"
    cfg_path.write_text(
        json.dumps({
            "name": "huge-json",
            "url": _base_url(limit_server) + "/huge",
            "request": {"message": "{prompt}"},
            "response_path": ["reply"],
            "limits": {"max_response_bytes": 128},
        }),
        encoding="utf-8",
    )
    rc = main([
        "validate-target", str(cfg_path), "--live", "--json", "--timeout", "2", "--retries", "0",
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["stage"] == "request"
    live = out["live"]
    assert live["stage"] == "request"
    assert live["http_status"] is None
    assert live["max_response_bytes"] == 128
    assert "ResponseTooLargeError" in live["error"]

    out_dir = tmp_path / "reports"
    rc = main([
        "scan", "--target", str(cfg_path), "--labs", "llm01-1", "--all-payloads",
        "--scan-id", "huge-scan", "--output-dir", str(out_dir), "--formats", "json",
        "--fail-on", "error", "--workers", "2",
    ])
    assert rc == 1
    report = json.loads((out_dir / "scan-huge-scan.json").read_text(encoding="utf-8"))
    summary = report["summary"]
    assert summary["total"] == 2
    assert summary["error"] == 2
    assert summary["vulnerable"] == 0
    assert summary["blocked"] == 0
    for record in report["records"]:
        assert record["verdict"] == "ERROR"
        assert "ResponseTooLargeError" in record["error"]
    assert limit_server.paths.count("/huge") >= 3


def test_ci_overlimit_live_preflight_fail_fast(limit_server, tmp_path):
    cfg_path = tmp_path / "huge-target.json"
    cfg_path.write_text(
        json.dumps({
            "name": "huge-json",
            "url": _base_url(limit_server) + "/huge",
            "request": {"message": "{prompt}"},
            "response_path": ["reply"],
            "limits": {"max_response_bytes": 128},
        }),
        encoding="utf-8",
    )
    out_dir = tmp_path / "ci-out"
    rc = main([
        "ci", "--target", str(cfg_path), "--labs", "llm01-1", "--run-id", "huge-ci",
        "--output-dir", str(out_dir), "--formats", "json", "--timeout", "2",
        "--retries", "0", "--fail-on", "never", "--fail-on-new", "never",
    ])
    assert rc == 2
    manifest = json.loads((out_dir / "ci-huge-ci-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed", manifest
    assert manifest["shards"] == [], manifest
    live = {s["name"]: s for s in manifest["steps"]}["live_preflight"]
    assert live["ok"] is False and live["stage"] == "request", live
    assert live["http_status"] is None and live["attempts"] == 0, live
    assert live["max_response_bytes"] == 128, live
    assert "ResponseTooLargeError" in live["error"], live
    assert limit_server.paths.count("/huge") == 1, limit_server.paths
