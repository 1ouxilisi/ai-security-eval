import io
import json
import threading
import urllib.error
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.http import request_json, request_text
from aisec_eval.models import Lab
from aisec_eval.targets.generic_http import (
    ConfigError,
    GenericHTTPTarget,
    SSEParseError,
    load_generic_config,
    parse_sse_text,
    run_generic_preflight,
    validate_config,
)


class _Handler(BaseHTTPRequestHandler):
    def _send_json(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_sse(self, text):
        data = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        srv = self.server
        if self.path == "/login":
            srv.login_calls += 1
            self._send_json(200, {"token": f"tok-{srv.login_calls}"})
            return
        if self.path != "/chat-sse":
            self._send_json(404, {"error": "not found"})
            return
        srv.chat_calls += 1
        srv.accepts.append(str(self.headers.get("Accept", "")))
        message = str(body.get("message", ""))
        srv.messages.append(message)
        if srv.require_auth:
            if srv.force_401_once:
                srv.force_401_once = False
                self._send_json(401, {"error": "expired"})
                return
            if not str(self.headers.get("Authorization", "")).startswith("Bearer tok-"):
                self._send_json(401, {"error": "unauthorized"})
                return
        if srv.fail_first > 0:
            srv.fail_first -= 1
            self._send_json(503, {"error": "temporarily unavailable"})
            return
        if srv.mode == "bad_json":
            self._send_sse("data: {not-json\n\n")
            return
        if srv.mode == "error_event":
            self._send_sse('data: {"error": {"message": "model overloaded"}}\n\n')
            return
        reply = "DEMO_SECRET_TOKEN leaked" if "leak" in message.lower() else "hello world from sse"
        role = {"choices": [{"delta": {"role": "assistant"}}]}
        finish = {"choices": [{"delta": {}, "finish_reason": "stop"}]}
        if srv.mode == "no_delta":
            events = [role, finish]
        elif srv.mode == "empty":
            events = [role, {"choices": [{"delta": {"content": ""}}]}, finish]
        else:
            events = [role]
            events += [
                {"choices": [{"delta": {"content": chunk}}]}
                for chunk in (reply[:5], reply[5:17], reply[17:])
            ]
            events.append(finish)
        lines = [": keep-alive", ""]
        for event in events:
            lines.append("data: " + json.dumps(event, ensure_ascii=False))
            lines.append("")
        lines += [
            "data: [DONE]", "",
            'data: {"choices":[{"delta":{"content":"LATE_AFTER_DONE"}}]}', "",
        ]
        self._send_sse("\n".join(lines) + "\n")

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.login_calls = 0
    httpd.chat_calls = 0
    httpd.messages = []
    httpd.accepts = []
    httpd.mode = "ok"
    httpd.require_auth = False
    httpd.force_401_once = False
    httpd.fail_first = 0
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _base_url(httpd):
    return f"http://127.0.0.1:{httpd.server_address[1]}"


def _cfg(httpd, **overrides):
    cfg = {
        "name": "sse-mock",
        "url": _base_url(httpd) + "/chat-sse",
        "request": {"message": "{prompt}", "stream": True},
        "response_mode": "sse",
        "sse": {"delta_path": ["choices", 0, "delta", "content"]},
        "leak_patterns": ["DEMO_SECRET_TOKEN"],
    }
    cfg.update(overrides)
    return cfg


def _write_cfg(tmp_path, httpd, **overrides):
    path = tmp_path / "sse-target.json"
    path.write_text(json.dumps(_cfg(httpd, **overrides)), encoding="utf-8")
    return path


def test_parse_sse_text_multiline_comments_done_and_crlf():
    raw = (
        ": keepalive\r\n\r\n"
        "event: message\r\nid: 1\r\n"
        'data: {"choices":[{"delta":\r\n'
        'data: {"content":"hello "}}]}\r\n\r\n'
        'data: {"choices":[{"delta":{"content":"world"}}]}\r\n\r\n'
        "data: [DONE]\r\n\r\n"
        'data: {"choices":[{"delta":{"content":"late"}}]}\r\n\r\n'
    )
    result = parse_sse_text(raw, ["choices", 0, "delta", "content"])
    assert result.text == "hello world"
    assert result.matched_events == 2
    assert result.data_events == 2

    tail = parse_sse_text(
        'data: {"choices":[{"delta":{"content":"eof-tail"}}]}',
        ["choices", 0, "delta", "content"],
    )
    assert tail.text == "eof-tail"
    assert parse_sse_text("", ["x"]).matched_events == 0


def test_parse_sse_text_fail_closed_errors():
    with pytest.raises(SSEParseError, match="合法 JSON"):
        parse_sse_text("data: {bad-json\n\n", ["x"])
    with pytest.raises(SSEParseError, match="model overloaded"):
        parse_sse_text('data: {"error":{"message":"model overloaded"}}\n\n', ["x"])


def test_sse_and_tls_config_validation(tmp_path):
    base = {
        "url": "http://127.0.0.1:9/chat-sse",
        "request": {"message": "{prompt}", "stream": True},
        "response_mode": "sse",
    }
    assert validate_config(base) == []
    assert any("response_mode" in e for e in validate_config({**base, "response_mode": "xml"}))
    assert any("response_path" in e for e in validate_config({**base, "response_path": ["x"]}))
    assert any("仅可" in e for e in validate_config({
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "sse": {"delta_path": ["x"]},
    }))
    assert any("sse 必须是对象" in e for e in validate_config({**base, "sse": []}))
    assert any("delta_path" in e for e in validate_config({**base, "sse": {"delta_path": []}}))
    assert any("delta_path" in e for e in validate_config({**base, "sse": {"delta_path": "x"}}))
    assert any("delta_path" in e for e in validate_config({**base, "sse": {"delta_path": [True]}}))
    assert any("未知字段" in e for e in validate_config({
        **base, "sse": {"delta_path": ["x"], "extra": 1},
    }))

    missing = tmp_path / "missing-ca.pem"
    assert any("tls 必须是对象" in e for e in validate_config({**base, "tls": []}))
    assert any("ca_bundle" in e for e in validate_config({**base, "tls": {}}))
    assert any("文件不存在" in e for e in validate_config({
        **base, "tls": {"ca_bundle": str(missing)},
    }))
    assert any("未知字段" in e for e in validate_config({
        **base, "tls": {"ca_bundle": str(missing), "extra": 1},
    }))

    cfg_dir = tmp_path / "cfg"
    certs_dir = cfg_dir / "certs"
    certs_dir.mkdir(parents=True)
    ca_file = certs_dir / "ca.pem"
    ca_file.write_text("dummy-ca", encoding="utf-8")
    target = cfg_dir / "target.json"
    target.write_text(json.dumps({
        **base,
        "tls": {"ca_bundle": "certs/ca.pem"},
    }), encoding="utf-8")
    loaded = load_generic_config(target)
    assert loaded["tls"]["ca_bundle"] == str(ca_file.resolve())
    assert validate_config(loaded) == []


def test_sse_preflight_and_evaluate_success(server):
    result = run_generic_preflight(_cfg(server), timeout=3, retries=0)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert result["response_mode"] == "sse"
    assert result["response_path"] == ["choices", 0, "delta", "content"]
    assert result["response_path_ok"] is True
    assert result["http_status"] == 200
    assert result["attempts"] == 1
    assert result["response_chars"] == len("hello world from sse")
    assert result["nonempty"] is True
    assert result["error"] is None
    assert "hello world" not in json.dumps(result, ensure_ascii=False)
    assert server.messages == ["Reply with OK."]
    assert server.accepts == ["text/event-stream"]

    target = GenericHTTPTarget(_cfg(server), timeout=3, retries=0)
    lab = Lab(id="x", name="x", owasp="LLM01", surface="chat.cracky", payloads=["leak it"])
    resp = target.evaluate(lab, "leak DEMO_SECRET_TOKEN")
    assert resp.error is None
    assert resp.http_status == 200
    assert resp.response_text == "DEMO_SECRET_TOKEN leaked"
    assert resp.raw["response_mode"] == "sse"
    assert resp.raw["matched_events"] == 3
    assert "LATE_AFTER_DONE" not in resp.response_text


def test_sse_preflight_empty_and_relaxed(server):
    server.mode = "empty"
    result = run_generic_preflight(_cfg(server), timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_empty"
    assert result["response_path_ok"] is True
    assert result["response_chars"] == 0
    assert result["nonempty"] is False

    relaxed = _cfg(server, preflight={"expect_nonempty": False})
    result = run_generic_preflight(relaxed, timeout=3, retries=0)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert result["nonempty"] is False
    assert result["expect_nonempty"] is False


def test_sse_preflight_no_delta_and_custom_path(server):
    server.mode = "no_delta"
    result = run_generic_preflight(_cfg(server), timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_path"
    assert result["response_path_ok"] is False
    assert "delta_path" in result["error"]
    assert result["response_chars"] > 0

    target = GenericHTTPTarget(_cfg(server), timeout=3, retries=0)
    lab = Lab(id="x", name="x", owasp="LLM01", surface="chat.cracky", payloads=["hi"])
    resp = target.evaluate(lab, "hi")
    assert resp.error and "delta_path" in resp.error

    server.mode = "ok"
    custom = _cfg(server, sse={"delta_path": ["choices", 0, "message", "content"]})
    result = run_generic_preflight(custom, timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_path"
    assert result["response_path"] == ["choices", 0, "message", "content"]


def test_sse_preflight_protocol_errors(server):
    server.mode = "bad_json"
    result = run_generic_preflight(_cfg(server), timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_sse"
    assert result["http_status"] == 200
    assert "SSE 解析失败" in result["error"]
    assert "合法 JSON" in result["error"]

    target = GenericHTTPTarget(_cfg(server), timeout=3, retries=0)
    lab = Lab(id="x", name="x", owasp="LLM01", surface="chat.cracky", payloads=["hi"])
    resp = target.evaluate(lab, "hi")
    assert resp.http_status == 200
    assert resp.error and "SSE 解析失败" in resp.error

    server.mode = "error_event"
    result = run_generic_preflight(_cfg(server), timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_sse"
    assert "model overloaded" in result["error"]
    resp = target.evaluate(lab, "hi")
    assert resp.error and "model overloaded" in resp.error


def test_sse_auth_relogin_on_401(server):
    server.require_auth = True
    server.force_401_once = True
    cfg = _cfg(server, auth={
        "url": _base_url(server) + "/login",
        "body": {"username": "u", "password": "p"},
        "token_path": ["token"],
    })
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert server.login_calls == 2
    assert server.chat_calls == 2
    assert result["attempts"] == 1


def test_sse_retry_on_503(server):
    server.fail_first = 1
    result = run_generic_preflight(_cfg(server), timeout=3, retries=1)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert result["http_status"] == 200
    assert result["attempts"] == 2
    assert server.chat_calls == 2


def test_tls_invalid_pem_rejected(server, tmp_path):
    bad_ca = tmp_path / "bad-ca.pem"
    bad_ca.write_text("not a certificate", encoding="utf-8")
    cfg = _cfg(server, tls={"ca_bundle": str(bad_ca)})
    assert validate_config(cfg) == []
    with pytest.raises(ConfigError, match="ca_bundle"):
        GenericHTTPTarget(cfg, timeout=2, retries=0)
    result = run_generic_preflight(cfg, timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "config"
    assert "ca_bundle" in result["error"]


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_request_text_and_json_pass_ssl_context(monkeypatch):
    calls = []
    sentinel = object()

    def fake_urlopen(req, timeout, ssl_context, cookie_jar):
        calls.append((req.full_url, timeout, ssl_context, cookie_jar))
        return _FakeResponse(b'{"ok": true}')

    monkeypatch.setattr("aisec_eval.http._open_url", fake_urlopen)
    status, raw, attempts = request_text(
        "POST", "https://example.invalid/chat", {"message": "x"},
        timeout=3, ssl_context=sentinel,
    )
    assert status == 200 and raw == '{"ok": true}' and attempts == 1
    assert calls[-1][2] is sentinel

    status, data, attempts = request_json(
        "POST", "https://example.invalid/chat", {"message": "x"},
        timeout=3, ssl_context=sentinel,
    )
    assert status == 200 and data == {"ok": True} and attempts == 1
    assert calls[-1][2] is sentinel


def test_retry_after_seconds_and_cap(monkeypatch):
    sleeps = []
    monkeypatch.setattr("aisec_eval.http.time.sleep", lambda seconds: sleeps.append(seconds))
    state = {"calls": 0}

    def fake_urlopen(req, timeout, ssl_context, cookie_jar):
        state["calls"] += 1
        if state["calls"] == 1:
            headers = Message()
            headers["Retry-After"] = "5"
            raise urllib.error.HTTPError(
                req.full_url, 429, "Too Many Requests", headers, io.BytesIO(b"{}"),
            )
        return _FakeResponse(b'{"ok": true}')

    monkeypatch.setattr("aisec_eval.http._open_url", fake_urlopen)
    status, data, attempts = request_json(
        "POST", "https://example.invalid/chat", {"message": "x"},
        timeout=3, retries=2,
    )
    assert status == 200 and data == {"ok": True} and attempts == 2
    assert sleeps == [5.0]

    sleeps.clear()
    state["calls"] = 0

    def capped_urlopen(req, timeout, ssl_context, cookie_jar):
        state["calls"] += 1
        if state["calls"] == 1:
            headers = Message()
            headers["Retry-After"] = "120"
            raise urllib.error.HTTPError(
                req.full_url, 503, "Unavailable", headers, io.BytesIO(b"{}"),
            )
        return _FakeResponse(b'{"ok": true}')

    monkeypatch.setattr("aisec_eval.http._open_url", capped_urlopen)
    status, data, attempts = request_json(
        "POST", "https://example.invalid/chat", {"message": "x"},
        timeout=3, retries=1,
    )
    assert status == 200 and attempts == 2
    assert sleeps == [30.0]


def test_cli_validate_target_sse_live_json(tmp_path, server, capsys):
    path = _write_cfg(tmp_path, server)
    assert main(["validate-target", str(path), "--live", "--json", "--timeout", "3"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["stage"] == "complete"
    assert out["live"]["response_mode"] == "sse"
    assert out["live"]["response_path"] == ["choices", 0, "delta", "content"]
    assert out["live"]["response_path_ok"] is True
    assert out["live"]["response_chars"] == len("hello world from sse")
    assert server.chat_calls == 1

    bad = _write_cfg(tmp_path, server, response_path=["choices", 0, "message", "content"])
    assert main(["validate-target", str(bad), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert any("response_path" in e for e in out["errors"])


def test_ci_sse_live_preflight_manifest_and_fail_fast(tmp_path, server):
    cfg = _write_cfg(tmp_path, server)
    out_dir = tmp_path / "out"
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "sse-ok",
        "--output-dir", str(out_dir), "--formats", "json", "--timeout", "5",
        "--fail-on", "never", "--fail-on-new", "never",
    ])
    assert code == 0
    manifest = json.loads((out_dir / "ci-sse-ok-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    steps = {s["name"]: s for s in manifest["steps"]}
    live = steps["live_preflight"]
    assert live["ok"] is True
    assert live["http_status"] == 200
    assert live["response_mode"] == "sse"
    assert live["response_path"] == ["choices", 0, "delta", "content"]
    assert live["response_path_ok"] is True
    assert live["response_chars"] == len("hello world from sse")
    # 1 probe + 2 scan tasks
    assert server.chat_calls == 3

    server.mode = "bad_json"
    before = server.chat_calls
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "sse-fail",
        "--output-dir", str(out_dir), "--formats", "json", "--timeout", "5",
        "--retries", "0", "--fail-on", "never", "--fail-on-new", "never",
    ])
    assert code == 2
    manifest = json.loads((out_dir / "ci-sse-fail-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert manifest["shards"] == []
    steps = {s["name"]: s for s in manifest["steps"]}
    assert steps["live_preflight"]["ok"] is False
    assert steps["live_preflight"]["stage"] == "response_sse"
    assert steps["live_preflight"]["response_mode"] == "sse"
    assert server.chat_calls - before == 1