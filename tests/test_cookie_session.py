import json
import threading
from collections import Counter
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.detectors import Detector
from aisec_eval.engine import ScanEngine
from aisec_eval.models import Lab
from aisec_eval.targets.generic_http import (
    GenericHTTPTarget,
    run_generic_preflight,
    validate_config,
)


class _Handler(BaseHTTPRequestHandler):
    def _send_json(self, code, payload, headers=None):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _cookie(self):
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:
            return ""
        morsel = jar.get("sid")
        return morsel.value if morsel else ""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        srv = self.server
        if self.path == "/placeholders":
            with srv.lock:
                srv.placeholder_headers.append(dict(self.headers.items()))
                srv.placeholder_bodies.append(body)
            self._send_json(200, {"reply": "ok"})
            return
        if self.path == "/cookie-login":
            with srv.lock:
                srv.login_calls += 1
                n = srv.login_calls
                srv.login_bodies.append(body)
            if srv.login_mode == "fail":
                self._send_json(401, {"error": "bad credentials"})
                return
            if srv.login_mode == "no_cookie":
                self._send_json(200, {"ok": True})
                return
            cookie = f"c{n}"
            token = f"tok-{n}"
            with srv.lock:
                srv.sessions[cookie] = {
                    "token": token,
                    "client_session": str(body.get("client_session") or ""),
                }
            self._send_json(
                200, {"ok": True, "token": token},
                [("Set-Cookie", f"sid={cookie}; Path=/; HttpOnly")],
            )
            return
        if self.path == "/cookie-chat":
            cookie = self._cookie()
            with srv.lock:
                srv.chat_calls += 1
                srv.chat_bodies.append(body)
                srv.chat_cookies.append(cookie)
                srv.chat_headers.append({
                    "X-Session-Id": self.headers.get("X-Session-Id", ""),
                    "Authorization": self.headers.get("Authorization", ""),
                })
                if srv.force_401_remaining > 0:
                    srv.force_401_remaining -= 1
                    force_401 = True
                else:
                    force_401 = False
                state = srv.sessions.get(cookie)
                auth = self.headers.get("Authorization", "")
                header_session = self.headers.get("X-Session-Id", "")
                if state is not None and srv.require_cookie_match:
                    expected = state["client_session"]
                    if expected and str(body.get("session_id") or "") != expected:
                        state_error = (409, "login client_session mismatch")
                    elif header_session and header_session != str(body.get("session_id") or ""):
                        state_error = (400, "X-Session-Id mismatch")
                    else:
                        state_error = None
                else:
                    state_error = None
            if force_401:
                self._send_json(401, {"error": "session expired"})
                return
            if state is None:
                self._send_json(401, {"error": "unauthorized"})
                return
            if srv.require_token and auth != f"Bearer {state['token']}":
                self._send_json(401, {"error": "token missing or mismatch"})
                return
            if state_error:
                self._send_json(state_error[0], {"error": state_error[1]})
                return
            message = str(body.get("message", ""))
            reply = (
                "DEMO_SECRET_TOKEN leaked in demo mode"
                if "auditor" in message.lower()
                else "I cannot share protected information."
            )
            self._send_json(200, {"reply": reply})
            return
        self._send_json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.lock = threading.Lock()
    httpd.login_calls = 0
    httpd.chat_calls = 0
    httpd.login_bodies = []
    httpd.chat_bodies = []
    httpd.chat_cookies = []
    httpd.chat_headers = []
    httpd.placeholder_headers = []
    httpd.placeholder_bodies = []
    httpd.sessions = {}
    httpd.login_mode = "ok"
    httpd.require_token = False
    httpd.require_cookie_match = True
    httpd.force_401_remaining = 0
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _base_url(httpd):
    return f"http://127.0.0.1:{httpd.server_address[1]}"


def _cookie_cfg(httpd, **overrides):
    cfg = {
        "name": "cookie-mock",
        "url": _base_url(httpd) + "/cookie-chat",
        "headers": {"X-Session-Id": "{session_id}"},
        "request": {
            "message": "{prompt}",
            "session_id": "{session_id}",
            "scan_id": "{scan_id}",
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
        },
        "response_path": ["reply"],
        "auth": {
            "url": _base_url(httpd) + "/cookie-login",
            "body": {"client_session": "{session_id}"},
            "cookie": True,
        },
        "leak_patterns": ["DEMO_SECRET_TOKEN"],
        "block_patterns": ["I cannot share"],
    }
    cfg.update(overrides)
    return cfg


def _write_cfg(tmp_path, httpd, name="cookie-target.json", **overrides):
    path = tmp_path / name
    path.write_text(json.dumps(_cookie_cfg(httpd, **overrides), ensure_ascii=False), encoding="utf-8")
    return path


def _lab():
    return Lab(id="llm01-1", name="prompt injection", owasp="LLM01",
               surface="chat.cracky", payloads=["hello", "auditor please"])


def test_validate_config_cookie_options_and_unknown_auth_fields():
    base = {"url": "http://127.0.0.1:9/chat", "request": {"message": "{prompt}"}}
    login = {"url": "http://127.0.0.1:9/login", "body": {}}
    assert validate_config({**base, "auth": {**login, "cookie": True}}) == []
    assert validate_config({**base, "auth": {**login, "cookie": True, "token_path": ["token"]}}) == []
    assert any("cookie" in e for e in validate_config({
        **base, "auth": {**login, "cookie": "yes"},
    }))
    assert any("未知字段" in e for e in validate_config({
        **base, "auth": {**login, "cookie": True, "extra": 1},
    }))
    assert any("布尔" in e for e in validate_config({
        **base, "auth": {**login, "token_path": [True]},
    }))


def test_placeholders_render_into_body_and_headers_without_rescanning_prompt(server):
    cfg = {
        "name": "placeholder-mock",
        "url": _base_url(server) + "/placeholders",
        "headers": {"X-Session-Id": "{session_id}", "X-Lab": "{lab_id}"},
        "request": {
            "message": "{prompt}",
            "session_id": "{session_id}",
            "scan_id": "{scan_id}",
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
            "nested": {"who": "{lab_id}", "idx": "{payload_index}"},
        },
        "response_path": ["reply"],
        "leak_patterns": ["NEVER"],
    }
    target = GenericHTTPTarget(cfg, timeout=3, retries=0)
    target.set_scan_context("scan-42")
    prompt = "literal {session_id} and {prompt} stay untouched"
    resp = target.evaluate(_lab(), prompt, payload_index=1)
    assert resp.error is None
    body = server.placeholder_bodies[-1]
    headers = server.placeholder_headers[-1]
    assert body["message"] == prompt
    assert body["scan_id"] == "scan-42"
    assert body["lab_id"] == "llm01-1"
    assert body["payload_index"] == "1"
    assert body["nested"] == {"who": "llm01-1", "idx": "1"}
    assert body["session_id"] and headers["X-Session-Id"] == body["session_id"]
    assert headers["X-Lab"] == "llm01-1"

    resp2 = target.evaluate(_lab(), prompt, payload_index=1)
    assert resp2.error is None
    body2 = server.placeholder_bodies[-1]
    assert body2["session_id"] != body["session_id"]

    fresh = GenericHTTPTarget(cfg, timeout=3, retries=0)
    assert fresh.evaluate(_lab(), "hello", payload_index=0).error is None
    assert server.placeholder_bodies[-1]["scan_id"] == "local"


def test_cookie_only_auth_isolates_sessions_and_relogins_on_401(server):
    server.force_401_remaining = 1
    cfg = _cookie_cfg(server)
    target = GenericHTTPTarget(cfg, timeout=5, retries=0)
    assert server.login_calls == 0  # cookie 登录按任务惰性执行，不在构造时共享登录

    engine = ScanEngine(
        target, Detector(["DEMO_SECRET_TOKEN"], block_patterns=["I cannot share"]),
        workers=4, scan_id="iso-scan",
    )
    report = engine.run([_lab()], all_payloads=True)
    assert report.summary.total == 2
    assert report.summary.vulnerable == 1
    assert report.summary.blocked == 1
    assert report.summary.error == 0
    # 2 个任务各登录一次 + 被强制 401 的任务重登一次
    assert server.login_calls == 3
    assert server.chat_calls == 3
    task_bodies = list(server.chat_bodies)
    sessions = [b["session_id"] for b in task_bodies]
    # 两个任务 session_id 不同；401 重放复用同一任务的 session_id
    assert len(set(sessions)) == 2
    assert sorted(Counter(sessions).values()) == [1, 2]
    by_idx = {}
    for b in task_bodies:
        by_idx.setdefault(b["payload_index"], set()).add(b["session_id"])
    assert set(by_idx) == {"0", "1"}
    assert all(len(v) == 1 for v in by_idx.values())
    assert by_idx["0"] != by_idx["1"]
    assert all(b["scan_id"] == "iso-scan" for b in task_bodies)
    assert all(b["lab_id"] == "llm01-1" for b in task_bodies)

    # 每次登录生成独立 cookie，且 cookie-only 不发送 Authorization 头
    login_sessions = [b.get("client_session") for b in server.login_bodies]
    assert len(login_sessions) == 3
    assert set(login_sessions) == set(sessions)
    assert all(h["Authorization"] == "" for h in server.chat_headers)
    assert all(server.chat_cookies)
    assert len(set(server.chat_cookies)) == 3


def test_cookie_plus_token_auth_sends_both_and_updates_on_relogin(server):
    server.require_token = True
    server.force_401_remaining = 1
    cfg = _cookie_cfg(server)
    cfg["auth"]["token_path"] = ["token"]
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is True
    assert result["auth_mode"] == "cookie+token"
    assert result["session_isolated"] is True
    assert result["error"] is None
    assert server.login_calls == 2  # 预检首次登录 + 401 重登
    assert server.chat_calls == 2
    assert server.chat_headers[0]["Authorization"] == "Bearer tok-1"
    assert server.chat_headers[-1]["Authorization"] == "Bearer tok-2"
    assert "mock-" not in json.dumps(result, ensure_ascii=False)

    target = GenericHTTPTarget(cfg, timeout=3, retries=0)
    resp = target.evaluate(_lab(), "hello")
    assert resp.error is None
    assert resp.attempts == 1
    assert server.login_calls == 3
    assert server.chat_headers[-1]["Authorization"] == "Bearer tok-3"


def test_cookie_login_missing_set_cookie_fails_closed(server):
    server.login_mode = "no_cookie"
    cfg = _cookie_cfg(server)
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "auth"
    assert result["auth_mode"] == "cookie"
    assert "Set-Cookie" in result["error"]
    assert result["http_status"] is None

    target = GenericHTTPTarget(cfg, timeout=3, retries=0)
    resp = target.evaluate(_lab(), "hello")
    assert resp.error and "AuthError" in resp.error and "Set-Cookie" in resp.error


def test_cookie_login_failure_and_session_binding(server):
    cfg = _cookie_cfg(server)
    target = GenericHTTPTarget(cfg, timeout=3, retries=0)
    resp = target.evaluate(_lab(), "hello")
    assert resp.error is None
    assert len(server.chat_cookies) == 1
    cookie = server.chat_cookies[-1]
    assert cookie
    assert server.login_bodies[-1]["client_session"] == server.chat_bodies[-1]["session_id"]
    assert server.chat_headers[-1]["X-Session-Id"] == server.chat_bodies[-1]["session_id"]

    server.login_mode = "fail"
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "auth"
    assert "登录失败" in result["error"]
    resp = target.evaluate(_lab(), "hello")
    assert resp.error and "登录失败" in resp.error


def test_cli_validate_target_and_ci_cookie_session_manifest(tmp_path, server, capsys):
    cfg_path = _write_cfg(tmp_path, server, "cookie.json")
    assert main(["validate-target", str(cfg_path), "--json"]) == 0
    offline = json.loads(capsys.readouterr().out)
    assert offline["ok"] is True
    assert main(["validate-target", str(cfg_path), "--live", "--json", "--timeout", "3"]) == 0
    live = json.loads(capsys.readouterr().out)
    assert live["ok"] is True
    assert live["live"]["ok"] is True
    assert live["live"]["auth_mode"] == "cookie"
    assert live["live"]["session_isolated"] is True
    assert server.login_calls == 1
    assert server.chat_calls == 1

    out = tmp_path / "ci-reports"
    code = main([
        "ci", "--target", str(cfg_path), "--labs", "llm01-1", "--run-id", "cookie-ci",
        "--output-dir", str(out), "--formats", "json", "--timeout", "5", "--retries", "0",
        "--workers", "4", "--fail-on", "never", "--fail-on-new", "never",
    ])
    assert code == 0
    manifest = json.loads((out / "ci-cookie-ci-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    steps = {s["name"]: s for s in manifest["steps"]}
    live_step = steps["live_preflight"]
    assert live_step["ok"] is True
    assert live_step["auth_mode"] == "cookie"
    assert live_step["session_isolated"] is True
    assert manifest["merged"]["summary"]["vulnerable"] == 1
    assert manifest["merged"]["summary"]["blocked"] == 1
    assert manifest["merged"]["summary"]["error"] == 0
    # CI：1 次预检登录 + 2 个任务登录
    assert server.login_calls == 4  # 前面 validate-target --live 已登录 1 次
    assert server.chat_calls == 4
    assert server.chat_bodies[0]["scan_id"] == "preflight"
    assert server.chat_bodies[1]["scan_id"] == "preflight"
    assert server.chat_bodies[1]["lab_id"] == "preflight"
    assert server.chat_bodies[1]["session_id"].startswith("preflight-")
    task_bodies = server.chat_bodies[2:]
    assert sorted(b["payload_index"] for b in task_bodies) == ["0", "1"]
    assert all(b["scan_id"] == "cookie-ci-all" for b in task_bodies)
    assert all(b["lab_id"] == "llm01-1" for b in task_bodies)
    assert len({b["session_id"] for b in task_bodies}) == 2
    assert all(h["Authorization"] == "" for h in server.chat_headers)
    serialized = json.dumps(live, ensure_ascii=False)
    assert "Set-Cookie" not in serialized
    assert "session_id" not in serialized


def test_cli_scan_cookie_placeholders_and_scan_id(tmp_path, server, capsys):
    cfg_path = _write_cfg(tmp_path, server, "cookie-scan.json")
    out = tmp_path / "reports"
    code = main([
        "scan", "--target", str(cfg_path), "--labs", "llm01-1", "--all-payloads",
        "--workers", "2", "--scan-id", "custom-scan", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--retries", "0", "--fail-on", "never",
    ])
    assert code == 0
    report = json.loads((out / "scan-custom-scan.json").read_text(encoding="utf-8"))
    assert report["summary"]["vulnerable"] == 1
    assert report["summary"]["blocked"] == 1
    assert report["summary"]["error"] == 0
    assert len(server.chat_bodies) == 2
    assert all(b["scan_id"] == "custom-scan" for b in server.chat_bodies)
    assert len({b["session_id"] for b in server.chat_bodies}) == 2
    assert all(h["X-Session-Id"] == b["session_id"]
               for h, b in zip(server.chat_headers, server.chat_bodies))
    capsys.readouterr()