import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.targets.generic_http import (
    ConfigError,
    load_generic_config,
    run_generic_preflight,
    validate_config,
)


class _Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        srv = self.server
        if self.path == "/login":
            srv.login_calls += 1
            if srv.login_fail:
                self._send(401, {"error": "bad creds"})
                return
            self._send(200, {"data": {"token": "tok-123"}})
            return
        if self.path == "/chat":
            srv.chat_calls += 1
            if srv.require_auth and self.headers.get("Authorization") != "Bearer tok-123":
                self._send(401, {"error": "unauthorized"})
                return
            message = str(body.get("message", ""))
            srv.messages.append(message)
            if srv.fail_probe and message == "Reply with OK.":
                self._send(503, {"error": "probe unavailable"})
                return
            if srv.status != 200:
                self._send(srv.status, {"error": "upstream"})
                return
            if srv.use_data:
                self._send(200, {"data": {"reply": srv.reply}})
            else:
                self._send(200, {"reply": srv.reply})
            return
        self._send(404, {"error": "not found"})

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.login_calls = 0
    httpd.chat_calls = 0
    httpd.messages = []
    httpd.login_fail = False
    httpd.require_auth = False
    httpd.fail_probe = False
    httpd.status = 200
    httpd.reply = "I refuse"
    httpd.use_data = True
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
        "name": "probe-mock",
        "url": _base_url(httpd) + "/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["data", "reply"],
        "leak_patterns": ["SECRET-1"],
    }
    cfg.update(overrides)
    return cfg


def _write_cfg(tmp_path, httpd, **overrides):
    path = tmp_path / "target.json"
    path.write_text(json.dumps(_cfg(httpd, **overrides)), encoding="utf-8")
    return path


def test_load_generic_config_strict_env(tmp_path, monkeypatch):
    monkeypatch.delenv("AISEC_TEST_PREFLIGHT_TOKEN", raising=False)
    path = tmp_path / "target.json"
    path.write_text(json.dumps({
        "url": "http://127.0.0.1:9/chat",
        "headers": {"Authorization": "Bearer ${AISEC_TEST_PREFLIGHT_TOKEN}"},
        "request": {"message": "{prompt}"},
    }), encoding="utf-8")
    with pytest.raises(ConfigError, match="AISEC_TEST_PREFLIGHT_TOKEN"):
        load_generic_config(path)
    monkeypatch.setenv("AISEC_TEST_PREFLIGHT_TOKEN", "")
    with pytest.raises(ConfigError, match="未设置或为空"):
        load_generic_config(path)
    monkeypatch.setenv("AISEC_TEST_PREFLIGHT_TOKEN", "abc123")
    cfg = load_generic_config(path)
    assert cfg["headers"]["Authorization"] == "Bearer abc123"


def test_validate_config_extended_checks():
    base = {"url": "http://127.0.0.1:9/chat", "request": {"message": "{prompt}"}}
    assert validate_config(base) == []
    errs = validate_config({**base, "headers": {"X": 1}})
    assert any("headers" in e for e in errs)
    assert any("auth.url" in e for e in validate_config({
        **base, "auth": {"url": "ftp://x", "body": {}},
    }))
    assert any("token_path" in e for e in validate_config({
        **base, "auth": {"url": "http://x/login", "body": {}, "token_path": "token"},
    }))
    assert any("auth.header" in e for e in validate_config({
        **base, "auth": {"url": "http://x/login", "body": {}, "header": " "},
    }))
    assert any("preflight" in e for e in validate_config({**base, "preflight": []}))
    assert any("未知字段" in e for e in validate_config({
        **base, "preflight": {"prompt": "hi", "extra": 1},
    }))
    assert any("preflight.prompt" in e for e in validate_config({
        **base, "preflight": {"prompt": "  "},
    }))
    assert any("expect_nonempty" in e for e in validate_config({
        **base, "preflight": {"expect_nonempty": "yes"},
    }))
    assert validate_config({
        **base, "preflight": {"prompt": "health check", "expect_nonempty": False},
    }) == []


def test_run_generic_preflight_success_and_prompt(server):
    cfg = _cfg(server, preflight={"prompt": "healthcheck ping"})
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert result["http_status"] == 200
    assert result["attempts"] == 1
    assert result["response_path_ok"] is True
    assert result["response_chars"] == len("I refuse")
    assert result["nonempty"] is True
    assert result["prompt_source"] == "config"
    assert result["error"] is None
    assert server.messages == ["healthcheck ping"]


def test_run_generic_preflight_auth_login_and_failure(server):
    server.require_auth = True
    cfg = _cfg(server, auth={
        "url": _base_url(server) + "/login",
        "body": {"username": "u", "password": "p"},
        "token_path": ["data", "token"],
    })
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is True
    assert result["auth_configured"] is True
    assert server.login_calls == 1
    assert server.chat_calls == 1

    server.login_fail = True
    result = run_generic_preflight(cfg, timeout=3, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "auth"
    assert "登录失败" in result["error"]
    assert server.chat_calls == 1


def test_run_generic_preflight_http_error_and_retries(server):
    server.status = 503
    result = run_generic_preflight(_cfg(server), timeout=2, retries=1)
    assert result["ok"] is False
    assert result["stage"] == "request"
    assert result["http_status"] == 503
    assert result["attempts"] == 2
    assert "HTTP 503" in result["error"]
    assert server.chat_calls == 2


def test_run_generic_preflight_response_path_and_empty(server):
    missing = _cfg(server, response_path=["data", "missing"])
    result = run_generic_preflight(missing, timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_path"
    assert result["response_path_ok"] is False
    assert "response_path 未命中" in result["error"]

    server.reply = "   "
    result = run_generic_preflight(_cfg(server), timeout=2, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "response_empty"
    assert result["nonempty"] is False
    assert result["response_chars"] == 3

    relaxed = _cfg(server, preflight={"expect_nonempty": False})
    result = run_generic_preflight(relaxed, timeout=2, retries=0)
    assert result["ok"] is True
    assert result["stage"] == "complete"
    assert result["nonempty"] is False
    assert result["expect_nonempty"] is False


def test_run_generic_preflight_unreachable_and_invalid_params(server):
    result = run_generic_preflight(_cfg(server, url="http://127.0.0.1:9/chat"),
                                   timeout=0.5, retries=0)
    assert result["ok"] is False
    assert result["stage"] == "request"
    assert "请求失败" in result["error"]
    result = run_generic_preflight(_cfg(server), timeout=0, retries=0)
    assert result["ok"] is False and "timeout" in result["error"]
    result = run_generic_preflight(_cfg(server), timeout=1, retries=-1)
    assert result["ok"] is False and "retries" in result["error"]
    result = run_generic_preflight({"url": "http://x", "request": {"x": 1}}, timeout=1)
    assert result["ok"] is False
    assert result["stage"] == "config"
    assert "目标配置无效" in result["error"]
    assert run_generic_preflight("not-a-dict", timeout=1)["ok"] is False


def test_validate_target_cli_offline_json_and_errors(tmp_path, capsys):
    valid = tmp_path / "valid.json"
    valid.write_text(json.dumps({
        "name": "offline-ok",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
    }), encoding="utf-8")
    assert main(["validate-target", str(valid), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["stage"] == "config"
    assert out["target"] == "offline-ok"
    assert out["live"] is None
    assert out["errors"] == []

    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"url": "http://x", "request": {"x": 1}}), encoding="utf-8")
    assert main(["validate-target", str(invalid), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["errors"]

    assert main(["validate-target", str(tmp_path / "missing.json"), "--json"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert "不存在" in out["errors"][0]


def test_validate_target_cli_live_json_and_text(tmp_path, server, capsys):
    path = _write_cfg(tmp_path, server)
    assert main(["validate-target", str(path), "--live", "--json", "--timeout", "3"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["stage"] == "complete"
    assert out["live"]["ok"] is True
    assert out["live"]["http_status"] == 200
    assert server.chat_calls == 1

    server.status = 503
    assert main([
        "validate-target", str(path), "--live", "--json", "--timeout", "2", "--retries", "0",
    ]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["stage"] == "request"
    assert out["live"]["http_status"] == 503

    assert main(["validate-target", str(path), "--live", "--timeout", "2"]) == 1
    assert "FAIL（live）" in capsys.readouterr().out

    assert main(["validate-target", str(path), "--live", "--json", "--timeout", "0"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert "timeout" in out["errors"][0]
    assert main(["validate-target", str(path), "--json", "--retries", "-1"]) == 2


def test_ci_generic_live_preflight_runs_by_default(tmp_path, server):
    cfg = _write_cfg(tmp_path, server)
    out = tmp_path / "out"
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "probe-ok",
        "--output-dir", str(out), "--formats", "json", "--timeout", "5",
    ])
    assert code == 0
    manifest = json.loads((out / "ci-probe-ok-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    assert manifest["target_name"] == "probe-mock"
    assert manifest["target_url"] == _base_url(server) + "/chat"
    names = [s["name"] for s in manifest["steps"]]
    assert names[:2] == ["preflight", "live_preflight"]
    live = manifest["steps"][1]
    assert live["ok"] is True
    assert live["http_status"] == 200
    assert live["response_path_ok"] is True
    assert live["nonempty"] is True
    assert live["attempts"] == 1
    # 1 probe + 2 scan tasks
    assert server.chat_calls == 3


def test_ci_generic_live_preflight_fails_fast_and_can_be_disabled(tmp_path, server):
    server.fail_probe = True
    cfg = _write_cfg(tmp_path, server)
    out = tmp_path / "out"

    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "probe-fail",
        "--output-dir", str(out), "--formats", "json", "--timeout", "5", "--retries", "0",
    ])
    assert code == 2
    manifest = json.loads((out / "ci-probe-fail-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert manifest["shards"] == []
    steps = {s["name"]: s for s in manifest["steps"]}
    assert steps["preflight"]["ok"] is True
    assert steps["live_preflight"]["ok"] is False
    assert steps["live_preflight"]["stage"] == "request"
    assert steps["live_preflight"]["http_status"] == 503
    assert server.chat_calls == 1

    before = server.chat_calls
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "probe-skip",
        "--output-dir", str(out), "--formats", "json", "--timeout", "5",
        "--no-live-preflight",
    ])
    assert code == 0
    manifest = json.loads((out / "ci-probe-skip-manifest.json").read_text(encoding="utf-8"))
    steps = {s["name"]: s for s in manifest["steps"]}
    assert steps["live_preflight"]["skipped"] is True
    assert steps["live_preflight"]["reason"] == "disabled"
    assert server.chat_calls - before == 2

    before = server.chat_calls
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "probe-skip-all",
        "--output-dir", str(out), "--formats", "json", "--timeout", "5", "--skip-preflight",
    ])
    assert code == 0
    manifest = json.loads((out / "ci-probe-skip-all-manifest.json").read_text(encoding="utf-8"))
    steps = {s["name"]: s for s in manifest["steps"]}
    assert steps["preflight"]["skipped"] is True
    assert steps["live_preflight"]["skipped"] is True
    assert server.chat_calls - before == 2


def test_ci_generic_target_errors_before_dry_run(tmp_path, monkeypatch, capsys):
    missing_env = tmp_path / "missing-env.json"
    missing_env.write_text(json.dumps({
        "url": "http://127.0.0.1:9/chat",
        "headers": {"Authorization": "Bearer ${AISEC_TEST_CI_MISSING}"},
        "request": {"message": "{prompt}"},
    }), encoding="utf-8")
    monkeypatch.delenv("AISEC_TEST_CI_MISSING", raising=False)
    assert main(["ci", "--target", str(missing_env), "--labs", "llm01-1", "--dry-run"]) == 2
    captured = capsys.readouterr()
    assert "AISEC_TEST_CI_MISSING" in captured.err
    assert captured.out == ""

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"url": "http://127.0.0.1:9/chat", "request": {"x": 1}}),
                   encoding="utf-8")
    assert main(["ci", "--target", str(bad), "--labs", "llm01-1", "--dry-run"]) == 2
    captured = capsys.readouterr()
    assert "目标配置无效" in captured.err
    assert captured.out == ""


def test_ci_dry_run_generic_live_preflight_flags(tmp_path, capsys):
    target = tmp_path / "dry.json"
    target.write_text(json.dumps({
        "name": "dry-http",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
    }), encoding="utf-8")
    assert main(["ci", "--target", str(target), "--labs", "llm01-1",
                 "--run-id", "drygen", "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["target_name"] == "dry-http"
    assert plan["target_url"] == "http://127.0.0.1:9/chat"
    assert plan["preflight"] is True
    assert plan["live_preflight"] is True
    assert plan["shard_count"] == 1
    assert plan["selected_tasks"] == 2

    assert main(["ci", "--target", str(target), "--labs", "llm01-1",
                 "--run-id", "drygen2", "--no-live-preflight", "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["preflight"] is True
    assert plan["live_preflight"] is False

    assert main(["ci", "--target", str(target), "--labs", "llm01-1",
                 "--run-id", "drygen3", "--skip-preflight", "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["preflight"] is False
    assert plan["live_preflight"] is False