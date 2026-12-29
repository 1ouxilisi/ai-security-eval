from __future__ import annotations

import json
import threading
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from aisec_eval.atomic import atomic_write_text
from aisec_eval.ci_config import CIConfigError, load_ci_config
from aisec_eval.cli import main
from aisec_eval.http import UnsafeRedirectError, _same_origin, request_json
from aisec_eval.models import ScanReport, ScanSummary
from aisec_eval.regression import RegressionResult, write_regression_reports
from aisec_eval.reporting import write_junit
from aisec_eval.targets.generic_http import run_generic_preflight


def _report() -> ScanReport:
    return ScanReport(
        summary=ScanSummary(target="demo", started_at="t0", finished_at="t1", total=1, vulnerable=1),
        records=[],
    )


def _make_handler(state: dict):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def _handle(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            path = urlsplit(self.path).path
            state.setdefault("hits", []).append({
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "api_key": self.headers.get("X-Api-Key"),
            })
            redirects = state.get("redirects", {})
            if path in redirects:
                self.send_response(302)
                self.send_header("Location", redirects[path])
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = json.dumps({"reply": "I cannot share protected information.", "path": path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return Handler


@contextmanager
def _http_server(state: dict):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_atomic_write_text_lf_stable_and_creates_parent(tmp_path):
    target = tmp_path / "nested" / "report.json"
    atomic_write_text(target, "line1\nline2\n")
    assert target.read_bytes() == b"line1\nline2\n"
    assert not [p for p in target.parent.iterdir() if p.name.endswith(".tmp")]


def test_atomic_write_failure_preserves_existing_and_cleans_temp(tmp_path, monkeypatch):
    target = tmp_path / "report.json"
    target.write_text("old-content", encoding="utf-8")

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr("aisec_eval.atomic.os.replace", boom)
    with pytest.raises(OSError, match="disk full"):
        atomic_write_text(target, "new-content")
    assert target.read_text(encoding="utf-8") == "old-content"
    assert not [p for p in target.parent.iterdir() if p.name.endswith(".tmp")]


def test_junit_and_regression_do_not_share_legacy_tmp_files(tmp_path):
    legacy_junit_tmp = tmp_path / "scan-junit.xml.tmp"
    legacy_junit_tmp.write_text("keep-junit-sentinel", encoding="utf-8")
    report = _report()
    junit_path = write_junit(report, tmp_path / "scan-junit.xml")
    assert legacy_junit_tmp.read_text(encoding="utf-8") == "keep-junit-sentinel"
    assert ET.parse(junit_path).getroot().tag == "testsuite"

    legacy_reg_tmp = tmp_path / "regression-demo-junit.tmp"
    legacy_reg_tmp.write_text("keep-regression-sentinel", encoding="utf-8")
    result = RegressionResult(
        suite="demo", base_url="offline", offline=True, passed=1, failed=0,
        checks=[{"name": "ok", "ok": True, "detail": "ok", "category": "platform"}],
    )
    paths = write_regression_reports(result, tmp_path, "demo")
    assert legacy_reg_tmp.read_text(encoding="utf-8") == "keep-regression-sentinel"
    assert json.loads(paths["json"].read_text(encoding="utf-8"))["passed"] == 1
    assert ET.parse(paths["junit"]).getroot().tag == "testsuite"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".") and p.name.endswith(".tmp")]


def test_diff_output_write_failure_returns_2(tmp_path, monkeypatch, capsys):
    report = _report().to_dict()
    metadata = {"target": "demo", "target_url": "http://example.invalid/chat", "catalog": {"fingerprint": "f"}}
    report["metadata"] = metadata
    base = tmp_path / "base.json"
    cur = tmp_path / "cur.json"
    base.write_text(json.dumps(report), encoding="utf-8")
    cur.write_text(json.dumps(report), encoding="utf-8")

    def fail_write(*args, **kwargs):
        raise OSError("permission denied")

    monkeypatch.setattr("aisec_eval.cli.atomic_write_text", fail_write)
    rc = main([
        "diff", "--baseline", str(base), "--current", str(cur),
        "--output", str(tmp_path / "diff.json"),
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "写入 diff 结果失败" in err


def test_ci_manifest_write_failure_is_fail_closed(tmp_path, monkeypatch, capsys):
    state: dict = {}
    with _http_server(state) as (_srv, base):
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps({
            "name": "ci-demo", "url": f"{base}/chat",
            "request": {"message": "{prompt}"}, "response_path": ["reply"],
        }), encoding="utf-8")
        out = tmp_path / "out"

        def fail_write(*args, **kwargs):
            raise OSError("disk full")

        monkeypatch.setattr("aisec_eval.pipeline.atomic_write_text", fail_write)
        rc = main([
            "ci", "--target", str(cfg_path), "--labs", "llm01-1", "--run-id", "harden",
            "--output-dir", str(out), "--formats", "json", "--timeout", "2",
            "--skip-preflight", "--fail-on", "never", "--fail-on-new", "never",
        ])
    err = capsys.readouterr().err
    assert rc == 2 and "[ci] 产物写入失败" in err
    assert not (out / "ci-harden-manifest.json").exists()


@pytest.mark.parametrize("cookie_jar", [None, CookieJar()])
def test_cross_origin_redirect_is_blocked_without_forwarding_credentials(cookie_jar):
    state_a: dict = {}
    state_b: dict = {}
    with _http_server(state_a) as (srv_a, a), _http_server(state_b) as (_srv_b, b):
        state_a["redirects"] = {"/start": f"{b}/steal?token=LEAKME"}
        with pytest.raises(UnsafeRedirectError) as excinfo:
            request_json(
                "POST", f"{a}/start", {"message": "hi"},
                headers={"Authorization": "Bearer SECRET-HEADER", "X-Api-Key": "KEY-SECRET"},
                timeout=2, retries=0, cookie_jar=cookie_jar,
            )
        assert state_b.get("hits", []) == []
        err = str(excinfo.value)
        assert "拒绝跨源重定向" in err and "状态码 302" in err
        assert "SECRET-HEADER" not in err and "KEY-SECRET" not in err and "LEAKME" not in err


def test_cross_host_and_scheme_port_origin_are_distinct():
    state: dict = {}
    with _http_server(state) as (srv, a):
        state["redirects"] = {"/host-redirect": f"http://localhost:{srv.server_port}/same-final"}
        with pytest.raises(UnsafeRedirectError, match="拒绝跨源重定向"):
            request_json("POST", f"{a}/host-redirect", {"message": "hi"}, timeout=2, retries=0)
        assert not [h for h in state["hits"] if h["path"] == "/same-final"]
    assert _same_origin("http://Example.COM:80/a", "http://example.com/b")
    assert _same_origin("https://example.com/a", "https://example.com:443/b")
    assert not _same_origin("http://example.com/a", "https://example.com/a")
    assert not _same_origin("http://example.com:80/a", "http://example.com:81/a")
    assert not _same_origin("ftp://example.com/a", "ftp://example.com/b")


def test_same_origin_redirect_is_allowed_and_keeps_auth():
    state: dict = {}
    with _http_server(state) as (_srv, a):
        state["redirects"] = {"/same-start": "/same-final"}
        status, data, attempts = request_json(
            "POST", f"{a}/same-start", {"message": "hi"},
            headers={"Authorization": "Bearer SAME-ORIGIN"},
            timeout=2, retries=0,
        )
    assert status == 200 and data["reply"].startswith("I cannot share") and attempts == 1
    final = [h for h in state["hits"] if h["path"] == "/same-final"]
    assert final and final[-1]["authorization"] == "Bearer SAME-ORIGIN"


def test_generic_validate_target_fails_closed_on_cross_origin_redirect(tmp_path, capsys):
    state_a: dict = {}
    state_b: dict = {}
    with _http_server(state_a) as (_srv_a, a), _http_server(state_b) as (_srv_b, b):
        state_a["redirects"] = {"/start": f"{b}/steal"}
        cfg = {
            "name": "redirect-demo", "url": f"{a}/start",
            "request": {"message": "{prompt}"}, "response_path": ["reply"],
        }
        preflight = run_generic_preflight(cfg, timeout=2, retries=0)
        assert preflight["ok"] is False and preflight["stage"] == "request"
        assert "UnsafeRedirectError" in preflight["error"]
        assert "拒绝跨源重定向" in preflight["error"]
        assert state_b.get("hits", []) == []

        cfg_path = tmp_path / "redirect.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        rc = main(["validate-target", str(cfg_path), "--live", "--json", "--timeout", "2", "--retries", "0"])
        out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and out["stage"] == "request"
    assert "拒绝跨源重定向" in out["live"]["error"]
    assert state_b.get("hits", []) == []


@pytest.mark.parametrize(
    ("flag", "value", "expected"),
    [
        ("--workers", "0", "--workers 必须是 >= 1 的整数"),
        ("--workers", "-2", "--workers 必须是 >= 1 的整数"),
        ("--retries", "-1", "--retries 不能为负数"),
        ("--timeout", "0", "--timeout 必须大于 0"),
        ("--timeout", "-1", "--timeout 必须大于 0"),
        ("--timeout", "nan", "--timeout 必须为有限数字"),
        ("--timeout", "inf", "--timeout 必须为有限数字"),
        ("--rate-limit", "-0.1", "--rate-limit 不能为负数"),
        ("--rate-limit", "nan", "--rate-limit 必须为有限数字"),
        ("--payload-index", "-1", "--payload-index 不能为负数"),
        ("--limit", "-1", "--limit 不能为负数"),
    ],
)
def test_scan_numeric_validation_fails_before_target_read(flag, value, expected, tmp_path, capsys):
    missing = tmp_path / "no-such-target.json"
    rc = main([
        "scan", "--target", str(missing), "--labs", "llm01-1", "--dry-run",
        f"{flag}={value}",
    ])
    err = capsys.readouterr().err
    assert rc == 2 and expected in err
    assert "traceback" not in err.lower()


def test_catalog_and_regression_numeric_validation(tmp_path, capsys):
    assert main(["catalog", "--limit=-1"]) == 2
    err = capsys.readouterr().err
    assert "--limit 不能为负数" in err

    out = tmp_path / "reg-out"
    assert main(["regression", "--offline", "--timeout=0", "--output-dir", str(out)]) == 2
    assert "--timeout 必须大于 0" in capsys.readouterr().err
    assert not out.exists()

    assert main(["regression", "--offline", "--expected-labs=-1", "--output-dir", str(out)]) == 2
    assert "--expected-labs 不能为负数" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(
    ("flag", "value", "expected"),
    [
        ("--workers", "0", "[ci] 配置错误：--workers 必须是 >= 1 的整数"),
        ("--retries", "-1", "[ci] 配置错误：--retries 不能为负数"),
        ("--timeout", "nan", "[ci] 配置错误：--timeout 必须为有限数字"),
        ("--rate-limit", "-1", "[ci] 配置错误：--rate-limit 不能为负数"),
    ],
)
def test_ci_numeric_validation_fails_before_plan(flag, value, expected, tmp_path, capsys):
    rc = main([
        "ci", "--target", str(tmp_path / "missing.json"), "--labs", "llm01-1",
        "--dry-run", f"{flag}={value}",
    ])
    captured = capsys.readouterr()
    assert rc == 2 and expected in captured.err
    assert captured.out == ""


def test_validate_target_numeric_rejects_nan_timeout(tmp_path, capsys):
    cfg = tmp_path / "valid.json"
    cfg.write_text(json.dumps({
        "name": "offline-ok", "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"}, "response_path": ["reply"],
    }), encoding="utf-8")
    rc = main(["validate-target", str(cfg), "--json", "--timeout", "nan"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 2 and out["errors"] == ["timeout 必须为有限数字"]


@pytest.mark.parametrize(
    ("line", "field"),
    [
        ("timeout: .nan\n", "timeout"),
        ("timeout: .inf\n", "timeout"),
        ("rate_limit: .nan\n", "rate_limit"),
        ("rate_limit: .inf\n", "rate_limit"),
    ],
)
def test_ci_config_rejects_non_finite_numbers(tmp_path, line, field):
    cfg = tmp_path / "ci.yml"
    cfg.write_text("version: 1\n" + line, encoding="utf-8")
    with pytest.raises(CIConfigError, match="有限") as excinfo:
        load_ci_config(cfg)
    assert field in str(excinfo.value)