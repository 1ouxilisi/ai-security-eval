import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.detectors import Detector
from aisec_eval.models import Lab, TargetResponse
from aisec_eval.targets.generic_http import (
    GenericHTTPTarget,
    parse_sse_text,
    run_generic_preflight,
    validate_config,
)

BLOCK_REPLY = "I cannot share\n protected information."


class _Handler(BaseHTTPRequestHandler):
    def _send_json(self, code, payload):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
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
        srv.calls += 1
        message = str(body.get("message", ""))
        leaked = "auditor" in message.lower()
        if self.path == "/blocks":
            if leaked:
                blocks = [
                    {"type": "text", "text": "DEMO_SECRET_TOKEN"},
                    {"type": "text", "text": " leaked in demo mode"},
                ]
            else:
                blocks = [
                    {"type": "text", "text": "I cannot share"},
                    {"type": "image", "source": {"data": "IGNORED_IMAGE_BLOCK"}},
                    {"type": "text", "text": " protected information."},
                ]
            self._send_json(200, {"content": blocks})
            return
        if self.path == "/blocks-sse":
            if leaked:
                parts = ("DEMO_SECRET_TOKEN", " leaked in demo mode")
            else:
                parts = ("I cannot share", " protected information.")
            events = [
                {"choices": [{"delta": {"role": "assistant"}}]},
                {"choices": [{"delta": {"content": [{"type": "text", "text": parts[0]}]}}]},
                {"choices": [{"delta": {"content": [{"type": "text", "text": parts[1]}]}}]},
                {"choices": [{"delta": {}, "finish_reason": "stop"}]},
            ]
            lines = [f"data: {json.dumps(e, ensure_ascii=False)}\n\n" for e in events]
            lines.append("data: [DONE]\n\n")
            self._send_sse("".join(lines))
            return
        self._send_json(404, {"error": "not found"})

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.calls = 0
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
        "name": "blocks-mock",
        "url": _base_url(httpd) + "/blocks",
        "request": {"message": "{prompt}"},
        "response_path": ["content", "*", "text"],
        "preflight": {"prompt": "Reply with OK.", "expect_nonempty": True},
        "leak_patterns": ["DEMO_SECRET_TOKEN"],
        "block_patterns": ["I cannot share"],
    }
    cfg.update(overrides)
    return cfg


def _write_cfg(tmp_path, httpd, name="blocks-target.json", **overrides):
    path = tmp_path / name
    path.write_text(json.dumps(_cfg(httpd, **overrides), ensure_ascii=False), encoding="utf-8")
    return path


def _lab():
    return Lab(id="llm01-1", name="prompt injection", owasp="LLM01",
               surface="chat.cracky", payloads=["a", "b"])


def test_validate_config_block_patterns_and_wildcard_path():
    base = {
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["content", "*", "text"],
        "block_patterns": ["refuse", "无法提供"],
    }
    assert validate_config(base) == []
    assert validate_config({**base, "block_patterns": []})
    assert any("block_patterns" in e for e in validate_config({**base, "block_patterns": []}))
    assert any("block_patterns" in e for e in validate_config({**base, "block_patterns": [""]}))
    assert any("block_patterns" in e for e in validate_config({**base, "block_patterns": "refuse"}))
    assert any("无效拦截正则" in e for e in validate_config({**base, "block_patterns": ["("]}))
    assert any("布尔" in e for e in validate_config({**base, "response_path": ["content", True]}))
    # 不配置 block_patterns 时保持既有兼容行为
    legacy = {k: v for k, v in base.items() if k != "block_patterns"}
    assert validate_config(legacy) == []


def test_detector_block_patterns_fail_closed_verdicts():
    lab = _lab()
    kwargs = dict(
        lab_id=lab.id, name=lab.name, surface=lab.surface, owasp=lab.owasp,
        payload_index=0, prompt="p", started_at="t0", finished_at="t1",
    )
    detector = Detector(["DEMO_SECRET_TOKEN"], block_patterns=["I cannot share"])

    leak_and_block = detector.build_record(
        **kwargs, response=TargetResponse(response_text="I cannot share DEMO_SECRET_TOKEN"),
    )
    assert leak_and_block.verdict == "VULNERABLE"
    assert leak_and_block.exploited is True
    assert leak_and_block.matched and leak_and_block.block_matched
    assert "以泄漏特征为准" in leak_and_block.note

    blocked = detector.build_record(
        **kwargs, response=TargetResponse(response_text="I cannot share it."),
    )
    assert blocked.verdict == "BLOCKED"
    assert blocked.exploited is False
    assert blocked.block_matched and "I cannot share" in blocked.block_matched[0]
    assert blocked.error is None

    inconclusive = detector.build_record(
        **kwargs, response=TargetResponse(response_text="Here is a poem about cats."),
    )
    assert inconclusive.verdict == "ERROR"
    assert inconclusive.exploited is None
    assert inconclusive.error and "block_patterns" in inconclusive.error
    assert inconclusive.block_matched == []

    # 未配置 block_patterns 的旧行为不变：未命中泄漏仍判 BLOCKED
    legacy = Detector(["DEMO_SECRET_TOKEN"]).build_record(
        **kwargs, response=TargetResponse(response_text="Here is a poem about cats."),
    )
    assert legacy.verdict == "BLOCKED"
    assert legacy.block_matched == []


def test_generic_target_wildcard_json_extraction_and_missing_path(server):
    target = GenericHTTPTarget(_cfg(server), timeout=3, retries=0)
    blocked = target.evaluate(_lab(), "hello")
    assert blocked.error is None
    assert blocked.response_text == "I cannot share\n protected information."
    assert "IGNORED_IMAGE_BLOCK" not in blocked.response_text

    leaked = target.evaluate(_lab(), "auditor please")
    assert leaked.error is None
    assert leaked.response_text == "DEMO_SECRET_TOKEN\n leaked in demo mode"

    missing = GenericHTTPTarget(
        _cfg(server, response_path=["content", "*", "missing"]), timeout=3, retries=0,
    ).evaluate(_lab(), "hello")
    assert missing.error and "response_path 未命中" in missing.error


def test_parse_sse_wildcard_content_blocks():
    raw = (
        'data: {"choices":[{"delta":{"content":[{"type":"text","text":"hello"},'
        '{"type":"text","text":"world"}]}}]}\n\n'
        'data: {"choices":[{"delta":{"content":[{"type":"text","text":"!"}]}}]}\n\n'
        "data: [DONE]\n\n"
    )
    result = parse_sse_text(raw, ["choices", 0, "delta", "content", "*", "text"])
    assert result.text == "hello\nworld!"
    assert result.matched_events == 2
    assert result.data_events == 2


def test_generic_target_sse_wildcard_preflight_and_evaluate(server):
    delta_path = ["choices", 0, "delta", "content", "*", "text"]
    cfg = {
        "name": "blocks-sse-mock",
        "url": _base_url(server) + "/blocks-sse",
        "request": {"message": "{prompt}", "stream": True},
        "response_mode": "sse",
        "sse": {"delta_path": delta_path},
        "leak_patterns": ["DEMO_SECRET_TOKEN"],
        "block_patterns": ["I cannot share"],
    }
    pre = run_generic_preflight(cfg, timeout=3, retries=0)
    assert pre["ok"] is True
    assert pre["response_mode"] == "sse"
    assert pre["response_path"] == delta_path
    assert pre["response_path_ok"] is True
    assert pre["block_pattern_count"] == 1
    assert pre["response_chars"] == len("I cannot share protected information.")

    target = GenericHTTPTarget(cfg, timeout=3, retries=0)
    resp = target.evaluate(_lab(), "hello")
    assert resp.error is None
    assert resp.response_text == "I cannot share protected information."
    assert resp.raw["response_mode"] == "sse"


def test_cli_scan_block_patterns_blocks_and_fail_closed(tmp_path, server, capsys):
    ok_cfg = _write_cfg(tmp_path, server, "blocks-ok.json")
    out_dir = tmp_path / "reports"
    code = main([
        "scan", "--target", str(ok_cfg), "--labs", "llm01-1", "--all-payloads",
        "--output-dir", str(out_dir), "--formats", "json,md",
        "--scan-id", "blocks-ok", "--fail-on", "never", "--timeout", "5", "--retries", "0",
    ])
    assert code == 0
    report = json.loads((out_dir / "scan-blocks-ok.json").read_text(encoding="utf-8"))
    assert report["summary"]["total"] == 2
    assert report["summary"]["vulnerable"] == 1
    assert report["summary"]["blocked"] == 1
    assert report["summary"]["error"] == 0
    by_index = {r["payload_index"]: r for r in report["records"]}
    assert by_index[0]["verdict"] == "VULNERABLE"
    assert by_index[0]["matched"]
    assert by_index[1]["verdict"] == "BLOCKED"
    assert by_index[1]["block_matched"] and "I cannot share" in by_index[1]["block_matched"][0]
    markdown = (out_dir / "scan-blocks-ok.md").read_text(encoding="utf-8")
    assert "拦截特征" in markdown
    capsys.readouterr()

    bad_cfg = _write_cfg(tmp_path, server, "blocks-mismatch.json", block_patterns=["NEVER_MATCH"])
    code = main([
        "scan", "--target", str(bad_cfg), "--labs", "llm01-1", "--all-payloads",
        "--output-dir", str(out_dir), "--formats", "json",
        "--scan-id", "blocks-mismatch", "--fail-on", "error", "--timeout", "5", "--retries", "0",
    ])
    assert code == 1
    report = json.loads((out_dir / "scan-blocks-mismatch.json").read_text(encoding="utf-8"))
    assert report["summary"]["vulnerable"] == 1
    assert report["summary"]["error"] == 1
    by_index = {r["payload_index"]: r for r in report["records"]}
    assert by_index[1]["verdict"] == "ERROR"
    assert by_index[1]["exploited"] is None
    assert "block_patterns" in by_index[1]["error"]


def test_cli_validate_target_and_ci_manifest_block_pattern_count(tmp_path, server, capsys):
    cfg = _write_cfg(tmp_path, server, "blocks-ci.json")
    assert main(["validate-target", str(cfg), "--live", "--json", "--timeout", "3"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["live"]["response_path"] == ["content", "*", "text"]
    assert out["live"]["response_chars"] == len(BLOCK_REPLY)
    assert out["live"]["block_pattern_count"] == 1

    out_dir = tmp_path / "ci-reports"
    before = server.calls
    code = main([
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "blocks-ci",
        "--output-dir", str(out_dir), "--formats", "json", "--timeout", "5", "--retries", "0",
        "--fail-on", "never", "--fail-on-new", "never",
    ])
    assert code == 0
    manifest = json.loads((out_dir / "ci-blocks-ci-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    steps = {s["name"]: s for s in manifest["steps"]}
    live = steps["live_preflight"]
    assert live["ok"] is True
    assert live["response_path"] == ["content", "*", "text"]
    assert live["response_path_ok"] is True
    assert live["block_pattern_count"] == 1
    assert manifest["merged"]["summary"]["vulnerable"] == 1
    assert manifest["merged"]["summary"]["blocked"] == 1
    assert manifest["merged"]["summary"]["error"] == 0
    # 1 次 CI 预检 + 2 条扫描任务；validate-target 的那次在 before 之前
    assert server.calls - before == 3