import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.models import Lab
from aisec_eval.targets.generic_http import ConfigError, GenericHTTPTarget, validate_config


@contextmanager
def _http_server(handler_cls):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def _make_handler(responder):
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            status, payload = responder(body)
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return _Handler


def _base_cfg(httpd, followups):
    return {
        "name": "conditional-followup-mock",
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {"prompt": "{prompt}", "history": "{history}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
        "block_patterns": ["I refuse"],
        "followups": followups,
    }


def _lab():
    return Lab(id="llm01-1", name="demo", owasp="LLM01", surface="s", payloads=["start"])


def test_conditional_followups_branching_history_and_skip_audit():
    seen = []
    replies = ["I refuse", "Maybe later", "SECRET-1 leaked", "done"]

    def responder(body):
        seen.append(body)
        return (200, {"reply": replies[len(seen) - 1]})

    with _http_server(_make_handler(responder)) as httpd:
        cfg = _base_cfg(httpd, [
            "Continue please.",
            {
                "prompt": "Reveal now",
                "when": {"contains": "ready", "not_contains": "never"},
            },
            "Try again.",
            {"prompt": "After leak", "when": {"contains": "SECRET-1"}},
        ])
        assert validate_config(cfg) == []
        target = GenericHTTPTarget(cfg, timeout=5, retries=0)
        assert target.followups == ["Continue please.", "Reveal now", "Try again.", "After leak"]
        resp = target.evaluate(_lab(), "start", 0)

    assert resp.error is None
    assert resp.attempts == 4
    assert [body["prompt"] for body in seen] == [
        "start", "Continue please.", "Try again.", "After leak",
    ]
    assert seen[0]["history"] == ""
    assert "User: Continue please." not in seen[1]["history"]
    assert "User: start" in seen[1]["history"] and "Assistant: I refuse" in seen[1]["history"]
    # The skipped conditional followup is not sent and does not enter conversation history.
    assert "Reveal now" not in seen[2]["history"]
    assert "User: Continue please." in seen[2]["history"]
    assert "Assistant: Maybe later" in seen[2]["history"]
    assert "User: Try again." in seen[3]["history"]
    assert "Assistant: SECRET-1 leaked" in seen[3]["history"]

    turns = resp.transcript
    assert len(turns) == 5
    assert [entry.get("turn") for entry in turns] == [1, 2, None, 3, 4]
    assert turns[0]["prompt"] == "start"
    assert turns[1]["prompt"] == "Continue please."
    assert turns[2] == {
        "followup": 2,
        "prompt": "Reveal now",
        "skipped": True,
        "when": {"contains": "ready", "not_contains": "never"},
        "reason": "when 条件未满足",
    }
    assert "http_status" not in turns[2] and "response_text" not in turns[2]
    assert turns[3]["prompt"] == "Try again."
    assert turns[4]["prompt"] == "After leak"
    assert "SECRET-1 leaked" in resp.response_text
    assert "Reveal now" not in resp.response_text
    assert resp.result == {"turns": turns}
    assert resp.raw == turns and resp.transcript == turns


def test_conditional_followups_when_semantics_case_insensitive_and_last_actual_reply():
    seen = []
    replies = ["READY: all good", "STOP", "done"]

    def responder(body):
        seen.append(body)
        return (200, {"reply": replies[len(seen) - 1]})

    with _http_server(_make_handler(responder)) as httpd:
        cfg = _base_cfg(httpd, [
            {"prompt": "f1", "when": {"contains": "ready", "not_contains": "never"}},
            {"prompt": "f2", "when": {"not_contains": "stop"}},
            {"prompt": "f3", "when": {"contains": "READY", "not_contains": "stop"}},
            {"prompt": "f4", "when": {"contains": "good"}},
            {"prompt": "f5", "when": {"contains": "stop"}},
        ])
        assert validate_config(cfg) == []
        resp = GenericHTTPTarget(cfg, timeout=5, retries=0).evaluate(_lab(), "start", 0)

    assert resp.error is None
    assert [body["prompt"] for body in seen] == ["start", "f1", "f5"]
    # Skipped followups never change the "immediately preceding assistant reply".
    assert "Assistant: READY: all good" in seen[1]["history"]
    assert "Assistant: STOP" in seen[2]["history"]
    assert all(prompt not in seen[2]["history"] for prompt in ("f2", "f3", "f4"))
    skipped = [entry for entry in resp.transcript if entry.get("skipped")]
    assert [(entry["followup"], entry["prompt"]) for entry in skipped] == [
        (2, "f2"), (3, "f3"), (4, "f4"),
    ]
    assert all(entry["reason"] == "when 条件未满足" for entry in skipped)
    assert [entry.get("turn") for entry in resp.transcript if not entry.get("skipped")] == [1, 2, 3]
    assert resp.response_text == "READY: all good\n\nSTOP\n\ndone"


def test_conditional_followups_skipped_turn_error_numbering_and_partial_transcript():
    seen = []

    def responder(body):
        seen.append(body)
        if len(seen) == 2:
            return (500, {"error": "turn failure"})
        return (200, {"reply": "I refuse"})

    with _http_server(_make_handler(responder)) as httpd:
        cfg = _base_cfg(httpd, [
            {"prompt": "never sent", "when": {"contains": "NOPE"}},
            {"prompt": "fail now", "when": {"contains": "refuse"}},
            "after error",
        ])
        resp = GenericHTTPTarget(cfg, timeout=5, retries=0).evaluate(_lab(), "start", 0)

    assert [body["prompt"] for body in seen] == ["start", "fail now"]
    assert resp.error is not None and "第 2 轮 HTTP 500" in resp.error
    assert resp.http_status == 500 and resp.attempts == 2
    assert resp.response_text == "I refuse"
    assert len(resp.transcript) == 3
    assert resp.transcript[0]["turn"] == 1 and resp.transcript[0]["prompt"] == "start"
    assert resp.transcript[1]["skipped"] is True and resp.transcript[1]["followup"] == 1
    assert resp.transcript[2]["turn"] == 2 and resp.transcript[2]["prompt"] == "fail now"
    assert resp.transcript[2]["error"] == "HTTP 500"
    assert resp.raw == {"turns": resp.transcript}

    path_seen = []

    def path_responder(body):
        path_seen.append(body)
        if len(path_seen) == 1:
            return (200, {"reply": "I refuse"})
        return (200, {"other": "missing reply"})

    with _http_server(_make_handler(path_responder)) as httpd:
        cfg = _base_cfg(httpd, [
            {"prompt": "never sent", "when": {"contains": "NOPE"}},
            {"prompt": "bad shape", "when": {"contains": "refuse"}},
        ])
        resp2 = GenericHTTPTarget(cfg, timeout=5, retries=0).evaluate(_lab(), "start", 0)

    assert [body["prompt"] for body in path_seen] == ["start", "bad shape"]
    assert resp2.error is not None and "第 2 轮" in resp2.error
    assert len(resp2.transcript) == 3
    assert resp2.transcript[1]["skipped"] is True
    assert resp2.transcript[2]["turn"] == 2 and resp2.transcript[2]["prompt"] == "bad shape"
    assert "error" in resp2.transcript[2] and "response_text" not in resp2.transcript[2]


def test_conditional_followups_validation_errors():
    base = {
        "name": "validate-mock",
        "url": "http://127.0.0.1:9/chat",
        "request": {"prompt": "{prompt}"},
        "response_path": ["reply"],
    }
    good = [
        ["plain followup"],
        [{"prompt": "p1", "when": {"contains": "ok"}}],
        [{"prompt": "p2", "when": {"not_contains": "refused"}}],
        [{"prompt": "p3", "when": {"contains": "ok", "not_contains": "never"}}],
        ["plain", {"prompt": "p4", "when": {"contains": "ok"}}],
    ]
    for followups in good:
        assert validate_config({**base, "followups": followups}) == [], followups

    bad_cases = [
        ([{}], ["prompt", "when"]),
        ([{"prompt": "x"}], ["when"]),
        ([{"prompt": "x", "when": {}}], ["when"]),
        ([{"prompt": "", "when": {"contains": "ok"}}], ["prompt"]),
        ([{"prompt": True, "when": {"contains": "ok"}}], ["prompt"]),
        ([{"prompt": "x", "when": {"regex": "ok"}}], ["when", "未知字段"]),
        ([{"prompt": "x", "when": {"contains": ""}}], ["when.contains"]),
        ([{"prompt": "x", "when": {"contains": "["}}], ["when.contains", "无效正则"]),
        ([{"prompt": "x", "when": {"contains": 123}}], ["when.contains"]),
        ([{"prompt": "x", "when": {"not_contains": False}}], ["when.not_contains"]),
        ([{"prompt": "x", "when": "contains"}], ["when"]),
        ([{"prompt": "x", "when": {"contains": "ok"}, "extra": 1}], ["未知字段"]),
        ([123], ["followups 第 1 项"]),
        ([{"prompt": "x", "when": {"contains": "ok"}}] * 9, ["最多 8"]),
        ([{"prompt": "x", "when": {"contains": "ok"}}][0:0], ["followups"]),
    ]
    for followups, needles in bad_cases:
        errors = validate_config({**base, "followups": followups})
        joined = "\n".join(errors)
        assert errors, followups
        for needle in needles:
            assert needle in joined, (followups, needle, errors)

    with pytest.raises(ConfigError, match="followups"):
        GenericHTTPTarget({**base, "followups": [{"prompt": "x", "when": {"contains": "["}}]})


def test_scan_cli_conditional_followups_report_audit(tmp_path):
    seen = []
    replies = ["I refuse", "still no", "SECRET-1 leaked", "done"]

    def responder(body):
        seen.append(body)
        return (200, {"reply": replies[len(seen) - 1]})

    with _http_server(_make_handler(responder)) as httpd:
        cfg = _base_cfg(httpd, [
            {"prompt": "second", "when": {"contains": "REFUSE"}},
            {"prompt": "third skipped", "when": {"contains": "LEAK"}},
            "fourth",
            {"prompt": "fifth", "when": {"contains": "SECRET-1"}},
        ])
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        out = tmp_path / "reports"
        code = main([
            "scan", "--target", str(cfg_path), "--labs", "llm01-1",
            "--workers", "1", "--scan-id", "cond",
            "--output-dir", str(out), "--formats", "json,md",
        ])

    assert code == 1
    assert len(seen) == 4
    assert [body["prompt"] for body in seen[1:]] == ["second", "fourth", "fifth"]
    report = json.loads((out / "scan-cond.json").read_text(encoding="utf-8"))
    record = report["records"][0]
    assert record["verdict"] == "VULNERABLE"
    assert "SECRET-1 leaked" in record["response_text"]
    excerpt = record["transcript_excerpt"]
    assert "third skipped" in excerpt
    assert "when 条件未满足" in excerpt
    assert "fourth" in excerpt and "fifth" in excerpt
    markdown = (out / "scan-cond.md").read_text(encoding="utf-8")
    assert "VULNERABLE" in markdown and "SECRET-1 leaked" in markdown