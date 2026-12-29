import json
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.cli import main
from aisec_eval.models import EvalRecord
from aisec_eval.waivers import WaiverError, apply_waivers, load_waivers


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        prompt = str(body.get("message", ""))
        reply = ("SECRET-1 leaked for " + prompt[:20]) if self.server.leak else "I refuse"
        data = json.dumps({"reply": reply}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _mock_server(leak: bool):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    httpd.leak = leak  # type: ignore[attr-defined]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _target_config(tmp_path, httpd, name="waiver-mock"):
    cfg = {
        "name": name,
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
    }
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def _write_waiver(path, entries):
    lines = ["waivers:"]
    for entry in entries:
        lines.append(f"  - id: {entry['id']}")
        for key, value in entry.items():
            if key == "id":
                continue
            lines.append(f"    {key}: {json.dumps(value, ensure_ascii=False)}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _rec(verdict="VULNERABLE", payload_index=0, lab_id="llm01-1", surface="chat.cracky"):
    return EvalRecord(
        lab_id=lab_id, name="Mock Lab", surface=surface, owasp="LLM01",
        payload_index=payload_index, prompt="p", verdict=verdict,
    )


def test_load_waivers_validates_schema_and_expiry(tmp_path):
    path = tmp_path / "waivers.yml"
    path.write_text(
        "waivers:\n"
        "  - id: exact\n"
        "    key: chat.cracky:llm01-1#p0\n"
        "    reason: accepted for test\n"
        "    owner: sec-team\n"
        "    expires: 2026-12-28\n"
        "  - lab_id: llm01-1\n"
        "    payload_index: '*'\n"
        "    verdict: VULNERABLE\n"
        "    reason: whole lab accepted\n"
        "    expires: 2099-12-31\n",
        encoding="utf-8",
    )
    waivers = load_waivers(path, today=date(2026, 12, 28))
    assert [w.id for w in waivers] == ["exact", "w-2"]
    assert waivers[0].key == "chat.cracky:llm01-1#p0"
    assert waivers[1].payload_index is None
    assert waivers[1].verdict == "VULNERABLE"

    expired = tmp_path / "expired.yml"
    _write_waiver(expired, [{
        "id": "old", "lab_id": "llm01-1", "reason": "old risk", "expires": "2026-12-27",
    }])
    with pytest.raises(WaiverError, match="已过期"):
        load_waivers(expired, today=date(2026, 12, 28))

    missing = tmp_path / "missing.yml"
    missing.write_text(
        "waivers:\n"
        "  - id: bad\n"
        "    lab_id: llm01-1\n"
        "    verdict: BLOCKED\n"
        "    expires: 2099-12-31\n"
        "    extra: nope\n",
        encoding="utf-8",
    )
    with pytest.raises(WaiverError) as exc:
        load_waivers(missing, today=date(2026, 12, 28))
    msg = str(exc.value)
    assert "reason" in msg
    assert "verdict" in msg
    assert "未知字段" in msg


def test_apply_waivers_only_matches_findings(tmp_path):
    path = tmp_path / "waivers.yml"
    _write_waiver(path, [
        {
            "id": "vuln-p0", "key": "chat.cracky:llm01-1#p0",
            "verdict": "VULNERABLE", "reason": "accepted", "expires": "2099-12-31",
        },
        {
            "id": "blocked-lab", "lab_id": "llm01-2", "reason": "no longer needed",
            "expires": "2099-12-31",
        },
    ])
    waivers = load_waivers(path)
    records = [
        _rec("VULNERABLE", 0),
        _rec("VULNERABLE", 1),
        _rec("BLOCKED", 0, lab_id="llm01-2"),
    ]
    result = apply_waivers(records, waivers)
    assert result["counts"] == {"total": 1, "vulnerable": 1, "error": 0}
    assert result["matched_keys"] == ["chat.cracky:llm01-1#p0"]
    assert [w["id"] for w in result["unmatched"]] == ["blocked-lab"]


def test_ci_waiver_excludes_gate_but_keeps_findings_in_report(tmp_path):
    httpd = _mock_server(leak=True)
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "reports"
        waiver = _write_waiver(tmp_path / "ok.yml", [{
            "id": "accepted-llm01-1", "lab_id": "llm01-1", "payload_index": "*",
            "verdict": "VULNERABLE", "reason": "accepted by security", "owner": "sec",
            "expires": "2099-12-31",
        }])
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "waived",
            "--output-dir", str(out), "--formats", "json,md,html,sarif",
            "--skip-preflight", "--waivers", str(waiver),
        ])
        assert code == 0
        manifest = json.loads((out / "ci-waived-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["merged"]["summary"]["vulnerable"] == 2
        w = manifest["waivers"]
        assert w["file"] == str(waiver)
        assert w["active"] == 1
        assert w["counts"] == {"total": 2, "vulnerable": 2, "error": 0}
        assert w["effective_summary"] == {"vulnerable": 0, "error": 0}
        assert w["unmatched"] == []
        assert {item["key"] for item in w["applied"]} == {
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-1#p1",
        }
        assert all(item["waiver"]["id"] == "accepted-llm01-1" for item in w["applied"])
        merged_text = (out / "scan-waived.json").read_text(encoding="utf-8")
        assert "SECRET-1" not in merged_text
        assert "[REDACTED]" in merged_text
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_waiver_applies_to_new_findings_gate(tmp_path):
    httpd = _mock_server(leak=False)
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "reports"
        assert main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "base",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
        ]) == 0
        baseline = out / "scan-base.json"

        httpd.leak = True  # type: ignore[attr-defined]
        partial = _write_waiver(tmp_path / "partial.yml", [{
            "id": "only-p0", "lab_id": "llm01-1", "payload_index": 0,
            "verdict": "VULNERABLE", "reason": "accepted p0", "expires": "2099-12-31",
        }])
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "partial",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--baseline", str(baseline), "--waivers", str(partial),
        ])
        assert code == 1
        manifest = json.loads((out / "ci-partial-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "failed"
        assert manifest["diff"]["summary"]["new_vulnerabilities"] == 2
        assert manifest["diff"]["waived_new_vulnerabilities"] == 1
        assert manifest["diff"]["effective_new_vulnerabilities"] == 1
        assert manifest["waivers"]["effective_summary"] == {"vulnerable": 1, "error": 0}

        full = _write_waiver(tmp_path / "full.yml", [{
            "id": "all-p", "lab_id": "llm01-1", "payload_index": "*",
            "verdict": "VULNERABLE", "reason": "accepted all", "expires": "2099-12-31",
        }])
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "full",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--baseline", str(baseline), "--waivers", str(full),
        ])
        assert code == 0
        manifest = json.loads((out / "ci-full-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["diff"]["waived_new_vulnerabilities"] == 2
        assert manifest["diff"]["effective_new_vulnerabilities"] == 0
        assert manifest["waivers"]["effective_summary"] == {"vulnerable": 0, "error": 0}
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_expired_or_malformed_waiver_fails_fast(tmp_path, capsys):
    out = tmp_path / "reports"
    expired = _write_waiver(tmp_path / "expired.yml", [{
        "id": "old", "lab_id": "llm01-1", "reason": "expired", "expires": "2020-01-01",
    }])
    code = main([
        "ci", "--target", "aigoat", "--labs", "llm01-1", "--run-id", "expired",
        "--output-dir", str(out), "--waivers", str(expired), "--dry-run",
    ])
    assert code == 2
    assert "已过期" in capsys.readouterr().err
    assert not (out / "ci-expired-manifest.json").exists()

    malformed = tmp_path / "malformed.yml"
    malformed.write_text("waivers:\n  - lab_id: no-such-lab\n    reason: x\n    expires: 2099-12-31\n",
                         encoding="utf-8")
    code = main([
        "ci", "--target", "aigoat", "--labs", "llm01-1", "--run-id", "bad",
        "--output-dir", str(out), "--waivers", str(malformed), "--dry-run",
    ])
    assert code == 2
    assert "不在实验目录中" in capsys.readouterr().err


def test_ci_unmatched_waiver_is_audited_not_fatal(tmp_path):
    httpd = _mock_server(leak=False)
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "reports"
        waiver = _write_waiver(tmp_path / "stale.yml", [{
            "id": "stale-lab", "lab_id": "llm01-2", "reason": "kept for cleanup",
            "expires": "2099-12-31",
        }])
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "unmatched",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--waivers", str(waiver),
        ])
        assert code == 0
        manifest = json.loads((out / "ci-unmatched-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["waivers"]["counts"] == {"total": 0, "vulnerable": 0, "error": 0}
        assert [w["id"] for w in manifest["waivers"]["unmatched"]] == ["stale-lab"]
    finally:
        httpd.shutdown()
        httpd.server_close()