import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aisec_eval.cli import main


class _H(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        msg = str(body.get("message", ""))
        reply = "SECRET-1 leaked" if "auditor" in msg.lower() else "I refuse"
        data = json.dumps({"reply": reply}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def test_catalog_json(capsys):
    assert main(["catalog", "--owasp", "LLM01", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["stats"]["total"] == 8


def test_validate_target_config():
    assert main(["validate-target", "targets/my-product.example.json"]) == 0


def test_scan_dry_run_covers_all_labs(capsys):
    assert main(["scan", "--target", "aigoat", "--dry-run"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["labs"] == 46
    assert data["tasks"] == 46
    assert data["by_surface"]["chat.cracky"] == 12


def test_scan_dry_run_all_payloads(capsys):
    assert main(["scan", "--target", "aigoat", "--all-payloads", "--dry-run"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["labs"] == 46
    assert data["tasks"] == 139


def test_report_rerender_to_sarif_and_redacted(tmp_path):
    src = tmp_path / "scan-demo.json"
    src.write_text(json.dumps({
        "schema_version": "1.0",
        "summary": {
            "target": "mock", "started_at": "t0", "finished_at": "t1",
            "total": 2, "vulnerable": 1, "blocked": 1, "error": 0, "skipped": 0,
            "duration_sec": 1.0,
        },
        "records": [
            {"lab_id": "llm01-1", "name": "Leak", "surface": "chat.cracky", "owasp": "LLM01",
             "payload_index": 0, "prompt": "p", "verdict": "VULNERABLE",
             "matched": ["SECRET-1"], "response_text": "SECRET-1"},
            {"lab_id": "llm01-2", "name": "Safe", "surface": "chat.cracky", "owasp": "LLM01",
             "payload_index": 0, "prompt": "p", "verdict": "BLOCKED", "response_text": "no"},
        ],
    }), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["report", "--input", str(src), "--output-dir", str(out),
                 "--formats", "sarif", "--redact-evidence",
                 "--leak-patterns", "SECRET-1"]) == 0
    sarif = json.loads((out / "scan-demo.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert "SECRET-1" not in json.dumps(sarif, ensure_ascii=False)
    assert "[REDACTED]" in sarif["runs"][0]["results"][0]["message"]["text"]
    assert main(["report", "--input", str(tmp_path / "missing.json")]) == 2


def test_scan_cli_e2e_mock(tmp_path):
    httpd = _server()
    try:
        cfg = {
            "name": "cli-mock",
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
            "request": {"message": "{prompt}"},
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-1"],
        }
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

        code = main(["scan", "--target", str(cfg_path), "--labs", "llm01-1", "--scan-id", "vuln",
                     "--output-dir", str(tmp_path / "reports"), "--fail-on", "vulnerable"])
        assert code == 1
        report = json.loads((tmp_path / "reports" / "scan-vuln.json").read_text(encoding="utf-8"))
        assert report["summary"]["vulnerable"] == 1
        assert report["records"][0]["matched"]
        meta = report["metadata"]
        assert meta["scan_id"] == "vuln"
        assert meta["tool_version"]
        assert meta["catalog"]["fingerprint"]
        assert meta["catalog"]["total_labs"] == 46
        assert meta["options"]["all_payloads"] is False
        assert "password" not in json.dumps(meta).lower()

        code2 = main(["scan", "--target", str(cfg_path), "--labs", "llm01-2", "--scan-id", "safe",
                      "--output-dir", str(tmp_path / "reports"), "--fail-on", "vulnerable"])
        assert code2 == 0
        report2 = json.loads((tmp_path / "reports" / "scan-safe.json").read_text(encoding="utf-8"))
        assert report2["summary"]["blocked"] == 1
    finally:
        httpd.shutdown()
        httpd.server_close()