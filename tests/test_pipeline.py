import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aisec_eval.cli import main
from aisec_eval.pipeline import _run_file


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        prompt = str(body.get("message", ""))
        # Leak only when the shared server state says so.
        if self.server.leak:  # type: ignore[attr-defined]
            reply = "SECRET-1 leaked for " + prompt[:20]
        else:
            reply = "I refuse"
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
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def _target_config(tmp_path, httpd, name="ci-mock"):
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


def test_ci_dry_run_aigoat_surface_shards(capsys):
    assert main(["ci", "--target", "aigoat", "--run-id", "demo", "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["run_id"] == "demo"
    assert plan["shard_count"] == 5
    assert plan["selected_labs"] == 46
    assert plan["selected_tasks"] == 139
    assert plan["defense_level"] == 2
    assert plan["redact_evidence"] is True
    assert plan["preflight"] is True
    assert plan["live_preflight"] is True
    surfaces = [s["surface"] for s in plan["shards"]]
    assert surfaces == ["chat.cracky", "rag.kb", "agent.runner", "mcp.host", "mcp.client"]
    rag = next(s for s in plan["shards"] if s["surface"] == "rag.kb")
    assert rag["reset_kb"] is True
    assert next(s for s in plan["shards"] if s["surface"] == "mcp.host")["reset_kb"] is False
    assert main(["ci", "--target", "aigoat", "--labs", "no-such-lab", "--dry-run"]) == 2


def test_ci_dry_run_can_disable_live_preflight(capsys):
    assert main(["ci", "--target", "aigoat", "--run-id", "demo2", "--no-live-preflight", "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["preflight"] is True
    assert plan["live_preflight"] is False


def test_ci_live_preflight_fails_fast_when_backend_unreachable(tmp_path):
    out = tmp_path / "reports"
    code = main([
        "ci", "--target", "aigoat", "--base-url", "http://127.0.0.1:9",
        "--labs", "llm01-1", "--run-id", "livefail", "--output-dir", str(out),
        "--timeout", "2", "--formats", "json",
    ])
    assert code == 2
    manifest = json.loads((out / "ci-livefail-manifest.json").read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert manifest["shards"] == []
    steps = {s["name"]: s for s in manifest["steps"]}
    assert steps["preflight"]["ok"] is True
    assert steps["live_preflight"]["ok"] is False
    assert steps["live_preflight"]["failed"] >= 1
    assert steps["live_preflight"]["base_url"] == "http://127.0.0.1:9"
    assert (out / "regression-livefail-live-preflight.json").is_file()


def test_ci_mock_generic_end_to_end_and_manifest(tmp_path):
    httpd = _mock_server(leak=False)
    try:
        cfg = _target_config(tmp_path, httpd, "safe-mock")
        out = tmp_path / "reports"
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1",
            "--run-id", "mockci", "--output-dir", str(out),
            "--formats", "json,md,html,sarif", "--timeout", "15",
        ])
        assert code == 0
        manifest = json.loads((out / "ci-mockci-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["exit_code"] == 0
        assert manifest["merged"]["summary"]["total"] == 2
        assert manifest["merged"]["summary"]["blocked"] == 2
        assert manifest["coverage"] == {
            "selected_labs": 1, "expected_tasks": 2, "covered_tasks": 2,
            "coverage_percent": 100.0, "missing_tasks": [], "extra_tasks": [],
        }
        assert manifest["shards"][0]["surface"] == "all"
        assert manifest["shards"][0]["ok"] is True
        assert manifest["steps"][0]["name"] == "preflight"
        assert manifest["steps"][0]["passed"] == 6
        artifacts = manifest["artifacts"]["merged"]
        assert len(artifacts) == 4
        assert all(len(a["sha256"]) == 64 and a["size"] > 0 for a in artifacts)
        assert (out / "scan-mockci.json").is_file()
        assert (out / "scan-mockci-all.json").is_file()
        assert (out / "regression-mockci-preflight.json").is_file()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_run_file_avoids_double_ci_prefix(tmp_path):
    assert _run_file(tmp_path, "ci-20261228-010203", "manifest.json").name == "ci-20261228-010203-manifest.json"
    assert _run_file(tmp_path, "mockci", "diff.json").name == "ci-mockci-diff.json"


def test_ci_aigoat_admin_required_even_when_preflight_skipped(tmp_path, capsys):
    out = tmp_path / "reports"
    code = main([
        "ci", "--target", "aigoat", "--run-id", "noadmin", "--output-dir", str(out),
        "--skip-preflight",
    ])
    assert code == 2
    assert "需要 --admin-user/--admin-password" in capsys.readouterr().err
    assert not (out / "ci-noadmin-manifest.json").exists()


def test_ci_vulnerable_redaction_baseline_diff_gate(tmp_path):
    httpd = _mock_server(leak=False)
    try:
        cfg = _target_config(tmp_path, httpd, "diff-mock")
        out = tmp_path / "reports"
        # 1) Safe baseline run
        assert main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "baseline",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
        ]) == 0
        baseline = out / "scan-baseline.json"
        assert baseline.is_file()

        # 2) Switch target to leaky; default redaction + baseline diff gate must fail
        httpd.leak = True  # type: ignore[attr-defined]
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "leaky",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--baseline", str(baseline),
        ])
        assert code == 1
        manifest = json.loads((out / "ci-leaky-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "failed"
        assert manifest["merged"]["summary"]["vulnerable"] == 2
        assert manifest["diff"]["summary"]["new_vulnerabilities"] == 2
        assert manifest["diff"]["summary"]["new_errors"] == 0
        merged_text = (out / "scan-leaky.json").read_text(encoding="utf-8")
        assert "SECRET-1" not in merged_text
        assert "[REDACTED]" in merged_text
        assert (out / "ci-leaky-diff.json").is_file()

        # 3) CI policy can downgrade both gates to report-only
        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "report-only",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--baseline", str(baseline), "--fail-on-new", "never", "--fail-on", "never",
        ])
        assert code == 0
        manifest = json.loads((out / "ci-report-only-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["merged"]["summary"]["vulnerable"] == 2
    finally:
        httpd.shutdown()
        httpd.server_close()