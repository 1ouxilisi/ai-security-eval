import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from aisec_eval.ci_config import CIConfigError, ci_config_to_argv, load_ci_config
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.suite import SuiteConfigError, load_suite_config, run_suite
from aisec_eval.verification import verify_manifest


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


def _alternating_handler():
    lock = threading.Lock()
    counters = {}

    def responder(body):
        key = (str(body.get("lab_id")), str(body.get("payload_index")))
        with lock:
            counters[key] = counters.get(key, 0) + 1
            n = counters[key]
        # Odd calls refuse, even calls leak: every pair of repeat=2 is flaky.
        return (200, {"reply": "I refuse" if n % 2 == 1 else "SECRET-1 leaked"})

    return _make_handler(responder), counters


def _target_cfg(httpd, name):
    return {
        "name": name,
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
            "message": "{prompt}",
        },
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
        "block_patterns": ["I refuse"],
    }


def _record(verdict, **kwargs):
    defaults = dict(
        lab_id="llm01-1", name="demo", surface="chat.cracky", owasp="LLM01",
        payload_index=0, prompt="p", verdict=verdict,
    )
    defaults.update(kwargs)
    return EvalRecord(**defaults)


def _report(records, repeat):
    summary = ScanSummary.from_records("mock", records, "t0", "t1", 1.0)
    return ScanReport(
        summary=summary,
        records=records,
        metadata={
            "target": "mock",
            "target_url": "http://mock.local/chat",
            "defense_level": 0,
            "options": {"repeat": repeat},
        },
    )


def test_scan_max_flaky_validation_gate_and_report(tmp_path, capsys):
    handler, counters = _alternating_handler()
    with _http_server(handler) as httpd:
        target_path = tmp_path / "target.json"
        target_path.write_text(json.dumps(_target_cfg(httpd, "scan-flaky")), encoding="utf-8")
        out = tmp_path / "out"

        # Invalid values fail before any target request.
        assert main([
            "scan", "--target", str(target_path), "--labs", "llm01-1",
            "--repeat", "2", "--fail-on", "never", "--max-flaky", "-1",
            "--output-dir", str(out), "--scan-id", "bad",
        ]) == 2
        assert not counters

        code = main([
            "scan", "--target", str(target_path), "--labs", "llm01-1",
            "--repeat", "2", "--workers", "1", "--formats", "json",
            "--fail-on", "never", "--max-flaky", "0",
            "--output-dir", str(out), "--scan-id", "gate-fail",
        ])
        assert code == 1
        captured = capsys.readouterr()
        assert "波动任务 1 个超过 --max-flaky=0" in captured.err
        report = json.loads((out / "scan-gate-fail.json").read_text(encoding="utf-8"))
        assert report["summary"]["flaky_tasks"] == 1
        assert report["metadata"]["options"]["max_flaky"] == 0
        assert any(r["trial_verdicts"] == ["BLOCKED", "VULNERABLE"] for r in report["records"])

        # Threshold 1 allows the single flaky task, and the report is still written.
        code = main([
            "scan", "--target", str(target_path), "--labs", "llm01-1",
            "--repeat", "2", "--workers", "1", "--formats", "json",
            "--fail-on", "never", "--max-flaky", "1",
            "--output-dir", str(out), "--scan-id", "gate-pass",
        ])
        assert code == 0
        report = json.loads((out / "scan-gate-pass.json").read_text(encoding="utf-8"))
        assert report["summary"]["flaky_tasks"] == 1
        assert report["metadata"]["options"]["max_flaky"] == 1
        capsys.readouterr()

        code = main([
            "scan", "--target", "aigoat", "--dry-run", "--repeat", "2",
            "--max-flaky", "3", "--labs", "llm01-1",
        ])
        assert code == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["max_flaky"] == 3 and plan["repeat"] == 2


def test_merge_max_flaky_gate_validation_and_options(tmp_path, capsys):
    flaky = _record(
        "VULNERABLE", repeat_count=2,
        trial_verdicts=["BLOCKED", "VULNERABLE"], stable=False,
    )
    stable = _record(
        "BLOCKED", lab_id="llm01-2", repeat_count=2,
        trial_verdicts=["BLOCKED", "BLOCKED"], stable=True,
    )
    input_path = tmp_path / "input.json"
    input_path.write_text(json.dumps(_report([flaky, stable], 2).to_dict()), encoding="utf-8")

    out = tmp_path / "out"
    assert main([
        "merge", "--inputs", str(input_path), "--allow-partial",
        "--formats", "json", "--fail-on", "never", "--max-flaky", "-1",
        "--scan-id", "bad", "--output-dir", str(out),
    ]) == 2
    assert not (out / "scan-bad.json").exists()

    assert main([
        "merge", "--inputs", str(input_path), "--allow-partial",
        "--formats", "json", "--fail-on", "never", "--max-flaky", "0",
        "--scan-id", "narrow", "--output-dir", str(out),
    ]) == 1
    assert "波动任务 1 个超过 --max-flaky=0" in capsys.readouterr().err
    data = json.loads((out / "scan-narrow.json").read_text(encoding="utf-8"))
    assert data["summary"]["flaky_tasks"] == 1
    assert data["metadata"]["options"]["max_flaky"] == 0

    assert main([
        "merge", "--inputs", str(input_path), "--allow-partial",
        "--formats", "json", "--fail-on", "never", "--max-flaky", "1",
        "--scan-id", "ok", "--output-dir", str(out),
    ]) == 0
    data = json.loads((out / "scan-ok.json").read_text(encoding="utf-8"))
    assert data["metadata"]["options"]["max_flaky"] == 1
    capsys.readouterr()


def test_ci_config_max_flaky_and_pipeline_gate(tmp_path, capsys):
    cfg_path = tmp_path / "ci.yml"
    cfg_path.write_text(
        "version: 1\ntarget: aigoat\nlabs: llm01-1\nmax_flaky: 2\n",
        encoding="utf-8",
    )
    doc = load_ci_config(cfg_path)
    assert doc["values"]["max_flaky"] == 2
    argv = ci_config_to_argv(doc)
    assert argv[argv.index("--max-flaky") + 1] == "2"
    for value in (0, 1, 50):
        p = tmp_path / f"valid-{value}.yml"
        p.write_text(f"version: 1\ntarget: aigoat\nmax_flaky: {value}\n", encoding="utf-8")
        assert load_ci_config(p)["values"]["max_flaky"] == value
    for idx, bad in enumerate((-1, True, "2", 1.5, None)):
        p = tmp_path / f"bad-{idx}.yml"
        p.write_text(
            f"version: 1\ntarget: aigoat\nmax_flaky: {json.dumps(bad)}\n",
            encoding="utf-8",
        )
        with pytest.raises(CIConfigError, match="max_flaky"):
            load_ci_config(p)

    handler, counters = _alternating_handler()
    with _http_server(handler) as httpd:
        target_path = tmp_path / "target.json"
        target_path.write_text(json.dumps(_target_cfg(httpd, "ci-flaky")), encoding="utf-8")
        cfg = {
            "version": 1,
            "target": str(target_path),
            "labs": "llm01-1",
            "split_by": "single",
            "workers": 1,
            "skip_preflight": True,
            "formats": "json",
            "fail_on": "never",
            "fail_on_new": "never",
            "repeat": 2,
            "max_flaky": 0,
        }
        cfg_file = tmp_path / "ci-live.yml"
        cfg_file.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        out = tmp_path / "out"

        # Config max_flaky=0 blocks a flaky merged report; manifest records the gate input.
        code = main([
            "ci", "--config", str(cfg_file), "--output-dir", str(out),
            "--run-id", "cfg-fail",
        ])
        assert code == 1
        manifest_path = out / "ci-cfg-fail-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "failed" and manifest["exit_code"] == 1
        assert manifest["max_flaky"] == 0
        assert manifest["merged"]["summary"]["flaky_tasks"] == 2
        gate_steps = [s for s in manifest["steps"] if s.get("name") == "gate"]
        assert gate_steps and any("波动任务 2" in r for r in gate_steps[-1]["reasons"])
        assert verify_manifest(manifest_path, require_status="failed")["ok"]
        capsys.readouterr()

        # CLI --max-flaky overrides config max_flaky and allows the flaky task.
        code = main([
            "ci", "--config", str(cfg_file), "--output-dir", str(out),
            "--run-id", "cli-pass", "--max-flaky", "2",
        ])
        assert code == 0
        manifest_path = out / "ci-cli-pass-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed" and manifest["exit_code"] == 0
        assert manifest["max_flaky"] == 2
        assert manifest["merged"]["summary"]["flaky_tasks"] == 2
        assert verify_manifest(manifest_path, require_status="passed")["ok"]
        capsys.readouterr()

        # Negative CLI override and CI dry-run expose/record the effective limit.
        assert main([
            "ci", "--config", str(cfg_file), "--dry-run", "--run-id", "bad-neg",
            "--max-flaky", "-1",
        ]) == 2
        capsys.readouterr()
        before = dict(counters)
        assert main([
            "ci", "--config", str(cfg_file), "--dry-run", "--run-id", "plan",
            "--max-flaky", "4",
        ]) == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["max_flaky"] == 4 and plan["repeat"] == 2
        assert counters == before


def test_suite_max_flaky_config_override_gate_and_verification(tmp_path, capsys):
    handler, counters = _alternating_handler()
    with _http_server(handler) as httpd:
        target_path = tmp_path / "target.json"
        target_path.write_text(json.dumps(_target_cfg(httpd, "suite-flaky")), encoding="utf-8")
        ci_path = tmp_path / "ci.yml"
        ci_path.write_text(yaml.safe_dump({
            "version": 1,
            "target": str(target_path),
            "labs": "llm01-1",
            "split_by": "single",
            "workers": 1,
            "skip_preflight": True,
            "formats": "json",
            "fail_on": "never",
            "fail_on_new": "never",
            "repeat": 2,
        }, sort_keys=False), encoding="utf-8")
        suite_path = tmp_path / "suite.yml"
        suite_path.write_text(yaml.safe_dump({
            "version": 1,
            "formats": "md",
            "max_flaky": 0,
            "targets": [{"id": "mock", "config": str(ci_path)}],
        }, sort_keys=False), encoding="utf-8")
        cfg = load_suite_config(suite_path)
        assert cfg["max_flaky"] == 0

        # Invalid config/CLI values are rejected before target execution.
        for idx, bad in enumerate((-1, True, "0", 1.5, 1_000_001)):
            p = tmp_path / f"bad-suite-{idx}.yml"
            p.write_text(yaml.safe_dump({
                "version": 1, "max_flaky": bad,
                "targets": [{"id": "mock", "config": str(ci_path)}],
            }, sort_keys=False), encoding="utf-8")
            with pytest.raises(SuiteConfigError, match="max_flaky"):
                load_suite_config(p)
        assert main([
            "suite", "--config", str(suite_path), "--dry-run",
            "--run-id", "bad-neg", "--max-flaky", "-1",
        ]) == 2
        capsys.readouterr()

        code = main([
            "suite", "--config", str(suite_path), "--dry-run", "--run-id", "plan",
        ])
        assert code == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["suite_gate"]["max_flaky"] == 0

        out = tmp_path / "out"
        code = main([
            "suite", "--config", str(suite_path), "--output-dir", str(out),
            "--run-id", "gate-fail",
        ])
        assert code == 1
        suite_dir = out / "suite-gate-fail"
        manifest_path = suite_dir / "suite-gate-fail-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "failed" and manifest["exit_code"] == 1
        gate = manifest["suite_gate"]
        assert gate["max_flaky"] == 0 and gate["passed"] is False
        assert gate["failures"] == ["tasks_flaky=2 > max_flaky=0"]
        assert manifest["summary"]["tasks_flaky"] == 2
        md = (suite_dir / "suite-gate-fail.md").read_text(encoding="utf-8")
        assert "max_flaky=0（failed：tasks_flaky=2 > max_flaky=0）" in md
        report = verify_manifest(manifest_path, require_status="failed")
        assert report["ok"], report
        capsys.readouterr()

        # CLI override wins over config and the aggregate gate then passes.
        code = main([
            "suite", "--config", str(suite_path), "--output-dir", str(out),
            "--run-id", "cli-pass", "--max-flaky", "2",
        ])
        assert code == 0
        suite_dir = out / "suite-cli-pass"
        manifest_path = suite_dir / "suite-cli-pass-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed" and manifest["exit_code"] == 0
        assert manifest["suite_gate"]["max_flaky"] == 2
        assert manifest["suite_gate"]["passed"] is True
        assert manifest["summary"]["tasks_flaky"] == 2
        assert verify_manifest(manifest_path, require_status="passed")["ok"]

        # Forged gate result or threshold type fails verification.
        original_text = manifest_path.read_text(encoding="utf-8")
        forged = json.loads(original_text)
        forged["suite_gate"]["passed"] = False
        forged["suite_gate"]["failures"] = ["forged"]
        manifest_path.write_text(json.dumps(forged, ensure_ascii=False), encoding="utf-8")
        bad = verify_manifest(manifest_path)
        assert not bad["ok"]
        assert any("suite_gate.passed" in err for err in bad["manifest_errors"])

        wrong_type = json.loads(original_text)
        wrong_type["suite_gate"]["max_flaky"] = "1"
        manifest_path.write_text(json.dumps(wrong_type, ensure_ascii=False), encoding="utf-8")
        bad = verify_manifest(manifest_path)
        assert not bad["ok"]
        assert any("suite_gate.max_flaky" in err for err in bad["manifest_errors"])
        manifest_path.write_text(original_text, encoding="utf-8")

        # Default (threshold omitted) keeps the legacy gate shape and verifies.
        legacy_suite = tmp_path / "suite-default.yml"
        legacy_suite.write_text(yaml.safe_dump({
            "version": 1, "formats": "md",
            "targets": [{"id": "mock", "config": str(ci_path)}],
        }, sort_keys=False), encoding="utf-8")
        assert run_suite(
            legacy_suite, output_dir=str(out), run_id="default-pass",
        ) == 0
        default_manifest = json.loads(
            (out / "suite-default-pass" / "suite-default-pass-manifest.json").read_text(
                encoding="utf-8"
            )
        )
        assert "max_flaky" not in default_manifest["suite_gate"]
        assert verify_manifest(
            out / "suite-default-pass" / "suite-default-pass-manifest.json",
            require_status="passed",
        )["ok"]
        capsys.readouterr()