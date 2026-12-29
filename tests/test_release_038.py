import hashlib
import json
import threading
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.retesting import (
    RetestError,
    finalize_retest_info,
    validate_retest_report,
)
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


def _make_handler(requests, lock, state, responder):
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            key = (str(body.get("lab_id")), str(body.get("payload_index")))
            with lock:
                requests.append(key)
            status, payload = responder(key, body, state)
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return _Handler


def _target_cfg(url: str, name: str = "retest-mock") -> dict:
    return {
        "name": name,
        "url": url,
        "request": {
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
            "message": "{prompt}",
        },
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-RETEST"],
        "block_patterns": ["I refuse"],
    }


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None) -> ScanReport:
    summary = ScanSummary.from_records("retest-mock", records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _synthetic_baseline(tmp_path, url: str, records: list[EvalRecord], scan_id: str = "base"):
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    metadata = {
        "scan_id": scan_id,
        "tool_version": __version__,
        "target": "retest-mock",
        "target_url": url,
        "defense_level": None,
        "catalog": {"fingerprint": fp, "total_labs": 46, "selected_labs": 3},
    }
    path = tmp_path / f"baseline-{scan_id}.json"
    path.write_text(
        json.dumps(_report(records, metadata).to_dict(), ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def _write_cfg(tmp_path, url: str) -> object:
    path = tmp_path / "target.json"
    path.write_text(json.dumps(_target_cfg(url)), encoding="utf-8")
    return path


def _run_baseline_scan(cfg_path, out, state, requests, capsys) -> object:
    state["mode"] = "baseline"
    code = main([
        "scan", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2,llm01-3",
        "--payload-index", "0", "--workers", "1", "--retries", "0",
        "--output-dir", str(out), "--scan-id", "base", "--fail-on", "never",
        "--formats", "json",
    ])
    assert code == 0
    capsys.readouterr()
    requests.clear()
    return out / "scan-base.json"


def test_ci_retest_full_flow_signature_bundle_reports_and_resume(tmp_path, capsys, monkeypatch):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "baseline"}

    def responder(key, body, st):
        lab, _ = key
        if st["mode"] == "baseline":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked OLD-BASELINE-ONLY"}
            if lab == "llm01-2":
                return 500, {"error": "baseline boom"}
            return 200, {"reply": "I refuse"}
        if lab == "llm01-3":
            return 200, {"reply": "SECRET-RETEST should not be called"}
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path, url)
        out = tmp_path / "reports"
        base_json = _run_baseline_scan(cfg_path, out, state, requests, capsys)
        base_sha = hashlib.sha256(base_json.read_bytes()).hexdigest()

        state["mode"] = "fixed"
        monkeypatch.setenv("AISEC_TEST_038_SIGN_KEY", "unit-secret")
        ci_args = [
            "ci", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--run-id", "retest-ci", "--output-dir", str(out),
            "--formats", "json,md,html,junit,sarif", "--workers", "1",
            "--retries", "0", "--timeout", "15", "--skip-preflight",
            "--fail-on", "vulnerable", "--manifest-signing-key-env",
            "AISEC_TEST_038_SIGN_KEY",
        ]
        assert main(ci_args) == 0
        ci_out = capsys.readouterr().out
        assert "[ci] retest baseline=base" in ci_out
        assert "resolved=2 remaining=0" in ci_out
        assert sorted(requests) == [("llm01-1", "0"), ("llm01-2", "0")]

        manifest_path = out / "ci-retest-ci-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["exit_code"] == 0
        assert manifest["retest_from"] == str(base_json)
        assert manifest["baseline"] is None
        assert manifest["diff"] is None
        retest = manifest["retest"]
        assert retest["schema_version"] == "aisec-retest/1"
        assert retest["partial"] is True
        assert retest["baseline_scan_id"] == "base"
        assert retest["baseline_sha256"] == base_sha
        assert retest["verdicts"] == ["VULNERABLE", "ERROR"]
        assert retest["selected_tasks"] == 2
        assert retest["selected_keys"] == [
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0",
        ]
        assert retest["resolved"] == 2
        assert retest["remaining"] == 0
        assert retest["resolved_keys"] == retest["selected_keys"]
        assert retest["remaining_keys"] == []
        assert manifest["merged"]["summary"]["total"] == 2
        assert manifest["merged"]["summary"]["blocked"] == 2
        assert manifest["merged"]["summary"]["vulnerable"] == 0
        assert manifest["merged"]["summary"]["error"] == 0
        assert manifest["coverage"] == {
            "selected_labs": 2, "expected_tasks": 2, "covered_tasks": 2,
            "coverage_percent": 100.0, "missing_tasks": [], "extra_tasks": [],
        }
        assert len(manifest["shards"]) == 1
        shard = manifest["shards"][0]
        assert shard["surface"] == "retest"
        assert shard["scan_id"] == "retest-ci"
        assert shard["task_count"] == 2
        assert shard["retest"] is True
        assert shard["ok"] is True
        assert shard["retest_summary"] == {"resolved": 2, "remaining": 0}
        merge_step = next(s for s in manifest["steps"] if s["name"] == "merge")
        assert merge_step == {
            "name": "merge", "ok": True, "skipped": True,
            "reason": "retest_single_report",
        }
        shard_names = [a["relative_path"] for a in manifest["artifacts"]["shards"]]
        merged_names = [a["relative_path"] for a in manifest["artifacts"]["merged"]]
        assert shard_names == merged_names
        assert shard_names == [
            "scan-retest-ci.json", "scan-retest-ci.md", "scan-retest-ci.html",
            "scan-retest-ci-junit.xml", "scan-retest-ci.sarif",
        ]
        assert manifest["signature"]["algorithm"] == "hmac-sha256"

        verified = verify_manifest(
            manifest_path, require_status="passed",
            signing_key="unit-secret", require_signature=True,
        )
        assert verified["ok"] is True, verified["manifest_errors"]

        bundle_path = tmp_path / "retest-bundle.zip"
        assert main([
            "bundle", str(manifest_path), "--output", str(bundle_path),
            "--signing-key-env", "AISEC_TEST_038_SIGN_KEY",
        ]) == 0
        capsys.readouterr()
        assert main([
            "verify-bundle", str(bundle_path), "--require-status", "passed",
            "--signing-key-env", "AISEC_TEST_038_SIGN_KEY",
        ]) == 0
        capsys.readouterr()
        with zipfile.ZipFile(bundle_path) as zf:
            names = zf.namelist()
        assert len(names) == len(set(names))
        assert any(name.endswith("scan-retest-ci.json") for name in names)
        assert any(name.endswith("scan-retest-ci.html") for name in names)

        retest_json = out / "scan-retest-ci.json"
        retest_md = (out / "scan-retest-ci.md").read_text(encoding="utf-8")
        retest_html = (out / "scan-retest-ci.html").read_text(encoding="utf-8")
        data = json.loads(retest_json.read_text(encoding="utf-8"))
        assert {rec["lab_id"] for rec in data["records"]} == {"llm01-1", "llm01-2"}
        meta = data["metadata"]
        assert meta["options"]["retest_from"] == str(base_json)
        assert meta["catalog"]["selected_labs"] == 2
        assert meta["retest"]["baseline_sha256"] == base_sha
        assert meta["retest"]["resolved"] == 2
        assert "复测模式" in retest_md and "已修复 2" in retest_md
        assert base_sha[:12] in retest_md
        assert retest_html.startswith("<!doctype html>")
        assert 'class="banner"' in retest_html and "复测模式" in retest_html
        assert "OLD-BASELINE-ONLY" not in retest_json.read_text(encoding="utf-8")
        assert "OLD-BASELINE-ONLY" not in retest_md
        assert "OLD-BASELINE-ONLY" not in retest_html

        suite = ET.fromstring((out / "scan-retest-ci-junit.xml").read_text(encoding="utf-8"))
        assert suite.attrib["tests"] == "2" and suite.attrib["failures"] == "0"
        props = {p.attrib["name"]: p.attrib["value"] for p in suite.findall("./properties/property")}
        assert props["aisec.retest"] == "true"
        assert props["aisec.retest.baseline_scan_id"] == "base"
        assert props["aisec.retest.baseline_sha256"] == base_sha
        assert props["aisec.retest.selected_tasks"] == "2"
        assert props["aisec.retest.resolved"] == "2"
        assert props["aisec.retest.remaining"] == "0"
        sarif = json.loads((out / "scan-retest-ci.sarif").read_text(encoding="utf-8"))
        assert sarif["runs"][0]["properties"]["retest"]["partial"] is True
        assert sarif["runs"][0]["results"] == []

        # Resume reuses the completed retest checkpoint with zero target requests.
        requests.clear()
        state["mode"] = "fixed"
        assert main(ci_args + ["--resume"]) == 0
        capsys.readouterr()
        assert requests == []
        resumed = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert resumed["retest"]["resolved"] == 2


def test_ci_retest_gate_redaction_waiver_and_error_only(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "baseline"}

    def responder(key, body, st):
        lab, _ = key
        if st["mode"] == "baseline":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked OLD-BASELINE-ONLY"}
            if lab == "llm01-2":
                return 500, {"error": "baseline boom"}
            return 200, {"reply": "I refuse"}
        if st["mode"] == "persist":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked PERSIST-ONLY"}
            return 200, {"reply": "I refuse"}
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path, url)
        out = tmp_path / "reports"
        base_json = _run_baseline_scan(cfg_path, out, state, requests, capsys)

        state["mode"] = "persist"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--run-id", "retest-gate", "--output-dir", str(out),
            "--formats", "json,md,html", "--workers", "1", "--retries", "0",
            "--timeout", "15", "--skip-preflight", "--fail-on", "vulnerable",
        ])
        assert code == 1
        capsys.readouterr()
        assert sorted(requests) == [("llm01-1", "0"), ("llm01-2", "0")]
        manifest_path = out / "ci-retest-gate-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "failed"
        assert manifest["exit_code"] == 1
        assert manifest["retest"]["resolved"] == 1
        assert manifest["retest"]["remaining"] == 1
        assert manifest["retest"]["remaining_vulnerable"] == 1
        assert manifest["retest"]["remaining_error"] == 0
        assert manifest["retest"]["skipped"] == 0
        assert manifest["retest"]["resolved_keys"] == ["chat.cracky:llm01-2#p0"]
        assert manifest["retest"]["remaining_keys"] == ["chat.cracky:llm01-1#p0"]
        assert manifest["merged"]["summary"]["total"] == 2
        assert manifest["merged"]["summary"]["vulnerable"] == 1
        assert manifest["merged"]["summary"]["blocked"] == 1
        assert manifest["merged"]["summary"]["error"] == 0
        for path in (
            out / "scan-retest-gate.json",
            out / "scan-retest-gate.md",
            out / "scan-retest-gate.html",
        ):
            text = path.read_text(encoding="utf-8")
            assert "SECRET-RETEST" not in text
            assert "OLD-BASELINE-ONLY" not in text
        assert "[REDACTED]" in (out / "scan-retest-gate.json").read_text(encoding="utf-8")
        failed_report = verify_manifest(manifest_path)
        assert failed_report["ok"] is True, failed_report["manifest_errors"]

        # Active waiver turns the still-vulnerable retest into a passing gate.
        waiver_path = tmp_path / "waiver.yml"
        waiver_path.write_text(
            "waivers:\n"
            "  - id: retest-waive\n"
            "    lab_id: llm01-1\n"
            "    payload_index: '*'\n"
            "    verdict: VULNERABLE\n"
            "    reason: accepted residual risk\n"
            '    expires: "2099-12-31"\n',
            encoding="utf-8",
        )
        requests.clear()
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--run-id", "retest-waived", "--output-dir", str(out),
            "--formats", "json", "--workers", "1", "--retries", "0",
            "--timeout", "15", "--skip-preflight", "--fail-on", "vulnerable",
            "--waivers", str(waiver_path),
        ])
        assert code == 0
        capsys.readouterr()
        assert sorted(requests) == [("llm01-1", "0"), ("llm01-2", "0")]
        waived_path = out / "ci-retest-waived-manifest.json"
        waived = json.loads(waived_path.read_text(encoding="utf-8"))
        assert waived["status"] == "passed"
        assert waived["retest"]["remaining_vulnerable"] == 1
        assert waived["waivers"]["counts"]["vulnerable"] == 1
        assert waived["waivers"]["effective_summary"] == {"vulnerable": 0, "error": 0}
        assert verify_manifest(waived_path, require_status="passed")["ok"] is True

        # --retest-verdicts error only retests baseline ERROR tasks.
        requests.clear()
        state["mode"] = "fixed"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--retest-verdicts", "error", "--run-id", "retest-error-only",
            "--output-dir", str(out), "--formats", "json", "--workers", "1",
            "--retries", "0", "--timeout", "15", "--skip-preflight",
            "--fail-on", "error",
        ])
        assert code == 0
        capsys.readouterr()
        assert requests == [("llm01-2", "0")]
        only = json.loads((out / "ci-retest-error-only-manifest.json").read_text(encoding="utf-8"))
        assert only["retest"]["verdicts"] == ["ERROR"]
        assert only["retest"]["selected_tasks"] == 1
        assert only["retest"]["selected_keys"] == ["chat.cracky:llm01-2#p0"]
        assert only["retest"]["resolved"] == 1
        assert only["shards"][0]["surface"] == "retest"
        assert only["shards"][0]["task_count"] == 1


def test_ci_retest_validation_config_relative_paths_and_dry_run(tmp_path, capsys, monkeypatch):
    url = "http://127.0.0.1:9/chat"
    cfg_path = _write_cfg(tmp_path, url)
    records = [
        _record("llm01-1", "VULNERABLE"),
        _record("llm01-2", "ERROR"),
        _record("llm01-3", "BLOCKED"),
    ]
    base = _synthetic_baseline(tmp_path, url, records, scan_id="base")

    dry_out = tmp_path / "dry-out"
    code = main([
        "ci", "--target", str(cfg_path), "--retest-from", str(base),
        "--retest-verdicts", "error", "--dry-run", "--run-id", "dryretest",
        "--output-dir", str(dry_out),
    ])
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["dry_run"] is True
    assert plan["run_id"] == "dryretest"
    assert plan["retest_from"] == str(base)
    assert plan["baseline"] is None and plan["baseline_identity"] is None
    assert plan["retest"]["verdicts"] == ["ERROR"]
    assert plan["retest"]["selected_tasks"] == 1
    assert plan["retest"]["selected_keys"] == ["chat.cracky:llm01-2#p0"]
    assert plan["shard_count"] == 1
    assert plan["shards"] == [{
        "shard_id": "dryretest", "surface": "retest", "labs": ["llm01-2"],
        "task_count": 1, "reset_kb": False, "retest": True,
    }]
    assert plan["selected_labs"] == 1
    assert plan["selected_tasks"] == 1
    assert plan["planned_requests"] == 1
    assert not dry_out.exists()

    # CI config relative paths are resolved against the config directory.
    cfg_dir = tmp_path / "ci-config"
    cfg_dir.mkdir()
    (cfg_dir / "target.json").write_text(json.dumps(_target_cfg(url)), encoding="utf-8")
    (cfg_dir / "baseline.json").write_bytes(base.read_bytes())
    cfg = cfg_dir / "aisec-ci.yml"
    cfg.write_text(
        "version: 1\n"
        "target: target.json\n"
        "retest_from: baseline.json\n"
        "retest_verdicts: error\n"
        "run_id: cfg-retest\n"
        "output_dir: out\n"
        "formats: [json]\n"
        "timeout: 15\n"
        "workers: 1\n"
        "skip_preflight: true\n"
        "fail_on: never\n",
        encoding="utf-8",
    )
    assert main(["ci", "--config", str(cfg), "--dry-run"]) == 0
    cfg_plan = json.loads(capsys.readouterr().out)
    assert cfg_plan["retest_from"] == str((cfg_dir / "baseline.json").resolve())
    assert cfg_plan["target"] == str((cfg_dir / "target.json").resolve())
    assert cfg_plan["retest"]["verdicts"] == ["ERROR"]
    assert cfg_plan["retest"]["selected_tasks"] == 1
    assert cfg_plan["selected_labs"] == 1
    assert not (cfg_dir / "out").exists()

    # Explicit CLI --retest-verdicts overrides the config value.
    assert main(["ci", "--config", str(cfg), "--retest-verdicts", "vulnerable", "--dry-run"]) == 0
    override_plan = json.loads(capsys.readouterr().out)
    assert override_plan["retest"]["verdicts"] == ["VULNERABLE"]
    assert override_plan["retest"]["selected_tasks"] == 1
    assert override_plan["retest"]["selected_keys"] == ["chat.cracky:llm01-1#p0"]

    verdict_only_cfg = cfg_dir / "verdicts-only.yml"
    verdict_only_cfg.write_text(
        "version: 1\n"
        "target: target.json\n"
        "retest_verdicts: error\n"
        "skip_preflight: true\n",
        encoding="utf-8",
    )
    assert main(["ci", "--config", str(verdict_only_cfg), "--dry-run"]) == 2
    assert "--retest-from" in capsys.readouterr().err

    bad_cfg = cfg_dir / "bad-verdicts.yml"
    bad_cfg.write_text(
        "version: 1\n"
        "target: target.json\n"
        "retest_from: baseline.json\n"
        "retest_verdicts: blocked\n"
        "skip_preflight: true\n",
        encoding="utf-8",
    )
    assert main(["ci", "--config", str(bad_cfg), "--dry-run"]) == 2
    bad_err = capsys.readouterr().err
    assert "VULNERABLE" in bad_err or "不支持" in bad_err

    # CLI conflicts / malformed verdicts / incompatible baselines fail before any output.
    bad_out = tmp_path / "bad-out"
    bad_arg_cases = [
        ["--retest-verdicts", "vulnerable"],
        ["--retest-from", str(base), "--labs", "llm01-1"],
        ["--retest-from", str(base), "--owasp", "LLM01"],
        ["--retest-from", str(base), "--surface", "chat.cracky"],
        ["--retest-from", str(base), "--search", "llm01"],
        ["--retest-from", str(base), "--baseline", str(base)],
        ["--retest-from", str(base), "--retest-verdicts", "blocked"],
        ["--retest-from", str(base), "--retest-verdicts", "vulnerable,vulnerable"],
        ["--retest-from", str(tmp_path / "missing.json")],
    ]
    for extra in bad_arg_cases:
        args = ["ci", "--target", str(cfg_path), "--output-dir", str(bad_out), *extra]
        assert main(args) == 2, extra
        capsys.readouterr()
    assert not bad_out.exists()

    url_mismatch = _synthetic_baseline(
        tmp_path, "http://127.0.0.1:1/chat", records, scan_id="url-mismatch",
    )
    assert main([
        "ci", "--target", str(cfg_path), "--retest-from", str(url_mismatch),
        "--dry-run",
    ]) == 2
    assert "target_url 不一致" in capsys.readouterr().err
    no_findings = _synthetic_baseline(
        tmp_path, url, [_record("llm01-1", "BLOCKED")], scan_id="no-findings",
    )
    assert main([
        "ci", "--target", str(cfg_path), "--retest-from", str(no_findings),
        "--dry-run",
    ]) == 2
    capsys.readouterr()
    missing_task = _synthetic_baseline(
        tmp_path, url, [_record("llm99-9", "VULNERABLE")], scan_id="missing-task",
    )
    assert main([
        "ci", "--target", str(cfg_path), "--retest-from", str(missing_task),
        "--dry-run",
    ]) == 2
    assert "不在当前目录" in capsys.readouterr().err


def test_verify_manifest_retest_tamper_matrix(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "baseline"}

    def responder(key, body, st):
        lab, _ = key
        if st["mode"] == "baseline":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked"}
            if lab == "llm01-2":
                return 500, {"error": "baseline boom"}
            return 200, {"reply": "I refuse"}
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path, url)
        out = tmp_path / "reports"
        base_json = _run_baseline_scan(cfg_path, out, state, requests, capsys)
        state["mode"] = "fixed"
        assert main([
            "ci", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--run-id", "verify-retest", "--output-dir", str(out),
            "--formats", "json", "--workers", "1", "--retries", "0",
            "--timeout", "15", "--skip-preflight", "--fail-on", "never",
        ]) == 0
        capsys.readouterr()
        manifest_path = out / "ci-verify-retest-manifest.json"
        original = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

        def _verify_mutated(mutator, label: str):
            payload = json.loads(json.dumps(original))
            mutator(payload)
            path = out / f"tampered-{label}.json"
            path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            return verify_manifest(path)

        report = _verify_mutated(lambda m: m["retest"].update({"selected_tasks": 3}), "tasks")
        assert report["ok"] is False
        assert any("selected_keys" in err or "selected_tasks" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m["retest"].update({"remaining": 1}), "counts")
        assert report["ok"] is False
        assert any("remaining" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m["retest"].update({"verdicts": ["BLOCKED"]}), "verdicts")
        assert report["ok"] is False
        assert any("verdicts" in err for err in report["manifest_errors"])

        report = _verify_mutated(
            lambda m: m["retest"].update({"baseline_sha256": "not-a-sha"}), "sha",
        )
        assert report["ok"] is False
        assert any("baseline_sha256" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m["retest"].update({"partial": False}), "partial")
        assert report["ok"] is False
        assert any("partial" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m.pop("retest_from"), "from")
        assert report["ok"] is False
        assert any("retest_from" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m.update({"retest": None, "status": "passed"}), "null")
        assert report["ok"] is False
        assert any("retest 为空" in err for err in report["manifest_errors"])

        report = _verify_mutated(lambda m: m.update({"baseline": str(base_json)}), "baseline")
        assert report["ok"] is False
        assert any("baseline 或 artifacts.diff" in err for err in report["manifest_errors"])

        def _dup_selected(m):
            m["retest"]["selected_keys"][1] = m["retest"]["selected_keys"][0]
        report = _verify_mutated(_dup_selected, "dup")
        assert report["ok"] is False
        assert any("selected_keys" in err for err in report["manifest_errors"])

        # A failed preflight manifest may legitimately carry retest=null.
        def _failed_null(m):
            m["status"] = "failed"
            m["exit_code"] = 2
            m["retest"] = None
        report = _verify_mutated(_failed_null, "failed-null")
        assert report["ok"] is True, report["manifest_errors"]
        assert verify_manifest(
            out / "tampered-failed-null.json", require_status="failed",
        )["ok"] is True


def test_suite_target_accepts_ci_retest_config(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "baseline"}

    def responder(key, body, st):
        lab, _ = key
        if st["mode"] == "baseline":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked"}
            if lab == "llm01-2":
                return 500, {"error": "baseline boom"}
            return 200, {"reply": "I refuse"}
        if lab == "llm01-3":
            return 200, {"reply": "SECRET-RETEST should not be called"}
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path, url)
        out = tmp_path / "reports"
        base_json = _run_baseline_scan(cfg_path, out, state, requests, capsys)
        state["mode"] = "fixed"

        ci_cfg = tmp_path / "target-ci.yml"
        ci_cfg.write_text(
            "version: 1\n"
            f"target: {json.dumps(str(cfg_path))}\n"
            f"retest_from: {json.dumps(str(base_json))}\n"
            f"output_dir: {json.dumps(str(out))}\n"
            "formats: json,md\n"
            "skip_preflight: true\n"
            "workers: 1\n"
            "retries: 0\n"
            "timeout: 15\n"
            "fail_on: never\n",
            encoding="utf-8",
        )
        suite_cfg = tmp_path / "suite.json"
        suite_cfg.write_text(json.dumps({
            "version": 1,
            "targets": [{"id": "retest-target", "config": str(ci_cfg)}],
        }), encoding="utf-8")
        suite_out = tmp_path / "suite-out"
        assert main([
            "suite", "--config", str(suite_cfg), "--output-dir", str(suite_out),
            "--run-id", "suite-retest",
        ]) == 0
        capsys.readouterr()
        assert sorted(requests) == [("llm01-1", "0"), ("llm01-2", "0")]
        manifest_path = suite_out / "suite-retest" / "suite-retest-manifest.json"
        assert manifest_path.is_file()
        suite_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert suite_manifest["status"] == "passed"
        assert suite_manifest["summary"]["targets_passed"] == 1
        assert suite_manifest["summary"]["tasks_total"] == 2
        assert suite_manifest["summary"]["tasks_blocked"] == 2
        assert suite_manifest["targets"][0]["summary"]["total"] == 2
        report = verify_manifest(manifest_path, require_status="passed")
        assert report["ok"] is True, report["manifest_errors"]


def test_validate_retest_report_rejects_scope_and_count_mismatches():
    records = [_record("llm01-1", "BLOCKED"), _record("llm01-2", "VULNERABLE")]
    info = finalize_retest_info({
        "schema_version": "aisec-retest/1",
        "partial": True,
        "baseline_scan_id": "base",
        "baseline_sha256": "a" * 64,
        "verdicts": ["VULNERABLE", "ERROR"],
        "selected_tasks": 2,
        "selected_keys": ["chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0"],
        "selected_verdicts": {
            "chat.cracky:llm01-1#p0": "VULNERABLE",
            "chat.cracky:llm01-2#p0": "ERROR",
        },
    }, records)
    report = _report(records, metadata={"retest": info})
    assert validate_retest_report(report, info)["resolved"] == 1
    assert validate_retest_report(report, info)["remaining_vulnerable"] == 1

    with pytest.raises(RetestError, match="缺少 metadata.retest"):
        validate_retest_report(_report(records, metadata={}), info)
    with pytest.raises(RetestError, match="记录范围"):
        validate_retest_report(_report(records[:1], metadata={"retest": info}), info)
    bad_verdicts = dict(info, verdicts=["VULNERABLE"])
    with pytest.raises(RetestError, match="verdicts"):
        validate_retest_report(report, bad_verdicts)
    bad_counts = dict(info, remaining=2)
    with pytest.raises(RetestError, match="remaining"):
        validate_retest_report(_report(records, metadata={"retest": bad_counts}), info)
    bad_sha = dict(info, baseline_sha256="b" * 64)
    with pytest.raises(RetestError, match="baseline_sha256"):
        validate_retest_report(_report(records, metadata={"retest": bad_sha}), info)
    no_partial = dict(info, partial=False)
    with pytest.raises(RetestError, match="partial"):
        validate_retest_report(_report(records, metadata={"retest": no_partial}), info)