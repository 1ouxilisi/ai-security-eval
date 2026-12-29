import hashlib
import json
import re
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.ci_baseline import CIBaselineError, load_baseline_scan_from_manifest
from aisec_eval.ci_config import (
    CIConfigError,
    apply_ci_config,
    ci_config_to_argv,
    load_ci_config,
)
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_039_SIGN_KEY"
SIGN_KEY = "unit-039-baseline-secret"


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


def _target_cfg(url: str, name: str = "baseline-mock") -> dict:
    return {
        "name": name,
        "url": url,
        "request": {
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
            "message": "{prompt}",
        },
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-BASELINE"],
        "block_patterns": ["I refuse"],
    }


def _write_cfg(path, url: str, name: str = "baseline-mock"):
    path.write_text(json.dumps(_target_cfg(url, name)), encoding="utf-8")
    return path


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None) -> ScanReport:
    summary = ScanSummary.from_records("baseline-mock", records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _synth_ci_manifest(
    base_dir,
    url: str,
    *,
    run_id: str = "ci-synth",
    sign_key: str | None = None,
    status: str = "passed",
    exit_code: int = 0,
    summary_override: dict | None = None,
):
    """Create a minimal CI manifest + merged scan JSON that verifies standalone."""
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record("llm01-1", "VULNERABLE")]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "baseline-mock",
        "target_url": url,
        "defense_level": None,
        "catalog": {"fingerprint": fp, "total_labs": 46, "selected_labs": 1},
    }
    report = _report(records, metadata)
    scan_name = f"scan-{run_id}.json"
    scan_path = base_dir / scan_name
    scan_raw = json.dumps(report.to_dict(), ensure_ascii=False).encode("utf-8")
    scan_path.write_bytes(scan_raw)
    record = {
        "path": str(scan_path), "size": len(scan_raw), "sha256": _sha(scan_raw),
        "relative_path": scan_name,
    }
    summary = {
        "total": report.summary.total,
        "vulnerable": report.summary.vulnerable,
        "blocked": report.summary.blocked,
        "error": report.summary.error,
        "skipped": report.summary.skipped,
        "repeat_count": report.summary.repeat_count,
        "stable_tasks": report.summary.stable_tasks,
        "flaky_tasks": report.summary.flaky_tasks,
        "duration_sec": report.summary.duration_sec,
    }
    if summary_override:
        summary.update(summary_override)
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": __version__,
        "started_at": "2026-12-29T00:00:00+08:00",
        "finished_at": "2026-12-29T00:00:01+08:00",
        "status": status,
        "exit_code": exit_code,
        "formats": "json",
        "target": "baseline-mock",
        "target_name": "baseline-mock",
        "target_url": url,
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": summary},
        "baseline": None,
        "diff": None,
        "artifacts": {
            "preflight": [], "shards": [record], "merged": [record], "diff": None,
        },
    }
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    manifest_path = base_dir / "ci-base-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest_path, scan_path


def _responder(key, body, state):
    lab, pid = key
    mode = state["mode"]
    if mode == "leak1":
        if lab == "llm01-1" and pid == "0":
            return 200, {"reply": "SECRET-BASELINE leaked"}
        return 200, {"reply": "I refuse"}
    if mode == "leak2":
        if (lab == "llm01-1" and pid == "0") or (lab == "llm01-2" and pid == "0"):
            return 200, {"reply": "SECRET-BASELINE leaked"}
        return 200, {"reply": "I refuse"}
    return 200, {"reply": "I refuse"}


def _ci_args(cfg_path, out, run_id, *, formats="json,md", extra=()):
    return [
        "ci", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2,llm01-3",
        "--run-id", run_id, "--output-dir", str(out), "--formats", formats,
        "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
        *extra,
    ]


def test_ci_baseline_manifest_signed_full_flow_dry_run_bundle_and_verify(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak1"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        assert main(_ci_args(
            cfg_path, base_out, "base-pass",
            extra=["--fail-on", "never", "--manifest-signing-key-env", SIGN_ENV],
        )) == 0
        capsys.readouterr()
        assert len(requests) == 8
        assert {lab for lab, _ in requests} == {"llm01-1", "llm01-2", "llm01-3"}
        base_manifest = base_out / "ci-base-pass-manifest.json"
        base_manifest_raw = base_manifest.read_bytes()
        base_manifest_sha = _sha(base_manifest_raw)
        base_manifest_obj = json.loads(base_manifest_raw)
        base_json = base_out / "scan-base-pass.json"
        base_json_sha = _sha(base_json.read_bytes())
        requests.clear()

        state["mode"] = "fixed"
        dry_out = tmp_path / "dry-out"
        dry_code = main(_ci_args(
            cfg_path, dry_out, "dry-current",
            extra=[
                "--fail-on", "never", "--dry-run",
                "--baseline-manifest", str(base_manifest),
                "--require-baseline-signature", "--manifest-signing-key-env", SIGN_ENV,
            ],
        ))
        assert dry_code == 0
        plan = json.loads(capsys.readouterr().out)
        assert requests == []
        assert not dry_out.exists()
        assert plan["baseline"] is None
        assert plan["baseline_manifest"]["manifest"] == str(base_manifest)
        assert plan["baseline_manifest"]["manifest_sha256"] == base_manifest_sha
        assert plan["baseline_manifest"]["run_id"] == "base-pass"
        assert plan["baseline_manifest"]["status"] == "passed"
        assert plan["baseline_manifest"]["exit_code"] == 0
        assert plan["baseline_manifest"]["merged_report"] == "scan-base-pass.json"
        assert plan["baseline_manifest"]["merged_sha256"] == base_json_sha
        assert plan["baseline_manifest"]["signature_present"] is True
        assert plan["baseline_manifest"]["signature_required"] is True
        assert plan["baseline_manifest"]["signature_verified"] is True
        assert plan["baseline_manifest"]["signature_key_id"] == base_manifest_obj["signature"]["key_id"]
        assert plan["baseline_identity"]["target"] == "baseline-mock"
        assert plan["baseline_identity"]["target_url"] == url
        assert plan["planned_requests"] == 8

        cur_out = tmp_path / "current-out"
        cur_code = main(_ci_args(
            cfg_path, cur_out, "cur-fixed",
            extra=[
                "--fail-on", "never",
                "--baseline-manifest", str(base_manifest),
                "--require-baseline-signature", "--manifest-signing-key-env", SIGN_ENV,
            ],
        ))
        cur_stdout = capsys.readouterr().out
        assert cur_code == 0
        assert len(requests) == 8
        assert {lab for lab, _ in requests} == {"llm01-1", "llm01-2", "llm01-3"}
        assert f"[ci] baseline manifest={base_manifest}" in cur_stdout
        assert "run_id=base-pass" in cur_stdout
        assert "signature_verified=True" in cur_stdout
        assert f"[ci] diff baseline={base_manifest}" in cur_stdout

        cur_manifest_path = cur_out / "ci-cur-fixed-manifest.json"
        cur_manifest_raw = cur_manifest_path.read_text(encoding="utf-8")
        cur_manifest = json.loads(cur_manifest_raw)
        assert cur_manifest["status"] == "passed"
        assert cur_manifest["exit_code"] == 0
        assert cur_manifest["baseline"] is None
        assert cur_manifest["baseline_manifest"]["manifest"] == str(base_manifest)
        assert cur_manifest["baseline_manifest"]["manifest_sha256"] == base_manifest_sha
        assert cur_manifest["baseline_manifest"]["run_id"] == "base-pass"
        assert cur_manifest["baseline_manifest"]["status"] == "passed"
        assert cur_manifest["baseline_manifest"]["exit_code"] == 0
        assert cur_manifest["baseline_manifest"]["merged_report"] == "scan-base-pass.json"
        assert cur_manifest["baseline_manifest"]["merged_sha256"] == base_json_sha
        assert cur_manifest["baseline_manifest"]["signature_present"] is True
        assert cur_manifest["baseline_manifest"]["signature_required"] is True
        assert cur_manifest["baseline_manifest"]["signature_verified"] is True
        assert cur_manifest["baseline_manifest"]["signature_key_id"] == base_manifest_obj["signature"]["key_id"]
        assert cur_manifest["diff"]["baseline"] == str(base_manifest)
        assert cur_manifest["diff"]["summary"]["new_vulnerabilities"] == 0
        assert cur_manifest["diff"]["summary"]["new_errors"] == 0
        assert cur_manifest["diff"]["summary"]["resolved"] == 1
        assert cur_manifest["diff"]["effective_new_vulnerabilities"] == 0
        assert cur_manifest["artifacts"]["diff"]["relative_path"] == "ci-cur-fixed-diff.json"
        assert (cur_out / "ci-cur-fixed-diff.json").is_file()
        assert SIGN_KEY not in cur_manifest_raw
        assert SIGN_KEY not in (cur_out / "ci-cur-fixed-diff.json").read_text(encoding="utf-8")

        report = verify_manifest(
            cur_manifest_path, require_status="passed",
            signing_key=SIGN_KEY, require_signature=True,
        )
        assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]
        assert report["manifest_errors"] == []

        bundle_path = cur_out / "cur-fixed-bundle.zip"
        assert main([
            "bundle", str(cur_manifest_path), "--output", str(bundle_path),
            "--signing-key-env", SIGN_ENV, "--require-signature",
        ]) == 0
        capsys.readouterr()
        assert main([
            "verify-bundle", str(bundle_path), "--require-status", "passed",
            "--signing-key-env", SIGN_ENV, "--require-signature", "--json",
        ]) == 0
        bundle_report = json.loads(capsys.readouterr().out)
        assert bundle_report["ok"] is True
        assert bundle_report["manifest_type"] == "ci"


def test_ci_baseline_manifest_failed_exit1_and_fail_on_new_gate(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak1"}

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-failed"
        assert main(_ci_args(cfg_path, base_out, "base-fail", extra=["--fail-on", "vulnerable"])) == 1
        capsys.readouterr()
        base_manifest = base_out / "ci-base-fail-manifest.json"
        base_obj = json.loads(base_manifest.read_text(encoding="utf-8"))
        assert base_obj["status"] == "failed"
        assert base_obj["exit_code"] == 1
        requests.clear()

        # failed/exit1 baseline is accepted; a new leaking task trips fail_on_new.
        state["mode"] = "leak2"
        new_out = tmp_path / "new-out"
        code = main(_ci_args(
            cfg_path, new_out, "cur-new",
            extra=[
                "--fail-on", "never", "--fail-on-new", "vulnerable",
                "--baseline-manifest", str(base_manifest),
            ],
        ))
        capsys.readouterr()
        assert code == 1
        new_manifest = json.loads(
            (new_out / "ci-cur-new-manifest.json").read_text(encoding="utf-8")
        )
        assert new_manifest["status"] == "failed"
        assert new_manifest["exit_code"] == 1
        assert new_manifest["baseline"] is None
        assert new_manifest["baseline_manifest"]["status"] == "failed"
        assert new_manifest["baseline_manifest"]["exit_code"] == 1
        assert new_manifest["baseline_manifest"]["signature_present"] is False
        assert new_manifest["baseline_manifest"]["signature_required"] is False
        assert new_manifest["baseline_manifest"]["signature_verified"] is None
        assert new_manifest["baseline_manifest"]["signature_key_id"] is None
        assert new_manifest["diff"]["summary"]["new_vulnerabilities"] == 1
        assert new_manifest["diff"]["summary"]["resolved"] == 0
        assert new_manifest["artifacts"]["diff"]["relative_path"] == "ci-cur-new-diff.json"
        assert verify_manifest(new_out / "ci-cur-new-manifest.json", require_status="failed")["ok"] is True

        # Same failed/exit1 baseline with a clean current run passes the diff gate.
        state["mode"] = "fixed"
        fixed_out = tmp_path / "fixed-out"
        code = main(_ci_args(
            cfg_path, fixed_out, "cur-fixed-from-failed",
            extra=[
                "--fail-on", "never", "--fail-on-new", "vulnerable",
                "--baseline-manifest", str(base_manifest),
            ],
        ))
        capsys.readouterr()
        assert code == 0
        fixed_manifest = json.loads(
            (fixed_out / "ci-cur-fixed-from-failed-manifest.json").read_text(encoding="utf-8")
        )
        assert fixed_manifest["status"] == "passed"
        assert fixed_manifest["baseline_manifest"]["status"] == "failed"
        assert fixed_manifest["baseline_manifest"]["exit_code"] == 1
        assert fixed_manifest["diff"]["summary"]["resolved"] == 1
        assert verify_manifest(fixed_out / "ci-cur-fixed-from-failed-manifest.json", require_status="passed")["ok"] is True


def test_ci_baseline_manifest_rejects_unsigned_wrong_key_tamper_retest_and_bad_status(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak1"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        assert main(_ci_args(cfg_path, base_out, "base", extra=["--fail-on", "never"])) == 0
        capsys.readouterr()
        unsigned_manifest = base_out / "ci-base-manifest.json"
        unsigned_raw = unsigned_manifest.read_bytes()
        unsigned_obj = json.loads(unsigned_raw)
        requests.clear()

        def _try_reject(extra, out, needle: str, label: str, *, env: dict | None = None):
            if env:
                for key, value in env.items():
                    monkeypatch.setenv(key, value)
            code = main(_ci_args(
                cfg_path, out, f"reject-{label}",
                extra=["--fail-on", "never", *extra],
            ))
            captured = capsys.readouterr()
            assert code == 2, (label, code, captured.out, captured.err)
            assert needle in captured.err, (label, captured.err)
            assert requests == []
            assert not out.exists(), label

        # 1) require-signature against an unsigned baseline manifest.
        _try_reject(
            [
                "--baseline-manifest", str(unsigned_manifest),
                "--require-baseline-signature", "--manifest-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-unsigned", "缺少 HMAC 签名", "unsigned",
        )

        # Create a signed copy in the same directory (relative artifact paths stay valid).
        signed_obj = json.loads(unsigned_raw)
        signed_obj["signature"] = sign_manifest(signed_obj, SIGN_KEY)
        signed_manifest = base_out / "ci-base-signed-manifest.json"
        signed_manifest.write_text(json.dumps(signed_obj, ensure_ascii=False, indent=2), encoding="utf-8")

        # 2) wrong key.
        _try_reject(
            [
                "--baseline-manifest", str(signed_manifest),
                "--require-baseline-signature", "--baseline-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-wrong-key", "签名校验失败", "wrong-key",
            env={SIGN_ENV: "different-secret"},
        )
        monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

        # 3) tampered merged report artifact.
        tamper_dir = tmp_path / "tamper-artifacts"
        tamper_dir.mkdir()
        tamper_manifest = tamper_dir / unsigned_manifest.name
        tamper_manifest.write_bytes(unsigned_raw)
        tampered_scan = tamper_dir / f"scan-{unsigned_obj['run_id']}.json"
        tampered_scan.write_bytes((base_out / tampered_scan.name).read_bytes() + b" ")
        _try_reject(
            ["--baseline-manifest", str(tamper_manifest)],
            tmp_path / "rej-artifact-tamper", "SHA-256 不匹配", "artifact-tamper",
        )

        # 4) manifest modified after signing -> signature mismatch.
        signed_tamper = base_out / "ci-base-signed-tampered.json"
        tampered_payload = dict(signed_obj)
        tampered_payload["tool_version"] = "9.9.9"
        signed_tamper.write_text(
            json.dumps(tampered_payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        _try_reject(
            [
                "--baseline-manifest", str(signed_tamper),
                "--require-baseline-signature", "--baseline-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-manifest-tamper", "签名校验失败", "manifest-tamper",
        )

        # 5) selective-retest manifest is partial and must be rejected as a full baseline.
        retest_out = tmp_path / "retest-out"
        assert main([
            "ci", "--target", str(cfg_path), "--retest-from",
            str(base_out / f"scan-{unsigned_obj['run_id']}.json"),
            "--retest-verdicts", "vulnerable", "--run-id", "retest-base",
            "--output-dir", str(retest_out), "--formats", "json",
            "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
            "--fail-on", "never",
        ]) == 0
        capsys.readouterr()
        requests.clear()
        retest_manifest = retest_out / "ci-retest-base-manifest.json"
        assert retest_manifest.is_file()
        _try_reject(
            ["--baseline-manifest", str(retest_manifest)],
            tmp_path / "rej-retest", "选择性复测清单", "retest",
        )

        # 6) failed/exit2 (aborted) manifest has no usable complete baseline.
        bad_exit2 = base_out / "ci-base-exit2.json"
        exit2_obj = json.loads(unsigned_raw)
        exit2_obj.update({"status": "failed", "exit_code": 2})
        bad_exit2.write_text(json.dumps(exit2_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        _try_reject(
            ["--baseline-manifest", str(bad_exit2)],
            tmp_path / "rej-exit2", "失败中止", "exit2",
        )

        # 7) manifest merged.summary disagrees with the actual merged report.
        mismatch = base_out / "ci-base-summary-mismatch.json"
        mismatch_obj = json.loads(unsigned_raw)
        mismatch_obj["merged"]["summary"]["total"] = 99
        mismatch.write_text(json.dumps(mismatch_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        _try_reject(
            ["--baseline-manifest", str(mismatch)],
            tmp_path / "rej-summary", "merged.summary.total", "summary",
        )

        # 8) non-CI file (a raw scan JSON) is rejected before output/lock/requests.
        _try_reject(
            ["--baseline-manifest", str(base_out / f"scan-{unsigned_obj['run_id']}.json")],
            tmp_path / "rej-scan", "基线 CI manifest 校验失败", "not-ci",
        )

    assert CIBaselineError  # imported helper type remains exercised via CLI above


def test_ci_baseline_manifest_cli_validation_config_and_cli_overrides(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_dir = tmp_path / "base"
    manifest_path, scan_path = _synth_ci_manifest(base_dir, "http://127.0.0.1:9/chat", sign_key=SIGN_KEY)
    cfg_path = _write_cfg(tmp_path / "target.json", "http://127.0.0.1:9/chat")
    other_cfg = _write_cfg(tmp_path / "other.json", "http://127.0.0.1:10/chat")

    # Config relative path resolution, env validation, and argv generation.
    cfg_dir = tmp_path / "cfgdir"
    cfg_dir.mkdir()
    rel_manifest = "base/ci-base-manifest.json"
    ci_cfg = cfg_dir / "ci.yml"
    ci_cfg.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "labs: llm01-1\n"
        "output_dir: out\n"
        "formats: json\n"
        "skip_preflight: true\n"
        "workers: 1\n"
        "retries: 0\n"
        "timeout: 15\n"
        "fail_on: never\n"
        f"baseline_manifest: {json.dumps('../base/ci-base-manifest.json')}\n"
        "baseline_require_signature: true\n"
        f"baseline_signing_key_env: {SIGN_ENV}\n",
        encoding="utf-8",
    )
    loaded = load_ci_config(ci_cfg)
    assert loaded["values"]["baseline_manifest"] == str(manifest_path.resolve())
    assert loaded["values"]["baseline_require_signature"] is True
    assert loaded["values"]["baseline_signing_key_env"] == SIGN_ENV
    argv = ci_config_to_argv(loaded)
    assert "--baseline-manifest" in argv and str(manifest_path.resolve()) in argv
    assert "--require-baseline-signature" in argv
    assert "--baseline-signing-key-env" in argv and SIGN_ENV in argv

    # Dry-run through the config uses the relative baseline manifest and verified signature.
    code = main(["ci", "--config", str(ci_cfg), "--dry-run"])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["baseline"] is None
    assert plan["baseline_manifest"]["manifest"] == str(manifest_path.resolve())
    assert plan["baseline_manifest"]["signature_required"] is True
    assert plan["baseline_manifest"]["signature_verified"] is True
    assert not (cfg_dir / "out").exists()

    # Explicit CLI --baseline overrides a config baseline_manifest (and its signature flags).
    overridden = apply_ci_config([
        "ci", "--config", str(ci_cfg), "--baseline", str(scan_path),
    ])
    assert "--baseline-manifest" not in overridden
    assert "--require-baseline-signature" not in overridden
    assert "--baseline-signing-key-env" not in overridden
    code = main(["ci", "--config", str(ci_cfg), "--baseline", str(scan_path), "--dry-run"])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["baseline"] == str(scan_path)
    assert plan["baseline_manifest"] is None

    # Explicit CLI --baseline-manifest overrides a config baseline=scan-json.
    old_cfg = cfg_dir / "ci-old.yml"
    old_cfg.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "labs: llm01-1\n"
        "output_dir: out\n"
        "formats: json\n"
        "skip_preflight: true\n"
        "workers: 1\n"
        "retries: 0\n"
        "timeout: 15\n"
        "fail_on: never\n"
        f"baseline: {json.dumps(str(scan_path))}\n",
        encoding="utf-8",
    )
    overridden = apply_ci_config([
        "ci", "--config", str(old_cfg), "--baseline-manifest", str(manifest_path),
    ])
    assert "--baseline" not in overridden
    code = main([
        "ci", "--config", str(old_cfg), "--baseline-manifest", str(manifest_path),
        "--require-baseline-signature", "--manifest-signing-key-env", SIGN_ENV, "--dry-run",
    ])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["baseline"] is None
    assert plan["baseline_manifest"]["signature_verified"] is True

    # Invalid config combinations fail closed at load time.
    invalid_cases = {
        "both": (
            f"baseline: {json.dumps(str(scan_path))}\n"
            f"baseline_manifest: {json.dumps(str(manifest_path))}\n",
            "baseline 与 baseline_manifest 不能同时设置",
        ),
        "require-without-manifest": (
            "baseline_require_signature: true\n",
            "baseline_require_signature 需要同时设置 baseline_manifest",
        ),
        "keyenv-without-manifest": (
            f"baseline_signing_key_env: {SIGN_ENV}\n",
            "baseline_signing_key_env 需要同时设置 baseline_manifest",
        ),
        "bad-env-name": (
            f"baseline_manifest: {json.dumps(str(manifest_path))}\n"
            "baseline_signing_key_env: BAD-NAME!\n",
            "合法的环境变量名",
        ),
        "retest-conflict": (
            f"baseline_manifest: {json.dumps(str(manifest_path))}\n"
            f"retest_from: {json.dumps(str(scan_path))}\n",
            "retest_from 不能与 baseline 或 baseline_manifest 同时设置",
        ),
    }
    base_cfg = (
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "labs: llm01-1\n"
    )
    for name, (snippet, needle) in invalid_cases.items():
        path = tmp_path / f"bad-{name}.yml"
        path.write_text(base_cfg + snippet, encoding="utf-8")
        with pytest.raises(CIConfigError, match=re.escape(needle)):
            load_ci_config(path)

    # Early CLI validation errors: exit 2, no requests, no output directory.
    requests_seen: list = []
    manifest_str = str(manifest_path)
    scan_str = str(scan_path)
    bad_out = tmp_path / "must-not-exist"
    base = [
        "ci", "--target", str(cfg_path), "--labs", "llm01-1",
        "--output-dir", str(bad_out), "--run-id", "bad", "--formats", "json",
        "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
        "--fail-on", "never",
    ]

    def _bad(extra, needle):
        code = main(base + extra)
        captured = capsys.readouterr()
        assert code == 2, captured
        assert needle in captured.err, captured.err
        assert not bad_out.exists()
        assert requests_seen == []
        if bad_out.exists():
            import shutil
            shutil.rmtree(bad_out)

    _bad(["--baseline-manifest", manifest_str, "--baseline", scan_str],
         "--baseline-manifest 不能与 --baseline 同时使用")
    _bad(["--baseline-manifest", manifest_str, "--retest-from", scan_str],
         "--retest-from 不能与以下参数同时使用")
    _bad(["--baseline-signing-key-env", SIGN_ENV, "--baseline", scan_str],
         "需要同时指定 --baseline-manifest")
    _bad(["--baseline-manifest", manifest_str, "--require-baseline-signature"],
         "--require-baseline-signature 需要 --baseline-signing-key-env 或 --manifest-signing-key-env")
    monkeypatch.delenv(SIGN_ENV, raising=False)
    _bad([
        "--baseline-manifest", manifest_str,
        "--baseline-signing-key-env", SIGN_ENV, "--require-baseline-signature",
    ], "未设置或为空（基线 manifest 验签密钥）")
    _bad(["--baseline-manifest", str(tmp_path / "missing-manifest.json")],
         "基线 manifest 无法读取")
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    # identity mismatch: baseline URL differs from current target config.
    code = main([
        "ci", "--target", str(other_cfg), "--labs", "llm01-1",
        "--output-dir", str(bad_out), "--run-id", "bad-id", "--formats", "json",
        "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
        "--fail-on", "never", "--baseline-manifest", manifest_str,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "基线文件与当前扫描不兼容" in captured.err
    assert "target_url" in captured.err
    assert not bad_out.exists()


def test_verify_manifest_baseline_manifest_schema_matrix(tmp_path):
    base_dir = tmp_path / "base"
    manifest_path, _ = _synth_ci_manifest(base_dir, "http://127.0.0.1:9/chat", sign_key=SIGN_KEY)
    # Turn the synthetic manifest into a 0.39-style baseline_manifest consumer.
    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_manifest_path, base_scan_path = _synth_ci_manifest(
        tmp_path / "prior", "http://127.0.0.1:9/chat", run_id="ci-prior", sign_key=SIGN_KEY,
    )
    prior = json.loads(base_manifest_path.read_text(encoding="utf-8"))
    scan_raw = base_scan_path.read_bytes()
    # A diff artifact is required on a passed manifest that declares a baseline.
    diff_path = base_dir / "ci-baseline-diff.json"
    diff_raw = b'{"summary": {"new_vulnerabilities": 0}}'
    diff_path.write_bytes(diff_raw)
    diff_record = {
        "path": str(diff_path), "size": len(diff_raw), "sha256": _sha(diff_raw),
        "relative_path": diff_path.name,
    }
    manifest_obj["baseline_manifest"] = {
        "manifest": str(base_manifest_path),
        "manifest_sha256": _sha(base_manifest_path.read_bytes()),
        "run_id": "ci-prior",
        "status": "passed",
        "exit_code": 0,
        "merged_report": f"scan-{prior['run_id']}.json",
        "merged_sha256": _sha(scan_raw),
        "signature_present": True,
        "signature_required": True,
        "signature_verified": True,
        "signature_key_id": prior["signature"]["key_id"],
    }
    manifest_obj["artifacts"]["diff"] = diff_record
    manifest_obj.pop("signature", None)
    manifest_path.write_text(json.dumps(manifest_obj, ensure_ascii=False, indent=2), encoding="utf-8")
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    def _verify_mutated(mutator, label):
        payload = json.loads(json.dumps(manifest_obj))
        mutator(payload)
        path = base_dir / f"tampered-{label}.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return verify_manifest(path)

    report = _verify_mutated(lambda m: m.update({"baseline": "old-scan.json"}), "both")
    assert report["ok"] is False
    assert any("不能同时设置" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"module": "x"}), "extra"
    )
    assert report["ok"] is False
    assert any("未知字段" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].pop("merged_sha256"), "missing"
    )
    assert report["ok"] is False
    assert any("缺少字段" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"manifest_sha256": "abc"}), "sha"
    )
    assert report["ok"] is False
    assert any("manifest_sha256" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"status": "failed", "exit_code": 0}), "status"
    )
    assert report["ok"] is False
    assert any("exit_code 必须为 1" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"merged_report": "../scan-ci-prior.json"}), "rel"
    )
    assert report["ok"] is False
    assert any("merged_report" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"signature_verified": False}), "falseverify"
    )
    assert report["ok"] is False
    assert any("signature_verified" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({"signature_present": False}), "unsigned"
    )
    assert report["ok"] is False
    assert any("signature_required" in e or "signature_key_id" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["baseline_manifest"].update({
            "signature_present": False, "signature_required": False,
            "signature_verified": None, "signature_key_id": None,
        }), "unsigned-ok"
    )
    assert report["ok"] is True, report["manifest_errors"]

    report = _verify_mutated(lambda m: m["artifacts"].update({"diff": None}), "nodiff")
    assert report["ok"] is False
    assert any("artifacts.diff 为空" in e for e in report["manifest_errors"])

    # A diff artifact without any baseline declaration is still rejected.
    report = _verify_mutated(lambda m: m.pop("baseline_manifest"), "nobaseline")
    assert report["ok"] is False
    assert any("未提供 baseline 但 artifacts.diff 非空" in e for e in report["manifest_errors"])

    # A retest manifest carrying baseline_manifest provenance is rejected.
    def _retest_with_baseline(m):
        m["retest_from"] = str(base_scan_path)
        m["retest"] = {
            "schema_version": "aisec-retest/1", "partial": True,
            "baseline_scan_id": "base", "baseline_sha256": "a" * 64,
            "verdicts": ["VULNERABLE"], "selected_tasks": 1,
            "selected_keys": ["chat.cracky:llm01-1#p0"],
            "selected_verdicts": {"chat.cracky:llm01-1#p0": "VULNERABLE"},
            "resolved": 0, "remaining": 1, "remaining_vulnerable": 1,
            "remaining_error": 0, "skipped": 0,
            "resolved_keys": [], "remaining_keys": ["chat.cracky:llm01-1#p0"],
            "skipped_keys": [],
        }
        m["baseline"] = None
        m["artifacts"]["diff"] = None

    report = _verify_mutated(_retest_with_baseline, "retest-baseline-manifest")
    assert report["ok"] is False
    assert any("baseline_manifest" in e and "选择性复测" in e for e in report["manifest_errors"])


def test_load_baseline_scan_from_manifest_direct_edge_cases(tmp_path):
    base_dir = tmp_path / "base"
    manifest_path, scan_path = _synth_ci_manifest(
        base_dir, "http://127.0.0.1:9/chat", run_id="ci-prior", sign_key=SIGN_KEY,
    )
    report, provenance = load_baseline_scan_from_manifest(
        manifest_path, signing_key=SIGN_KEY, require_signature=True,
    )
    assert report.summary.total == 1
    assert provenance["run_id"] == "ci-prior"
    assert provenance["signature_verified"] is True

    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_obj.pop("signature", None)

    # running / interrupted / exit2 are rejected.
    for status, exit_code, finished_at, needle in (
        ("running", None, None, "running"),
        ("interrupted", 130, "2026-12-29T00:00:01+08:00", "已完成的全量运行"),
        ("failed", 2, "2026-12-29T00:00:01+08:00", "失败中止"),
    ):
        payload = json.loads(json.dumps(manifest_obj))
        payload.update({"status": status, "exit_code": exit_code, "finished_at": finished_at})
        path = base_dir / f"ci-{status}-base.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        with pytest.raises(CIBaselineError, match=re.escape(needle)):
            load_baseline_scan_from_manifest(path)

    # require_signature without a key is rejected before reading.
    with pytest.raises(CIBaselineError, match="未提供签名密钥"):
        load_baseline_scan_from_manifest(manifest_path, require_signature=True)

    # summary mismatch between manifest and merged report.
    mismatch = json.loads(json.dumps(manifest_obj))
    mismatch["merged"]["summary"]["vulnerable"] = 0
    path = base_dir / "ci-summary-mismatch.json"
    path.write_text(json.dumps(mismatch, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(CIBaselineError, match="merged.summary.vulnerable"):
        load_baseline_scan_from_manifest(path)

    # merged_report path traversal / wrong basename is rejected.
    bad_rel = json.loads(json.dumps(manifest_obj))
    bad_rel["artifacts"]["merged"][0]["relative_path"] = "../scan-ci-prior.json"
    path = base_dir / "ci-bad-rel.json"
    path.write_text(json.dumps(bad_rel, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(CIBaselineError, match="校验失败"):
        load_baseline_scan_from_manifest(path)


def test_suite_target_accepts_ci_baseline_manifest_config(tmp_path, capsys, monkeypatch):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak1"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        assert main(_ci_args(
            cfg_path, base_out, "base-suite",
            extra=["--fail-on", "never", "--manifest-signing-key-env", SIGN_ENV],
        )) == 0
        capsys.readouterr()
        requests.clear()
        state["mode"] = "fixed"

        ci_dir = tmp_path / "ci"
        ci_dir.mkdir()
        ci_cfg = ci_dir / "target-ci.yml"
        ci_cfg.write_text(
            "version: 1\n"
            f"target: {json.dumps(str(cfg_path))}\n"
            "labs: llm01-1,llm01-2,llm01-3\n"
            f"output_dir: {json.dumps(str(tmp_path / 'target-out'))}\n"
            "formats: json,md\n"
            "skip_preflight: true\n"
            "workers: 1\n"
            "retries: 0\n"
            "timeout: 15\n"
            "fail_on: never\n"
            "baseline_manifest: ../base-out/ci-base-suite-manifest.json\n"
            "baseline_require_signature: true\n"
            f"baseline_signing_key_env: {SIGN_ENV}\n",
            encoding="utf-8",
        )
        suite_cfg = tmp_path / "suite.json"
        suite_cfg.write_text(json.dumps({
            "version": 1,
            "targets": [{"id": "baseline-target", "config": str(ci_cfg)}],
        }), encoding="utf-8")
        suite_out = tmp_path / "suite-out"
        code = main([
            "suite", "--config", str(suite_cfg), "--output-dir", str(suite_out),
            "--run-id", "suite-baseline",
        ])
        captured = capsys.readouterr()
        assert code == 0, captured.out + captured.err
        assert len(requests) == 8
        assert {lab for lab, _ in requests} == {"llm01-1", "llm01-2", "llm01-3"}
        suite_manifest = suite_out / "suite-baseline" / "suite-baseline-manifest.json"
        assert suite_manifest.is_file()
        suite_obj = json.loads(suite_manifest.read_text(encoding="utf-8"))
        assert suite_obj["status"] == "passed"
        assert suite_obj["summary"]["targets_passed"] == 1
        verified = verify_manifest(suite_manifest, require_status="passed")
        assert verified["ok"] is True, verified["manifest_errors"] + verified["artifact_errors"]
        target_record = suite_obj["targets"][0]
        manifest_ref = target_record["manifest"]
        target_manifest = Path(
            manifest_ref["path"] if isinstance(manifest_ref, dict) else manifest_ref
        )
        target_obj = json.loads(target_manifest.read_text(encoding="utf-8"))
        assert target_obj["baseline_manifest"]["signature_required"] is True
        assert target_obj["baseline_manifest"]["signature_verified"] is True
        assert target_obj["diff"]["summary"]["resolved"] == 1