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
from aisec_eval.ci_baseline import (
    CIBaselineError,
    load_baseline_scan_from_manifest,
    load_retest_scan_from_manifest,
)
from aisec_eval.ci_config import (
    CIConfigError,
    apply_ci_config,
    ci_config_to_argv,
    load_ci_config,
)
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_040_SIGN_KEY"
RETEST_KEY_ENV = "AISEC_TEST_040_RETEST_KEY"
SIGN_KEY = "unit-040-retest-manifest-secret"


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


def _write_cfg(path, url: str, name: str = "retest-mock"):
    path.write_text(json.dumps(_target_cfg(url, name)), encoding="utf-8")
    return path


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None) -> ScanReport:
    summary = ScanSummary.from_records("retest-mock", records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _summary(report: ScanReport) -> dict:
    s = report.summary
    return {
        "total": s.total, "vulnerable": s.vulnerable, "blocked": s.blocked,
        "error": s.error, "skipped": s.skipped, "repeat_count": s.repeat_count,
        "stable_tasks": s.stable_tasks, "flaky_tasks": s.flaky_tasks,
        "duration_sec": s.duration_sec,
    }


def _synth_ci_manifest(
    base_dir,
    url: str,
    *,
    run_id: str = "ci-synth",
    sign_key: str | None = None,
    status: str = "passed",
    exit_code: int = 0,
    verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "BLOCKED")),
    metadata_extra: dict | None = None,
    summary_override: dict | None = None,
    filename: str = "ci-base-manifest.json",
):
    """Create a minimal standalone-verifying CI manifest + merged scan JSON."""
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record(lab_id, verdict) for lab_id, verdict in verdicts]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "retest-mock",
        "target_url": url,
        "defense_level": None,
        "catalog": {"fingerprint": fp, "total_labs": 46, "selected_labs": len(records)},
    }
    if metadata_extra:
        metadata.update(metadata_extra)
    report = _report(records, metadata)
    scan_name = f"scan-{run_id}.json"
    scan_path = base_dir / scan_name
    scan_raw = json.dumps(report.to_dict(), ensure_ascii=False).encode("utf-8")
    scan_path.write_bytes(scan_raw)
    record = {
        "path": str(scan_path), "size": len(scan_raw), "sha256": _sha(scan_raw),
        "relative_path": scan_name,
    }
    summary = _summary(report)
    if summary_override:
        summary.update(summary_override)
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": __version__,
        "started_at": "2026-12-30T00:00:00+08:00",
        "finished_at": "2026-12-30T00:00:01+08:00",
        "status": status,
        "exit_code": exit_code,
        "formats": "json",
        "target": "retest-mock",
        "target_name": "retest-mock",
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
    manifest_path = base_dir / filename
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest_path, scan_path


def _responder(key, body, state):
    lab, pid = key
    if state["mode"] == "leak2":
        if lab in {"llm01-1", "llm01-2"} and pid == "0":
            return 200, {"reply": "SECRET-RETEST leaked"}
        return 200, {"reply": "I refuse"}
    if state["mode"] == "leak1":
        if lab == "llm01-1" and pid == "0":
            return 200, {"reply": "SECRET-RETEST leaked"}
        return 200, {"reply": "I refuse"}
    return 200, {"reply": "I refuse"}


def _ci_args(cfg_path, out, run_id, *, formats="json,md", extra=()):
    return [
        "ci", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2,llm01-3",
        "--run-id", run_id, "--output-dir", str(out), "--formats", formats,
        "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
        *extra,
    ]


def _retest_ci_args(cfg_path, out, run_id, *, formats="json,md", extra=()):
    return [
        "ci", "--target", str(cfg_path),
        "--run-id", run_id, "--output-dir", str(out), "--formats", formats,
        "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
        *extra,
    ]


def test_ci_retest_from_manifest_signed_full_flow_dry_run_bundle_and_verify(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak2"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(RETEST_KEY_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        # Full failing baseline (exit 1) with two VULNERABLE tasks, signed.
        assert main(_ci_args(
            cfg_path, base_out, "base-leak2",
            extra=["--fail-on", "vulnerable", "--manifest-signing-key-env", SIGN_ENV],
        )) == 1
        base_stdout = capsys.readouterr()
        assert len(requests) == 8
        base_manifest = base_out / "ci-base-leak2-manifest.json"
        base_raw = base_manifest.read_bytes()
        base_sha = _sha(base_raw)
        base_obj = json.loads(base_raw)
        assert base_obj["status"] == "failed" and base_obj["exit_code"] == 1
        base_json = base_out / "scan-base-leak2.json"
        base_json_sha = _sha(base_json.read_bytes())
        requests.clear()
        state["mode"] = "fixed"

        # Dry-run verifies manifest + signature with zero requests / no output dir.
        dry_out = tmp_path / "dry-out"
        code = main(_retest_ci_args(
            cfg_path, dry_out, "dry-retest",
            extra=[
                "--fail-on", "never", "--dry-run",
                "--retest-from-manifest", str(base_manifest),
                "--require-retest-signature", "--retest-signing-key-env", RETEST_KEY_ENV,
            ],
        ))
        assert code == 0
        plan = json.loads(capsys.readouterr().out)
        assert requests == []
        assert not dry_out.exists()
        assert plan["baseline"] is None
        assert plan["baseline_manifest"] is None
        assert "retest_from" not in plan
        provenance = plan["retest_from_manifest"]
        assert provenance["manifest"] == str(base_manifest)
        assert provenance["manifest_sha256"] == base_sha
        assert provenance["run_id"] == "base-leak2"
        assert provenance["status"] == "failed"
        assert provenance["exit_code"] == 1
        assert provenance["merged_report"] == "scan-base-leak2.json"
        assert provenance["merged_sha256"] == base_json_sha
        assert provenance["signature_present"] is True
        assert provenance["signature_required"] is True
        assert provenance["signature_verified"] is True
        assert provenance["signature_key_id"] == base_obj["signature"]["key_id"]
        assert set(provenance) == {
            "manifest", "manifest_sha256", "run_id", "status", "exit_code",
            "merged_report", "merged_sha256", "signature_present",
            "signature_required", "signature_verified", "signature_key_id",
        }
        retest = plan["retest"]
        assert retest["baseline_sha256"] == base_json_sha
        assert retest["verdicts"] == ["VULNERABLE", "ERROR"]
        assert retest["selected_tasks"] == 2
        assert retest["selected_keys"] == [
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0",
        ]
        assert plan["planned_requests"] == 2
        assert plan["selected_tasks"] == 2
        assert plan["shard_count"] == 1
        assert plan["shards"][0]["surface"] == "retest"
        assert plan["shards"][0]["retest"] is True

        # Actual selective retest from the verified manifest: only 2 tasks requested.
        retest_out = tmp_path / "retest-out"
        code = main(_retest_ci_args(
            cfg_path, retest_out, "retest-fixed",
            extra=[
                "--fail-on", "never",
                "--retest-from-manifest", str(base_manifest),
                "--require-retest-signature", "--manifest-signing-key-env", SIGN_ENV,
            ],
        ))
        stdout = capsys.readouterr().out
        assert code == 0, stdout
        assert len(requests) == 2
        assert set(requests) == {("llm01-1", "0"), ("llm01-2", "0")}
        assert f"[ci] retest manifest={base_manifest}" in stdout
        assert "run_id=base-leak2" in stdout
        assert "signature_verified=True" in stdout
        assert "resolved=2 remaining=0" in stdout

        cur_manifest = retest_out / "ci-retest-fixed-manifest.json"
        cur_raw = cur_manifest.read_text(encoding="utf-8")
        cur_obj = json.loads(cur_raw)
        assert cur_obj["status"] == "passed"
        assert cur_obj["exit_code"] == 0
        assert cur_obj["baseline"] is None
        assert cur_obj.get("baseline_manifest") is None
        assert "retest_from" not in cur_obj
        assert cur_obj["retest_from_manifest"] == str(base_manifest)
        stored = cur_obj["retest_manifest"]
        assert stored == provenance
        assert cur_obj["retest"]["partial"] is True
        assert cur_obj["retest"]["baseline_sha256"] == base_json_sha
        assert cur_obj["retest"]["resolved"] == 2
        assert cur_obj["retest"]["remaining"] == 0
        assert cur_obj["retest"]["selected_keys"] == [
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0",
        ]
        assert cur_obj["artifacts"]["diff"] is None
        assert cur_obj["shards"][0]["retest"] is True
        assert SIGN_KEY not in cur_raw
        assert not list(retest_out.glob("*retest-source*"))

        # Retest manifest verifies (with signature) and is rejected as a full baseline.
        report = verify_manifest(
            cur_manifest, require_status="passed",
            signing_key=SIGN_KEY, require_signature=True,
        )
        assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]
        assert report["manifest_errors"] == []
        with pytest.raises(CIBaselineError, match="选择性复测清单"):
            load_baseline_scan_from_manifest(
                cur_manifest, signing_key=SIGN_KEY, require_signature=True,
            )

        # bundle / verify-bundle round-trip also accepts the retest-manifest schema.
        bundle_path = retest_out / "retest-fixed-bundle.zip"
        assert main([
            "bundle", str(cur_manifest), "--output", str(bundle_path),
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


def test_ci_retest_from_manifest_failed_still_leaking_and_chained_partial_source(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak2"}
    monkeypatch.setenv(RETEST_KEY_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        assert main(_ci_args(
            cfg_path, base_out, "base-fail",
            extra=["--fail-on", "never"],
        )) == 0
        capsys.readouterr()
        base_manifest = base_out / "ci-base-fail-manifest.json"
        # Sign the base manifest in place for the source signature checks.
        base_obj = json.loads(base_manifest.read_text(encoding="utf-8"))
        base_obj["signature"] = sign_manifest(base_obj, SIGN_KEY)
        base_manifest.write_text(json.dumps(base_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        requests.clear()

        # First retest still leaks both tasks -> retest fails with exit code 1 and is signed.
        still_out = tmp_path / "still-out"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(base_manifest),
            "--require-retest-signature", "--retest-signing-key-env", RETEST_KEY_ENV,
            "--manifest-signing-key-env", "AISEC_TEST_040_NO_SUCH_KEY",
            "--run-id", "still-leaking", "--output-dir", str(still_out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "vulnerable",
        ])
        # Manifest signing env is absent -> config error, zero requests/output.
        captured = capsys.readouterr()
        assert code == 2
        assert "未设置或为空（manifest 签名密钥）" in captured.err
        assert requests == []
        assert not still_out.exists()

        # Now run with the proper manifest signing key env for the resulting manifest.
        monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(base_manifest),
            "--require-retest-signature", "--retest-signing-key-env", RETEST_KEY_ENV,
            "--manifest-signing-key-env", SIGN_ENV,
            "--run-id", "still-leaking", "--output-dir", str(still_out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "vulnerable",
        ])
        stdout = capsys.readouterr().out
        assert code == 1, stdout
        assert len(requests) == 2
        still_manifest = still_out / "ci-still-leaking-manifest.json"
        still_obj = json.loads(still_manifest.read_text(encoding="utf-8"))
        assert still_obj["status"] == "failed"
        assert still_obj["exit_code"] == 1
        assert still_obj["retest"]["remaining"] == 2
        assert still_obj["retest"]["remaining_vulnerable"] == 2
        assert still_obj["retest"]["resolved"] == 0
        assert still_obj["retest_manifest"]["status"] == "passed"
        assert verify_manifest(
            still_manifest, require_status="failed",
            signing_key=SIGN_KEY, require_signature=True,
        )["ok"] is True
        requests.clear()

        # Chain: use the partial retest manifest itself as the next retest source.
        state["mode"] = "fixed"
        chain_out = tmp_path / "chain-out"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(still_manifest),
            "--require-retest-signature", "--retest-signing-key-env", RETEST_KEY_ENV,
            "--manifest-signing-key-env", SIGN_ENV,
            "--run-id", "chain-fixed", "--output-dir", str(chain_out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "vulnerable",
        ])
        capsys.readouterr()
        assert code == 0
        assert len(requests) == 2
        assert set(requests) == {("llm01-1", "0"), ("llm01-2", "0")}
        chain_manifest = chain_out / "ci-chain-fixed-manifest.json"
        chain_obj = json.loads(chain_manifest.read_text(encoding="utf-8"))
        assert chain_obj["status"] == "passed"
        assert chain_obj["retest"]["resolved"] == 2
        assert chain_obj["retest"]["remaining"] == 0
        chain_prov = chain_obj["retest_manifest"]
        assert chain_prov["manifest"] == str(still_manifest)
        assert chain_prov["status"] == "failed"
        assert chain_prov["exit_code"] == 1
        assert chain_prov["signature_verified"] is True
        assert verify_manifest(
            chain_manifest, require_status="passed",
            signing_key=SIGN_KEY, require_signature=True,
        )["ok"] is True


def test_ci_retest_from_manifest_scoped_verdicts_and_errors_need_review(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak2"}
    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        # Synthetic signed manifest with one VULNERABLE and one BLOCKED task.
        manifest_path, scan_path = _synth_ci_manifest(
            tmp_path / "src", url, run_id="src-mixed", sign_key=SIGN_KEY,
            verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "BLOCKED")),
        )
        requests.clear()
        state["mode"] = "fixed"
        # --retest-verdicts selects only the requested subset (VULNERABLE only = 1 task).
        out = tmp_path / "vuln-only"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(manifest_path),
            "--retest-verdicts", "vulnerable", "--require-retest-signature",
            "--run-id", "vuln-only", "--output-dir", str(out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "never",
        ])
        captured = capsys.readouterr()
        # --require-retest-signature without any signing key env in this test -> early reject.
        assert code == 2
        assert "需要 --retest-signing-key-env 或 --manifest-signing-key-env" in captured.err
        assert requests == [] and not out.exists()

        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(manifest_path),
            "--retest-verdicts", "vulnerable", "--manifest-signing-key-env", SIGN_ENV,
            "--run-id", "vuln-only", "--output-dir", str(out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "never",
        ])
        captured = capsys.readouterr()
        # No signing key env in process -> manifest signing error; set it in a child env.
        assert code == 2
        assert "未设置或为空（manifest 签名密钥）" in captured.err
        assert requests == [] and not out.exists()
        import os
        os.environ[SIGN_ENV] = SIGN_KEY
        try:
            # Signing key present for current manifest, but source manifest was signed:
            # without require-retest-signature, unsigned check is not enforced but the
            # provenance still records the verified signature because key is reused.
            code = main([
                "ci", "--target", str(cfg_path), "--retest-from-manifest", str(manifest_path),
                "--retest-verdicts", "vulnerable", "--manifest-signing-key-env", SIGN_ENV,
                "--run-id", "vuln-only", "--output-dir", str(out),
                "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
                "--skip-preflight", "--fail-on", "never",
            ])
            capsys.readouterr()
            assert code == 0
            assert len(requests) == 1
            assert set(requests) == {("llm01-1", "0")}
            obj = json.loads((out / "ci-vuln-only-manifest.json").read_text(encoding="utf-8"))
            assert obj["retest"]["selected_tasks"] == 1
            assert obj["retest"]["selected_keys"] == ["chat.cracky:llm01-1#p0"]
            assert obj["retest"]["selected_verdicts"] == {
                "chat.cracky:llm01-1#p0": "VULNERABLE",
            }
            assert obj["retest_manifest"]["signature_required"] is False
            assert obj["retest_manifest"]["signature_verified"] is True
            assert verify_manifest(out / "ci-vuln-only-manifest.json")["ok"] is True
        finally:
            os.environ.pop(SIGN_ENV, None)

        # A source manifest with only BLOCKED tasks has nothing to retest -> exit 2.
        clean_manifest, _ = _synth_ci_manifest(
            tmp_path / "clean", url, run_id="clean-src",
            verdicts=(("llm01-1", "BLOCKED"),),
        )
        bad_out = tmp_path / "no-selection"
        code = main([
            "ci", "--target", str(cfg_path), "--retest-from-manifest", str(clean_manifest),
            "--run-id", "no-selection", "--output-dir", str(bad_out),
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "never",
        ])
        captured = capsys.readouterr()
        assert code == 2
        assert "没有 VULNERABLE, ERROR 记录，无需复测" in captured.err
        assert requests == [("llm01-1", "0")]
        assert not bad_out.exists()


def test_ci_retest_from_manifest_rejects_wrong_key_tamper_bad_status_and_conflicts(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak2"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        base_out = tmp_path / "base-out"
        assert main(_ci_args(
            cfg_path, base_out, "base", extra=["--fail-on", "never"],
        )) == 0
        capsys.readouterr()
        unsigned_manifest = base_out / "ci-base-manifest.json"
        unsigned_raw = unsigned_manifest.read_bytes()
        unsigned_obj = json.loads(unsigned_raw)
        requests.clear()

        def _try_reject(extra, out, needle: str, label: str, *, env: dict | None = None):
            if env:
                for key, value in env.items():
                    monkeypatch.setenv(key, value)
            code = main(_retest_ci_args(
                cfg_path, out, f"reject-{label}",
                extra=["--fail-on", "never", *extra],
            ))
            captured = capsys.readouterr()
            assert code == 2, (label, code, captured.out, captured.err)
            assert needle in captured.err, (label, captured.err)
            assert requests == []
            assert not out.exists(), label

        # require-signature against unsigned source; missing key env; wrong key.
        _try_reject(
            [
                "--retest-from-manifest", str(unsigned_manifest),
                "--require-retest-signature", "--manifest-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-unsigned", "缺少 HMAC 签名", "unsigned",
        )
        _try_reject(
            [
                "--retest-from-manifest", str(unsigned_manifest),
                "--require-retest-signature", "--retest-signing-key-env", RETEST_KEY_ENV,
            ],
            tmp_path / "rej-missing-key", "未设置或为空（复测源 manifest 验签密钥）", "missing-key",
        )
        signed_obj = json.loads(unsigned_raw)
        signed_obj["signature"] = sign_manifest(signed_obj, SIGN_KEY)
        signed_manifest = base_out / "ci-base-signed-manifest.json"
        signed_manifest.write_text(
            json.dumps(signed_obj, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        _try_reject(
            [
                "--retest-from-manifest", str(signed_manifest),
                "--require-retest-signature", "--retest-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-wrong-key", "签名校验失败", "wrong-key",
            env={SIGN_ENV: "different-secret"},
        )
        monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

        # Tampered merged artifact.
        tamper_dir = tmp_path / "tamper-artifacts"
        tamper_dir.mkdir()
        tamper_manifest = tamper_dir / unsigned_manifest.name
        tamper_manifest.write_bytes(unsigned_raw)
        tampered_scan = tamper_dir / f"scan-{unsigned_obj['run_id']}.json"
        tampered_scan.write_bytes((base_out / tampered_scan.name).read_bytes() + b" ")
        _try_reject(
            ["--retest-from-manifest", str(tamper_manifest)],
            tmp_path / "rej-artifact-tamper", "SHA-256 不匹配", "artifact-tamper",
        )

        # Manifest modified after signing.
        signed_tamper = base_out / "ci-base-signed-tampered.json"
        tampered_payload = dict(signed_obj)
        tampered_payload["tool_version"] = "9.9.9"
        signed_tamper.write_text(
            json.dumps(tampered_payload, ensure_ascii=False, indent=2), encoding="utf-8",
        )
        _try_reject(
            [
                "--retest-from-manifest", str(signed_tamper),
                "--require-retest-signature", "--retest-signing-key-env", SIGN_ENV,
            ],
            tmp_path / "rej-manifest-tamper", "签名校验失败", "manifest-tamper",
        )

        # Aborted failed/exit2, running, interrupted manifests are rejected.
        for status, exit_code, finished_at, needle, label in (
            ("failed", 2, "2026-12-30T00:00:01+08:00", "失败中止", "exit2"),
            ("running", None, None, "manifest 状态为 running", "running"),
            ("interrupted", 130, "2026-12-30T00:00:01+08:00", "已完成的全量或选择性复测运行", "interrupted"),
        ):
            payload = json.loads(unsigned_raw)
            payload.update({"status": status, "exit_code": exit_code, "finished_at": finished_at})
            path = base_out / f"ci-bad-{label}.json"
            path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            _try_reject(
                ["--retest-from-manifest", str(path)],
                tmp_path / f"rej-{label}", needle, label,
            )

        # Non-CI file (raw scan JSON) rejected.
        _try_reject(
            ["--retest-from-manifest", str(base_out / f"scan-{unsigned_obj['run_id']}.json")],
            tmp_path / "rej-scan", "复测源 CI manifest 校验失败", "not-ci",
        )

        # Summary mismatch and missing manifest.
        mismatch = base_out / "ci-base-summary-mismatch.json"
        mismatch_obj = json.loads(unsigned_raw)
        mismatch_obj["merged"]["summary"]["total"] = 99
        mismatch.write_text(json.dumps(mismatch_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        _try_reject(
            ["--retest-from-manifest", str(mismatch)],
            tmp_path / "rej-summary", "merged.summary.total", "summary",
        )
        _try_reject(
            ["--retest-from-manifest", str(tmp_path / "missing.json")],
            tmp_path / "rej-missing", "复测源 manifest 无法读取", "missing",
        )

        # Identity mismatch: URL differs from current target config -> exit 2 before output.
        other_cfg = _write_cfg(tmp_path / "other.json", "http://127.0.0.1:9/other")
        out = tmp_path / "rej-identity"
        code = main([
            "ci", "--target", str(other_cfg),
            "--retest-from-manifest", str(signed_manifest),
            "--output-dir", str(out), "--run-id", "bad-id", "--formats", "json",
            "--workers", "1", "--retries", "0", "--timeout", "15", "--skip-preflight",
            "--fail-on", "never",
        ])
        captured = capsys.readouterr()
        assert code == 2
        assert "复测基线不兼容" in captured.err and "target_url" in captured.err
        assert not out.exists()

        # CLI conflict / pairing errors, all before requests or output.
        manifest_str = str(signed_manifest)
        base = [
            "ci", "--target", str(cfg_path), "--labs", "llm01-1",
            "--output-dir", str(tmp_path / "must-not-exist"), "--run-id", "bad",
            "--formats", "json", "--workers", "1", "--retries", "0", "--timeout", "15",
            "--skip-preflight", "--fail-on", "never",
        ]

        def _bad_extra(extra, needle):
            code = main(base + extra)
            captured = capsys.readouterr()
            assert code == 2, captured
            assert needle in captured.err, captured.err
            assert not (tmp_path / "must-not-exist").exists()
            assert requests == []

        _bad_extra(
            ["--retest-from-manifest", manifest_str, "--retest-from", str(unsigned_manifest)],
            "--retest-from 不能与 --retest-from-manifest 同时使用",
        )
        _bad_extra(
            ["--retest-from-manifest", manifest_str, "--labs", "llm01-1"],
            "--retest-from-manifest 不能与以下参数同时使用：--labs",
        )
        _bad_extra(
            ["--retest-verdicts", "vulnerable"],
            "--retest-verdicts 需要同时指定 --retest-from 或 --retest-from-manifest",
        )
        _bad_extra(
            ["--require-retest-signature", "--retest-signing-key-env", SIGN_ENV],
            "--retest-signing-key-env / --require-retest-signature 需要同时指定 --retest-from-manifest",
        )
        _bad_extra(
            ["--retest-from-manifest", manifest_str, "--require-retest-signature"],
            "--require-retest-signature 需要 --retest-signing-key-env 或 --manifest-signing-key-env",
        )


def test_ci_retest_manifest_config_cli_validation_and_overrides(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_dir = tmp_path / "base"
    # Signed source manifest with VULNERABLE task, plus plain scan for --retest-from.
    manifest_path, scan_path = _synth_ci_manifest(
        base_dir, "http://127.0.0.1:9/chat", run_id="cfg-src", sign_key=SIGN_KEY,
    )
    cfg_path = _write_cfg(tmp_path / "target.json", "http://127.0.0.1:9/chat")

    cfg_dir = tmp_path / "cfgdir"
    cfg_dir.mkdir()
    ci_cfg = cfg_dir / "ci.yml"
    ci_cfg.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "output_dir: out\n"
        "formats: json\n"
        "skip_preflight: true\n"
        "workers: 1\n"
        "retries: 0\n"
        "timeout: 15\n"
        "fail_on: never\n"
        "retest_from_manifest: ../base/ci-base-manifest.json\n"
        "retest_require_signature: true\n"
        f"retest_signing_key_env: {SIGN_ENV}\n",
        encoding="utf-8",
    )
    loaded = load_ci_config(ci_cfg)
    values = loaded["values"]
    assert values["retest_from_manifest"] == str(manifest_path.resolve())
    assert values["retest_require_signature"] is True
    assert values["retest_signing_key_env"] == SIGN_ENV
    argv = ci_config_to_argv(loaded)
    assert "--retest-from-manifest" in argv and str(manifest_path.resolve()) in argv
    assert "--require-retest-signature" in argv
    assert "--retest-signing-key-env" in argv and SIGN_ENV in argv

    code = main(["ci", "--config", str(ci_cfg), "--dry-run"])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["retest_from_manifest"]["manifest"] == str(manifest_path.resolve())
    assert plan["retest_from_manifest"]["signature_required"] is True
    assert plan["retest_from_manifest"]["signature_verified"] is True
    assert plan["retest"]["selected_tasks"] == 1
    assert not (cfg_dir / "out").exists()

    # CLI --no-require-retest-signature disables config requirement.
    code = main([
        "ci", "--config", str(ci_cfg), "--dry-run", "--no-require-retest-signature",
    ])
    out = capsys.readouterr().out
    assert code == 0, out
    plan = json.loads(out)
    assert plan["retest_from_manifest"]["signature_required"] is False
    assert plan["retest_from_manifest"]["signature_verified"] is True

    # CLI --retest-from overrides config retest_from_manifest + its signature flags.
    overridden = apply_ci_config([
        "ci", "--config", str(ci_cfg), "--retest-from", str(scan_path),
    ])
    assert "--retest-from-manifest" not in overridden
    assert "--require-retest-signature" not in overridden
    assert "--retest-signing-key-env" not in overridden

    # Config retest_from overridden by CLI --retest-from-manifest.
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
        f"retest_from: {json.dumps(str(scan_path))}\n"
        "retest_verdicts: vulnerable\n",
        encoding="utf-8",
    )
    overridden = apply_ci_config([
        "ci", "--config", str(old_cfg), "--retest-from-manifest", str(manifest_path),
    ])
    assert "--retest-from " not in " ".join(overridden).replace("--retest-from-manifest", "")
    assert "--retest-from-manifest" in overridden
    # retest_verdicts is source-neutral and preserved.
    assert "--retest-verdicts" in overridden

    # CLI baseline source clears injected retest series; CLI retest clears baseline series.
    overridden = apply_ci_config([
        "ci", "--config", str(ci_cfg), "--baseline", str(scan_path),
    ])
    assert "--retest-from-manifest" not in overridden
    assert "--require-retest-signature" not in overridden
    assert "--retest-signing-key-env" not in overridden

    base_cfg = cfg_dir / "ci-base.yml"
    base_cfg.write_text(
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
        f"baseline_manifest: {json.dumps(str(manifest_path))}\n"
        "baseline_require_signature: true\n"
        f"baseline_signing_key_env: {SIGN_ENV}\n",
        encoding="utf-8",
    )
    overridden = apply_ci_config([
        "ci", "--config", str(base_cfg),
        "--retest-from-manifest", str(manifest_path),
    ])
    assert "--baseline-manifest" not in overridden
    assert "--require-baseline-signature" not in overridden
    assert "--baseline-signing-key-env" not in overridden
    assert "--labs" not in overridden
    assert "--retest-from-manifest" in overridden

    # Invalid config combinations fail closed at load time.
    invalid_cases = {
        "both-sources": (
            f"retest_from: {json.dumps(str(scan_path))}\n"
            f"retest_from_manifest: {json.dumps(str(manifest_path))}\n",
            "retest_from 与 retest_from_manifest 不能同时设置",
        ),
        "retest-manifest-baseline": (
            f"baseline: {json.dumps(str(scan_path))}\n"
            f"retest_from_manifest: {json.dumps(str(manifest_path))}\n",
            "retest_from_manifest 不能与 baseline 或 baseline_manifest 同时设置",
        ),
        "require-without-manifest": (
            "retest_require_signature: true\n",
            "retest_require_signature 需要同时设置 retest_from_manifest",
        ),
        "keyenv-without-manifest": (
            f"retest_signing_key_env: {SIGN_ENV}\n",
            "retest_signing_key_env 需要同时设置 retest_from_manifest",
        ),
        "bad-env-name": (
            f"retest_from_manifest: {json.dumps(str(manifest_path))}\n"
            "retest_signing_key_env: BAD-NAME!\n",
            "合法的环境变量名",
        ),
        "missing-file": (
            "retest_from_manifest: no-such-manifest.json\n",
            "retest_from_manifest 文件不存在",
        ),
    }
    base_text = (
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "labs: llm01-1\n"
    )
    for name, (snippet, needle) in invalid_cases.items():
        path = tmp_path / f"bad-{name}.yml"
        path.write_text(base_text + snippet, encoding="utf-8")
        with pytest.raises(CIConfigError, match=re.escape(needle)):
            load_ci_config(path)


def test_verify_manifest_retest_manifest_schema_matrix(tmp_path):
    url = "http://127.0.0.1:9/chat"
    # Build a real retest manifest shape using synthetic source artifacts.
    src_manifest, src_scan = _synth_ci_manifest(
        tmp_path / "src", url, run_id="src-full", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"),),
    )
    retest_manifest, retest_scan = _synth_ci_manifest(
        tmp_path / "retest", url, run_id="retest-run", status="passed", exit_code=0,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    manifest_obj = json.loads(retest_manifest.read_text(encoding="utf-8"))
    scan_raw = retest_scan.read_bytes()
    src_obj = json.loads(src_manifest.read_text(encoding="utf-8"))
    src_scan_raw = src_scan.read_bytes()
    manifest_obj["retest_from_manifest"] = str(src_manifest)
    manifest_obj["retest_manifest"] = {
        "manifest": str(src_manifest),
        "manifest_sha256": _sha(src_manifest.read_bytes()),
        "run_id": "src-full",
        "status": "passed",
        "exit_code": 0,
        "merged_report": "scan-src-full.json",
        "merged_sha256": _sha(src_scan_raw),
        "signature_present": True,
        "signature_required": True,
        "signature_verified": True,
        "signature_key_id": src_obj["signature"]["key_id"],
    }
    manifest_obj["retest"] = {
        "schema_version": "aisec-retest/1", "partial": True,
        "baseline_scan_id": "src-full", "baseline_sha256": _sha(src_scan_raw),
        "verdicts": ["VULNERABLE", "ERROR"], "selected_tasks": 1,
        "selected_keys": ["chat.cracky:llm01-1#p0"],
        "selected_verdicts": {"chat.cracky:llm01-1#p0": "VULNERABLE"},
        "resolved": 1, "remaining": 0, "remaining_vulnerable": 0,
        "remaining_error": 0, "skipped": 0,
        "resolved_keys": ["chat.cracky:llm01-1#p0"], "remaining_keys": [],
        "skipped_keys": [],
    }
    manifest_obj["merged"]["summary"] = {
        "total": 1, "vulnerable": 0, "blocked": 1, "error": 0, "skipped": 0,
        "repeat_count": 1, "stable_tasks": 1, "flaky_tasks": 0, "duration_sec": 0.5,
    }
    manifest_obj.pop("signature", None)
    base_path = retest_manifest.parent / "retest-valid.json"
    base_path.write_text(json.dumps(manifest_obj, ensure_ascii=False, indent=2), encoding="utf-8")
    report = verify_manifest(base_path, require_status="passed")
    assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]

    def _verify_mutated(mutator, label):
        payload = json.loads(json.dumps(manifest_obj))
        mutator(payload)
        path = retest_manifest.parent / f"mutated-{label}.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return verify_manifest(path)

    # Pairing / source exclusivity.
    report = _verify_mutated(lambda m: m.update({"retest_from": "old.json"}), "both-sources")
    assert report["ok"] is False
    assert any("不能同时设置" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.pop("retest_manifest"), "missing-provenance")
    assert report["ok"] is False
    assert any("retest_from_manifest 但缺少 retest_manifest" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.pop("retest_from_manifest"), "missing-source")
    assert report["ok"] is False
    assert any("retest_manifest 但缺少 retest_from_manifest" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.update({"retest_from_manifest": " "}), "blank-source")
    assert report["ok"] is False
    assert any("retest_from_manifest 必须是非空字符串" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.update({"retest_manifest": None}), "null-provenance")
    assert report["ok"] is False
    assert any("retest_manifest 必须是对象" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.pop("retest"), "missing-retest")
    assert report["ok"] is False
    assert any("retest_from_manifest 但缺少 retest 字段" in e for e in report["manifest_errors"])

    report = _verify_mutated(lambda m: m.update({"retest": None}), "passed-null-retest")
    assert report["ok"] is False
    assert any("status=passed 但 manifest.retest 为空" in e for e in report["manifest_errors"])

    # Provenance schema errors mirror baseline_manifest.
    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"module": "x"}), "extra-field",
    )
    assert report["ok"] is False
    assert any("manifest.retest_manifest 包含未知字段" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].pop("merged_sha256"), "missing-field",
    )
    assert report["ok"] is False
    assert any("manifest.retest_manifest 缺少字段" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"manifest_sha256": "abc"}), "sha",
    )
    assert report["ok"] is False
    assert any("retest_manifest.manifest_sha256" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"status": "failed", "exit_code": 0}), "status",
    )
    assert report["ok"] is False
    assert any("exit_code 必须为 1" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"merged_report": "../scan-x.json"}), "rel",
    )
    assert report["ok"] is False
    assert any("retest_manifest.merged_report" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"signature_verified": False}), "sig-false",
    )
    assert report["ok"] is False
    assert any("signature_verified" in e for e in report["manifest_errors"])

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({"signature_present": False}), "sig-present",
    )
    assert report["ok"] is False
    assert any(
        "retest_manifest" in e and ("signature_key_id" in e or "signature_required" in e)
        for e in report["manifest_errors"]
    )

    report = _verify_mutated(
        lambda m: m["retest_manifest"].update({
            "signature_present": False, "signature_required": False,
            "signature_verified": None, "signature_key_id": None,
        }), "unsigned-ok",
    )
    assert report["ok"] is True, report["manifest_errors"]

    # Retest manifests still may not carry diff baseline fields.
    def _with_baseline(m):
        m["baseline"] = "old-scan.json"
        m["artifacts"]["diff"] = {
            "path": str(tmp_path / "d.json"), "size": 2,
            "sha256": _sha(b"{}"), "relative_path": "d.json",
        }

    report = _verify_mutated(_with_baseline, "with-baseline")
    assert report["ok"] is False
    assert any("选择性复测 manifest 不应包含 baseline" in e for e in report["manifest_errors"])

    # Orphan retest_manifest without a source or retest metadata is rejected.
    report = _verify_mutated(
        lambda m: (
            m.pop("retest_from_manifest"), m.pop("retest"),
        ), "orphan-retest",
    )
    assert report["ok"] is False
    assert any("retest_manifest 但缺少 retest_from_manifest" in e for e in report["manifest_errors"])
    assert any("retest_manifest 但缺少 retest 字段" in e for e in report["manifest_errors"])


def test_load_retest_scan_from_manifest_direct_edge_cases(tmp_path):
    url = "http://127.0.0.1:9/chat"
    manifest_path, scan_path = _synth_ci_manifest(
        tmp_path / "src", url, run_id="direct-src", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "ERROR")),
    )
    report, provenance, raw = load_retest_scan_from_manifest(
        manifest_path, signing_key=SIGN_KEY, require_signature=True,
    )
    assert report.summary.total == 2
    assert raw == scan_path.read_bytes()
    assert _sha(raw) == provenance["merged_sha256"]
    assert provenance["run_id"] == "direct-src"
    assert provenance["signature_verified"] is True

    # Partial source manifests are accepted by the retest loader.
    partial_dir = tmp_path / "partial"
    partial_manifest, _ = _synth_ci_manifest(
        partial_dir, url, run_id="partial-src", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"),),
    )
    partial_obj = json.loads(partial_manifest.read_text(encoding="utf-8"))
    partial_obj["retest_from_manifest"] = str(manifest_path)
    partial_obj["retest_manifest"] = provenance
    partial_obj["retest"] = {
        "schema_version": "aisec-retest/1", "partial": True,
        "baseline_scan_id": "direct-src", "baseline_sha256": _sha(scan_path.read_bytes()),
        "verdicts": ["VULNERABLE"], "selected_tasks": 1,
        "selected_keys": ["chat.cracky:llm01-1#p0"],
        "selected_verdicts": {"chat.cracky:llm01-1#p0": "VULNERABLE"},
        "resolved": 0, "remaining": 1, "remaining_vulnerable": 1,
        "remaining_error": 0, "skipped": 0,
        "resolved_keys": [], "remaining_keys": ["chat.cracky:llm01-1#p0"],
        "skipped_keys": [],
    }
    partial_obj.pop("signature", None)
    partial_manifest.write_text(
        json.dumps(partial_obj, ensure_ascii=False, indent=2), encoding="utf-8",
    )
    assert verify_manifest(partial_manifest)["ok"] is True
    report2, prov2, _ = load_retest_scan_from_manifest(partial_manifest)
    assert report2.summary.total == 1
    assert prov2["run_id"] == "partial-src"
    # And the baseline loader still rejects it as partial.
    with pytest.raises(CIBaselineError, match="选择性复测清单"):
        load_baseline_scan_from_manifest(partial_manifest)

    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_obj.pop("signature", None)
    src_dir = manifest_path.parent
    # running / interrupted / exit2 rejected for retest loader too.
    for status, exit_code, finished_at, needle in (
        ("running", None, None, "manifest 状态为 running"),
        ("interrupted", 130, "2026-12-30T00:00:01+08:00", "已完成的全量或选择性复测运行"),
        ("failed", 2, "2026-12-30T00:00:01+08:00", "失败中止"),
    ):
        payload = json.loads(json.dumps(manifest_obj))
        payload.update({"status": status, "exit_code": exit_code, "finished_at": finished_at})
        path = src_dir / f"ci-{status}-src.json"
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        with pytest.raises(CIBaselineError, match=re.escape(needle)):
            load_retest_scan_from_manifest(path)

    with pytest.raises(CIBaselineError, match="未提供签名密钥"):
        load_retest_scan_from_manifest(manifest_path, require_signature=True)

    mismatch = json.loads(json.dumps(manifest_obj))
    mismatch["merged"]["summary"]["vulnerable"] = 0
    path = src_dir / "ci-summary-mismatch.json"
    path.write_text(json.dumps(mismatch, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(CIBaselineError, match="复测源 CI manifest 的 merged.summary.vulnerable"):
        load_retest_scan_from_manifest(path)

    bad_rel = json.loads(json.dumps(manifest_obj))
    bad_rel["artifacts"]["merged"][0]["relative_path"] = "../scan-direct-src.json"
    path = src_dir / "ci-bad-rel.json"
    path.write_text(json.dumps(bad_rel, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(CIBaselineError, match="复测源 CI manifest 校验失败"):
        load_retest_scan_from_manifest(path)


def test_suite_target_accepts_ci_retest_from_manifest_config(tmp_path, capsys, monkeypatch):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "leak2"}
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
            "output_dir: ../target-out\n"
            "formats: json,md\n"
            "skip_preflight: true\n"
            "workers: 1\n"
            "retries: 0\n"
            "timeout: 15\n"
            "fail_on: never\n"
            "retest_from_manifest: ../base-out/ci-base-suite-manifest.json\n"
            "retest_require_signature: true\n"
            f"retest_signing_key_env: {SIGN_ENV}\n",
            encoding="utf-8",
        )
        suite_cfg = tmp_path / "suite.json"
        suite_cfg.write_text(json.dumps({
            "version": 1,
            "targets": [{"id": "retest-target", "config": str(ci_cfg)}],
        }), encoding="utf-8")
        suite_out = tmp_path / "suite-out"
        code = main([
            "suite", "--config", str(suite_cfg), "--output-dir", str(suite_out),
            "--run-id", "suite-retest",
        ])
        captured = capsys.readouterr()
        assert code == 0, captured.out + captured.err
        # Suite ran only the selected VULNERABLE tasks, not the full lab set.
        assert len(requests) == 2
        assert set(requests) == {("llm01-1", "0"), ("llm01-2", "0")}
        suite_manifest = suite_out / "suite-retest" / "suite-retest-manifest.json"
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
        assert target_obj["status"] == "passed"
        assert target_obj["retest_from_manifest"].endswith("ci-base-suite-manifest.json")
        assert target_obj["retest_manifest"]["signature_required"] is True
        assert target_obj["retest_manifest"]["signature_verified"] is True
        assert target_obj["retest"]["resolved"] == 2
        assert target_obj["retest"]["selected_tasks"] == 2
        target_verified = verify_manifest(target_manifest, require_status="passed")
        assert target_verified["ok"] is True