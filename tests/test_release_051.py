import hashlib
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
from aisec_eval.verification import normalize_expected_manifest_key_id, sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_051_SIGN_KEY"
SIGN_KEY = "unit-051-ci-manifest-pin-secret"
OTHER_KEY = "unit-051-other-ci-manifest-pin-secret"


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


def _rewrite_manifest(base_dir, source_path, mutate, *, sign_key=SIGN_KEY, filename="ci-mutated.json"):
    manifest = json.loads(source_path.read_text(encoding="utf-8"))
    mutate(manifest)
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    target = base_dir / filename
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def _responder(key, body, state):
    lab, pid = key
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


def test_ci_baseline_manifest_pin_library_and_provenance_schema(tmp_path):
    base_dir = tmp_path / "base"
    manifest_path, _scan_path = _synth_ci_manifest(
        base_dir, "http://127.0.0.1:9/chat", run_id="pin-base", sign_key=SIGN_KEY,
    )
    manifest_raw = manifest_path.read_bytes()
    manifest_sha = _sha(manifest_raw)
    manifest_obj = json.loads(manifest_raw)
    key_id = manifest_obj["signature"]["key_id"]

    _report_obj, default_provenance = load_baseline_scan_from_manifest(
        manifest_path, signing_key=SIGN_KEY,
    )
    assert "manifest_pinning" not in default_provenance
    assert default_provenance["signature_required"] is False
    assert default_provenance["signature_verified"] is True

    _report_obj, sha_provenance = load_baseline_scan_from_manifest(
        manifest_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=f"  sha256:{manifest_sha.upper()} ",
    )
    assert sha_provenance["signature_required"] is False
    assert sha_provenance["signature_verified"] is True
    assert sha_provenance["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": None,
        "sha256_matches": True,
        "key_id_matches": None,
    }

    _report_obj, key_provenance = load_baseline_scan_from_manifest(
        manifest_path,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=key_id.upper(),
    )
    assert key_provenance["signature_required"] is True
    assert key_provenance["signature_verified"] is True
    assert key_provenance["manifest_pinning"] == {
        "expected_manifest_sha256": None,
        "expected_manifest_key_id": key_id,
        "sha256_matches": None,
        "key_id_matches": True,
    }

    _report_obj, both_provenance = load_baseline_scan_from_manifest(
        manifest_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=manifest_sha,
        expected_manifest_key_id=key_id,
    )
    assert both_provenance["signature_required"] is True
    assert both_provenance["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }

    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256="0" * 64,
        )
    message = str(excinfo.value)
    assert "基线 CI manifest 校验失败" in message
    assert "清单固定校验失败：manifest SHA-256 与期望值不一致" in message

    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_key_id="0" * 16,
        )
    message = str(excinfo.value)
    assert "基线 CI manifest 校验失败" in message
    assert "清单固定校验失败：manifest 签名 key_id 与期望值不一致" in message

    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256="not-a-sha",
        )
    assert "expected_manifest_sha256 无效：SHA-256 必须是 64 位十六进制字符串" in str(excinfo.value)

    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_key_id="not-a-key-id",
        )
    assert "expected_manifest_key_id 无效：manifest 签名 key_id 必须是 16 位十六进制字符串" in str(excinfo.value)

    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(manifest_path, expected_manifest_key_id=key_id)
    message = str(excinfo.value)
    assert "基线 CI manifest 校验失败" in message
    assert "含签名，但未提供签名密钥" in message

    unsigned_path, _ = _synth_ci_manifest(
        tmp_path / "unsigned", "http://127.0.0.1:9/chat",
        run_id="unsigned-base", sign_key=None, filename="ci-unsigned.json",
    )
    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            unsigned_path,
            signing_key=SIGN_KEY,
            expected_manifest_key_id=key_id,
        )
    message = str(excinfo.value)
    assert "基线 CI manifest 校验失败" in message
    assert "--expected-manifest-key-id 需要有效签名" in message

    # Another individually valid manifest signed by the same key is rejected
    # when the caller pins the original file digest, while a key_id-only pin
    # intentionally identifies the signing key rather than a single file.
    replay_path, _ = _synth_ci_manifest(
        base_dir, "http://127.0.0.1:9/chat", run_id="pin-base-replay",
        sign_key=SIGN_KEY, filename="ci-replay.json",
    )
    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            replay_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256=manifest_sha,
            expected_manifest_key_id=key_id,
        )
    assert "manifest SHA-256 与期望值不一致" in str(excinfo.value)
    _report_obj, replay_key_provenance = load_baseline_scan_from_manifest(
        replay_path,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=key_id,
    )
    assert replay_key_provenance["manifest_pinning"]["key_id_matches"] is True

    # Outer CI manifest provenance carrying manifest_pinning must remain
    # verifiable, and tampered pin metadata must be rejected.
    outer_ok = tmp_path / "outer-ok"
    outer_manifest, _ = _synth_ci_manifest(
        outer_ok, "http://127.0.0.1:9/chat", run_id="outer-ok",
        sign_key=SIGN_KEY, filename="ci-outer.json",
    )
    ok_path = _rewrite_manifest(
        outer_ok, outer_manifest,
        lambda doc: doc.update({"baseline_manifest": both_provenance}),
        filename="ci-outer-pinned.json",
    )
    assert ok_path.is_file()

    bad_cases = [
        (
            lambda pin: pin.update({"sha256_matches": False}),
            "固定 SHA-256 时 sha256_matches 必须为 true",
        ),
        (
            lambda pin: pin.update({"key_id_matches": False}),
            "固定 key_id 时 key_id_matches 必须为 true",
        ),
        (
            lambda pin: pin.update({
                "expected_manifest_sha256": None,
                "expected_manifest_key_id": None,
                "sha256_matches": None,
                "key_id_matches": None,
            }),
            "至少需要固定 expected_manifest_sha256 或 expected_manifest_key_id",
        ),
        (
            lambda pin: pin.update({"unexpected": True}),
            "manifest_pinning 包含未知字段：unexpected",
        ),
        (
            lambda pin: pin.update({"expected_manifest_key_id": "xyz"}),
            "expected_manifest_key_id 必须是 16 位小写十六进制字符串",
        ),
        (
            lambda pin: pin.update({"expected_manifest_sha256": "xyz"}),
            "expected_manifest_sha256 必须是 64 位小写十六进制字符串",
        ),
    ]
    for index, (mutate, expected_error) in enumerate(bad_cases):
        def _mutate(doc, mutate=mutate):
            pin = dict(doc["baseline_manifest"]["manifest_pinning"])
            mutate(pin)
            doc["baseline_manifest"] = dict(doc["baseline_manifest"])
            doc["baseline_manifest"]["manifest_pinning"] = pin

        bad_path = _rewrite_manifest(
            outer_ok, ok_path, _mutate, filename=f"ci-outer-bad-{index}.json",
        )
        bad_report = verify_manifest(bad_path, signing_key=SIGN_KEY, require_signature=True)
        assert bad_report["ok"] is False
        assert any(expected_error in err for err in bad_report["manifest_errors"]), bad_report

    key_pinned_without_required = _rewrite_manifest(
        outer_ok, outer_manifest,
        lambda doc: doc.update({
            "baseline_manifest": {
                **key_provenance,
                "signature_required": False,
            }
        }),
        filename="ci-outer-key-not-required.json",
    )
    report = verify_manifest(
        key_pinned_without_required, signing_key=SIGN_KEY, require_signature=True,
    )
    assert report["ok"] is False
    assert any(
        "固定 key_id 时 signature_required 必须为 true" in err
        for err in report["manifest_errors"]
    )

    non_object_pin = _rewrite_manifest(
        outer_ok, outer_manifest,
        lambda doc: doc.update({
            "baseline_manifest": {**sha_provenance, "manifest_pinning": "bad"}
        }),
        filename="ci-outer-pin-not-object.json",
    )
    report = verify_manifest(non_object_pin, signing_key=SIGN_KEY, require_signature=True)
    assert report["ok"] is False
    assert any(
        "manifest_pinning 必须是对象或 null" in err for err in report["manifest_errors"]
    )


def test_ci_retest_manifest_pin_library(tmp_path):
    manifest_path, _scan_path = _synth_ci_manifest(
        tmp_path / "retest-src", "http://127.0.0.1:9/chat",
        run_id="pin-retest-src", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "BLOCKED")),
        filename="ci-retest-src.json",
    )
    manifest_sha = _sha(manifest_path.read_bytes())
    manifest_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    key_id = manifest_obj["signature"]["key_id"]

    _report_obj, provenance, merged_raw = load_retest_scan_from_manifest(
        manifest_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=manifest_sha,
        expected_manifest_key_id=key_id,
    )
    assert _sha(merged_raw) == provenance["merged_sha256"]
    assert provenance["signature_required"] is True
    assert provenance["signature_verified"] is True
    assert provenance["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }

    _report_obj, sha_provenance, _merged_raw = load_retest_scan_from_manifest(
        manifest_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=manifest_sha,
    )
    assert sha_provenance["signature_required"] is False
    assert sha_provenance["manifest_pinning"]["expected_manifest_key_id"] is None
    assert sha_provenance["manifest_pinning"]["key_id_matches"] is None

    with pytest.raises(CIBaselineError) as excinfo:
        load_retest_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256="1" * 64,
        )
    message = str(excinfo.value)
    assert "复测源 CI manifest 校验失败" in message
    assert "清单固定校验失败：manifest SHA-256 与期望值不一致" in message

    with pytest.raises(CIBaselineError) as excinfo:
        load_retest_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_key_id="1" * 16,
        )
    message = str(excinfo.value)
    assert "复测源 CI manifest 校验失败" in message
    assert "清单固定校验失败：manifest 签名 key_id 与期望值不一致" in message

    with pytest.raises(CIBaselineError) as excinfo:
        load_retest_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256="bad",
        )
    assert "复测源 CI manifest 的 expected_manifest_sha256 无效" in str(excinfo.value)

    with pytest.raises(CIBaselineError) as excinfo:
        load_retest_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_key_id="bad",
        )
    assert "复测源 CI manifest 的 expected_manifest_key_id 无效" in str(excinfo.value)


def test_ci_cli_baseline_manifest_pin_dry_run_and_failures(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    manifest_path, _scan_path = _synth_ci_manifest(
        tmp_path / "base", "http://127.0.0.1:9/chat",
        run_id="cli-pin-base", sign_key=SIGN_KEY,
    )
    manifest_raw = manifest_path.read_bytes()
    manifest_sha = _sha(manifest_raw)
    key_id = json.loads(manifest_raw)["signature"]["key_id"]
    cfg_path = _write_cfg(tmp_path / "target.json", "http://127.0.0.1:9/chat")
    out = tmp_path / "dry-out"

    def args(*extra):
        return _ci_args(cfg_path, out, "dry-pin", extra=["--fail-on", "never", "--dry-run", *extra])

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-sha256", f"sha256:{manifest_sha.upper()}",
        "--expected-baseline-manifest-key-id", key_id.upper(),
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert not out.exists()
    provenance = plan["baseline_manifest"]
    assert provenance["signature_required"] is True
    assert provenance["signature_verified"] is True
    assert provenance["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }

    # SHA-only pin does not implicitly require a signature.
    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-sha256", manifest_sha,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_manifest"]["signature_required"] is False
    assert plan["baseline_manifest"]["manifest_pinning"]["expected_manifest_key_id"] is None

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-sha256", "0" * 64,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "基线 CI manifest 校验失败" in captured.err
    assert "清单固定校验失败：manifest SHA-256 与期望值不一致" in captured.err
    assert not out.exists()

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-key-id", "0" * 16,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "清单固定校验失败：manifest 签名 key_id 与期望值不一致" in captured.err
    assert not out.exists()

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-key-id", key_id,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert (
        "--expected-baseline-manifest-key-id 需要 --baseline-signing-key-env 或 "
        "--manifest-signing-key-env 指定密钥环境变量"
    ) in captured.err

    code = main(args("--expected-baseline-manifest-sha256", manifest_sha))
    captured = capsys.readouterr()
    assert code == 2
    assert (
        "--expected-baseline-manifest-sha256 / --expected-baseline-manifest-key-id "
        "需要同时指定 --baseline-manifest"
    ) in captured.err

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-sha256", "abc",
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "--expected-baseline-manifest-sha256 无效：SHA-256 必须是 64 位十六进制字符串" in captured.err

    code = main(args(
        "--baseline-manifest", str(manifest_path),
        "--expected-baseline-manifest-key-id", "xyz",
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "--expected-baseline-manifest-key-id 无效：manifest 签名 key_id 必须是 16 位十六进制字符串" in captured.err

    unsigned_path, _ = _synth_ci_manifest(
        tmp_path / "unsigned", "http://127.0.0.1:9/chat",
        run_id="cli-unsigned", sign_key=None, filename="ci-unsigned.json",
    )
    code = main(args(
        "--baseline-manifest", str(unsigned_path),
        "--expected-baseline-manifest-key-id", key_id,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "基线 CI manifest 校验失败" in captured.err
    assert "--expected-manifest-key-id 需要有效签名" in captured.err


def test_ci_cli_retest_manifest_pin_dry_run_and_failures(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    manifest_path, _scan_path = _synth_ci_manifest(
        tmp_path / "base", "http://127.0.0.1:9/chat",
        run_id="cli-retest-pin", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "BLOCKED")),
        filename="ci-retest-base.json",
    )
    manifest_raw = manifest_path.read_bytes()
    manifest_sha = _sha(manifest_raw)
    key_id = json.loads(manifest_raw)["signature"]["key_id"]
    cfg_path = _write_cfg(tmp_path / "target.json", "http://127.0.0.1:9/chat")
    out = tmp_path / "dry-retest-out"

    def args(*extra):
        return _retest_ci_args(
            cfg_path, out, "dry-retest-pin",
            extra=["--fail-on", "never", "--dry-run", *extra],
        )

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-sha256", manifest_sha,
        "--expected-retest-manifest-key-id", key_id,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert not out.exists()
    provenance = plan["retest_from_manifest"]
    assert provenance["signature_required"] is True
    assert provenance["signature_verified"] is True
    assert provenance["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }
    assert plan["retest"]["selected_tasks"] == 1

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-sha256", "2" * 64,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "复测源 CI manifest 校验失败" in captured.err
    assert "清单固定校验失败：manifest SHA-256 与期望值不一致" in captured.err
    assert not out.exists()

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-key-id", "2" * 16,
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "清单固定校验失败：manifest 签名 key_id 与期望值不一致" in captured.err

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-key-id", key_id,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert (
        "--expected-retest-manifest-key-id 需要 --retest-signing-key-env 或 "
        "--manifest-signing-key-env 指定密钥环境变量"
    ) in captured.err

    code = main(args("--expected-retest-manifest-sha256", manifest_sha))
    captured = capsys.readouterr()
    assert code == 2
    assert (
        "--expected-retest-manifest-sha256 / --expected-retest-manifest-key-id "
        "需要同时指定 --retest-from-manifest"
    ) in captured.err

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-sha256", "xyz",
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "--expected-retest-manifest-sha256 无效：SHA-256 必须是 64 位十六进制字符串" in captured.err

    code = main(args(
        "--retest-from-manifest", str(manifest_path),
        "--expected-retest-manifest-key-id", "xyz",
        "--manifest-signing-key-env", SIGN_ENV,
    ))
    captured = capsys.readouterr()
    assert code == 2
    assert "--expected-retest-manifest-key-id 无效：manifest 签名 key_id 必须是 16 位十六进制字符串" in captured.err


def test_ci_manifest_pin_config_cli_overrides_and_validation(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_dir = tmp_path / "base"
    manifest_path, scan_path = _synth_ci_manifest(
        base_dir, "http://127.0.0.1:9/chat",
        run_id="cfg-pin-base", sign_key=SIGN_KEY,
    )
    manifest_raw = manifest_path.read_bytes()
    manifest_sha = _sha(manifest_raw)
    key_id = json.loads(manifest_raw)["signature"]["key_id"]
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
        "baseline_manifest: ../base/ci-base-manifest.json\n"
        f"baseline_manifest_sha256: sha256:{manifest_sha.upper()}\n"
        f"baseline_manifest_key_id: {key_id.upper()}\n"
        f"baseline_signing_key_env: {SIGN_ENV}\n",
        encoding="utf-8",
    )
    loaded = load_ci_config(ci_cfg)
    values = loaded["values"]
    assert values["baseline_manifest"] == str(manifest_path.resolve())
    assert values["baseline_manifest_sha256"] == manifest_sha
    assert values["baseline_manifest_key_id"] == key_id
    argv = ci_config_to_argv(loaded)
    assert "--expected-baseline-manifest-sha256" in argv and manifest_sha in argv
    assert "--expected-baseline-manifest-key-id" in argv and key_id in argv

    code = main(["ci", "--config", str(ci_cfg), "--dry-run"])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_manifest"]["signature_required"] is True
    assert plan["baseline_manifest"]["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }
    assert not (cfg_dir / "out").exists()

    # Explicit CLI pin overrides a wrong config pin because config argv is
    # injected before user CLI args.
    cfg_wrong = cfg_dir / "ci-wrong.yml"
    cfg_wrong.write_text(
        ci_cfg.read_text(encoding="utf-8").replace(
            manifest_sha, "0" * 64,
        ),
        encoding="utf-8",
    )
    code = main([
        "ci", "--config", str(cfg_wrong), "--dry-run",
        "--expected-baseline-manifest-sha256", manifest_sha,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_manifest"]["manifest_pinning"]["expected_manifest_sha256"] == manifest_sha

    # Switching to --baseline strips config baseline manifest pin flags.
    overridden = apply_ci_config([
        "ci", "--config", str(ci_cfg), "--baseline", str(scan_path),
    ])
    assert "--baseline-manifest" not in overridden
    assert "--expected-baseline-manifest-sha256" not in overridden
    assert "--expected-baseline-manifest-key-id" not in overridden
    assert "--baseline-signing-key-env" not in overridden
    assert "--baseline" in overridden

    # Switching to --retest-from-manifest strips the config baseline series
    # including its pin flags.
    other_manifest, _ = _synth_ci_manifest(
        tmp_path / "other", "http://127.0.0.1:9/chat",
        run_id="other-base", sign_key=SIGN_KEY, filename="ci-other.json",
    )
    overridden = apply_ci_config([
        "ci", "--config", str(ci_cfg), "--retest-from-manifest", str(other_manifest),
    ])
    assert "--baseline-manifest" not in overridden
    assert "--expected-baseline-manifest-sha256" not in overridden
    assert "--expected-baseline-manifest-key-id" not in overridden
    assert "--retest-from-manifest" in overridden

    # Config validation: pin formats and source dependencies are fail-closed.
    def _cfg_error(name: str, lines: str) -> CIConfigError:
        path = cfg_dir / f"{name}.yml"
        path.write_text(
            "version: 1\n"
            f"target: {json.dumps(str(cfg_path))}\n"
            f"{lines}",
            encoding="utf-8",
        )
        with pytest.raises(CIConfigError) as excinfo:
            load_ci_config(path)
        return excinfo.value

    err = _cfg_error("bad-sha", "baseline_manifest: ../base/ci-base-manifest.json\n"
                     "baseline_manifest_sha256: abc\n")
    assert "baseline_manifest_sha256 无效：SHA-256 必须是 64 位十六进制字符串" in str(err)
    err = _cfg_error("bad-key", "baseline_manifest: ../base/ci-base-manifest.json\n"
                     "baseline_manifest_key_id: xyz\n")
    assert "baseline_manifest_key_id 无效：manifest 签名 key_id 必须是 16 位十六进制字符串" in str(err)
    err = _cfg_error("sha-no-manifest", f"baseline_manifest_sha256: {manifest_sha}\n")
    assert "baseline_manifest_sha256 需要同时设置 baseline_manifest" in str(err)
    err = _cfg_error("key-no-manifest", f"baseline_manifest_key_id: {key_id}\n")
    assert "baseline_manifest_key_id 需要同时设置 baseline_manifest" in str(err)
    err = _cfg_error("retest-sha-no-manifest", f"retest_manifest_sha256: {manifest_sha}\n")
    assert "retest_manifest_sha256 需要同时设置 retest_from_manifest" in str(err)
    err = _cfg_error("retest-key-no-manifest", f"retest_manifest_key_id: {key_id}\n")
    assert "retest_manifest_key_id 需要同时设置 retest_from_manifest" in str(err)

    # Config key_id pin with signing key env but no explicit require flag
    # still implies signature verification; missing env key is rejected.
    cfg_retest = cfg_dir / "ci-retest-pin.yml"
    cfg_retest.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(cfg_path))}\n"
        "formats: json\n"
        "skip_preflight: true\n"
        "workers: 1\n"
        "retries: 0\n"
        "timeout: 15\n"
        "fail_on: never\n"
        "retest_from_manifest: ../base/ci-base-manifest.json\n"
        f"retest_manifest_sha256: {manifest_sha}\n"
        f"retest_manifest_key_id: {key_id}\n"
        f"retest_signing_key_env: {SIGN_ENV}\n",
        encoding="utf-8",
    )
    loaded_retest = load_ci_config(cfg_retest)
    argv = ci_config_to_argv(loaded_retest)
    assert "--expected-retest-manifest-sha256" in argv
    assert "--expected-retest-manifest-key-id" in argv
    overridden = apply_ci_config([
        "ci", "--config", str(cfg_retest), "--retest-from", str(scan_path),
    ])
    assert "--retest-from-manifest" not in overridden
    assert "--expected-retest-manifest-sha256" not in overridden
    assert "--expected-retest-manifest-key-id" not in overridden
    assert "--retest-from" in overridden
    code = main(["ci", "--config", str(cfg_retest), "--dry-run"])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["retest_from_manifest"]["signature_required"] is True
    assert plan["retest_from_manifest"]["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }


def test_ci_manifest_pin_full_run_records_provenance_and_verifies(
    tmp_path, capsys, monkeypatch
):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "fixed"}
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    with _http_server(_make_handler(requests, lock, state, _responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = _write_cfg(tmp_path / "target.json", url)
        manifest_path, _scan_path = _synth_ci_manifest(
            tmp_path / "base", url, run_id="full-pin-base", sign_key=SIGN_KEY,
            verdicts=(("llm01-1", "VULNERABLE"), ("llm01-2", "BLOCKED")),
            filename="ci-full-base.json",
        )
        manifest_raw = manifest_path.read_bytes()
        manifest_sha = _sha(manifest_raw)
        key_id = json.loads(manifest_raw)["signature"]["key_id"]

        base_out = tmp_path / "out-baseline-pin"
        code = main([
            "ci", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2",
            "--run-id", "cur-baseline-pin", "--output-dir", str(base_out),
            "--formats", "json", "--workers", "1", "--retries", "0",
            "--timeout", "15", "--skip-preflight", "--fail-on", "never",
            "--baseline-manifest", str(manifest_path),
            "--expected-baseline-manifest-sha256", manifest_sha,
            "--expected-baseline-manifest-key-id", key_id,
            "--manifest-signing-key-env", SIGN_ENV,
        ])
        captured = capsys.readouterr()
        assert code == 0, captured.err + captured.out
        assert len(requests) > 0
        assert f"[ci] baseline manifest={manifest_path}" in captured.out
        assert f"pin=sha256,key_id={key_id}" in captured.out
        out_manifest = base_out / "ci-cur-baseline-pin-manifest.json"
        out_obj = json.loads(out_manifest.read_text(encoding="utf-8"))
        assert out_obj["baseline_manifest"]["manifest_pinning"] == {
            "expected_manifest_sha256": manifest_sha,
            "expected_manifest_key_id": key_id,
            "sha256_matches": True,
            "key_id_matches": True,
        }
        assert out_obj["baseline_manifest"]["signature_required"] is True
        report = verify_manifest(
            out_manifest, require_status="passed",
            signing_key=SIGN_KEY, require_signature=True,
        )
        assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]

        requests.clear()
        retest_out = tmp_path / "out-retest-pin"
        code = main([
            "ci", "--target", str(cfg_path),
            "--run-id", "cur-retest-pin", "--output-dir", str(retest_out),
            "--formats", "json", "--workers", "1", "--retries", "0",
            "--timeout", "15", "--skip-preflight", "--fail-on", "never",
            "--retest-from-manifest", str(manifest_path),
            "--expected-retest-manifest-sha256", manifest_sha,
            "--expected-retest-manifest-key-id", key_id,
            "--manifest-signing-key-env", SIGN_ENV,
        ])
        captured = capsys.readouterr()
        assert code == 0, captured.err + captured.out
        assert len(requests) == 1
        assert f"[ci] retest manifest={manifest_path}" in captured.out
        assert f"pin=sha256,key_id={key_id}" in captured.out
        retest_manifest = retest_out / "ci-cur-retest-pin-manifest.json"
        retest_obj = json.loads(retest_manifest.read_text(encoding="utf-8"))
        assert retest_obj["retest_manifest"]["manifest_pinning"] == {
            "expected_manifest_sha256": manifest_sha,
            "expected_manifest_key_id": key_id,
            "sha256_matches": True,
            "key_id_matches": True,
        }
        assert retest_obj["retest_manifest"]["signature_required"] is True
        report = verify_manifest(
            retest_manifest, require_status="passed",
            signing_key=SIGN_KEY, require_signature=True,
        )
        assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]


def test_ci_manifest_pin_helpers_keep_other_key_rejected(tmp_path):
    manifest_path, _ = _synth_ci_manifest(
        tmp_path / "base", "http://127.0.0.1:9/chat",
        run_id="other-key-base", sign_key=OTHER_KEY,
    )
    manifest_sha = _sha(manifest_path.read_bytes())
    other_key_id = json.loads(manifest_path.read_text(encoding="utf-8"))["signature"]["key_id"]
    assert normalize_expected_manifest_key_id(other_key_id.upper()) == other_key_id
    with pytest.raises(CIBaselineError) as excinfo:
        load_baseline_scan_from_manifest(
            manifest_path,
            signing_key=SIGN_KEY,
            expected_manifest_sha256=manifest_sha,
            expected_manifest_key_id=other_key_id,
        )
    message = str(excinfo.value)
    assert "基线 CI manifest 校验失败" in message
    assert "manifest 签名校验失败" in message
    assert "清单固定校验失败：manifest 签名 key_id 与期望值不一致" not in message