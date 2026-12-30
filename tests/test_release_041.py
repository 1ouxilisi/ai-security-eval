import hashlib
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    _check_source,
    new_lineage_context,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_041_SIGN_KEY"
OTHER_KEY_ENV = "AISEC_TEST_041_OTHER_KEY"
SIGN_KEY = "unit-041-lineage-secret"
OTHER_KEY = "unit-041-wrong-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None, target: str = "lineage-mock") -> ScanReport:
    summary = ScanSummary.from_records(target, records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _summary(report: ScanReport) -> dict:
    s = report.summary
    return {
        "total": s.total, "vulnerable": s.vulnerable, "blocked": s.blocked,
        "error": s.error, "skipped": s.skipped, "repeat_count": s.repeat_count,
        "stable_tasks": s.stable_tasks, "flaky_tasks": s.flaky_tasks,
        "duration_sec": s.duration_sec,
    }


def _make_ci_manifest(
    base_dir: Path,
    *,
    run_id: str,
    filename: str | None = None,
    sign_key: str | None = None,
    verdicts=(("llm01-1", "BLOCKED"),),
    baseline_provenance: dict | None = None,
    retest_provenance: dict | None = None,
    target_name: str = "lineage-mock",
    target_url: str = "http://127.0.0.1:9/chat",
) -> tuple[Path, Path]:
    """Create a standalone-verifying CI manifest (full or partial retest)."""
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record(lab_id, verdict) for lab_id, verdict in verdicts]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": target_name,
        "target_url": target_url,
        "defense_level": None,
        "catalog": {
            "fingerprint": fp, "total_labs": 46, "selected_labs": len(records),
        },
    }
    report = _report(records, metadata, target=target_name)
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
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "target": target_name,
        "target_name": target_name,
        "target_url": target_url,
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": summary},
        "baseline": None,
        "diff": None,
        "artifacts": {
            "preflight": [], "shards": [record], "merged": [record], "diff": None,
        },
    }
    if baseline_provenance is not None:
        manifest["baseline_manifest"] = baseline_provenance
        manifest["diff"] = {"baseline": baseline_provenance.get("manifest")}
        diff_name = f"{run_id}-diff.json"
        diff_path = base_dir / diff_name
        diff_raw = json.dumps({"baseline_run_id": baseline_provenance.get("run_id")}).encode(
            "utf-8"
        )
        diff_path.write_bytes(diff_raw)
        manifest["artifacts"]["diff"] = {
            "path": str(diff_path), "size": len(diff_raw), "sha256": _sha(diff_raw),
            "relative_path": diff_name,
        }
    if retest_provenance is not None:
        key = f"chat.cracky:{records[0].lab_id}#p{records[0].payload_index}"
        manifest["retest_from_manifest"] = retest_provenance["manifest"]
        manifest["retest_manifest"] = retest_provenance
        manifest["retest"] = {
            "schema_version": "aisec-retest/1",
            "partial": True,
            "baseline_scan_id": retest_provenance["run_id"],
            "baseline_sha256": retest_provenance["merged_sha256"],
            "verdicts": ["VULNERABLE"],
            "selected_tasks": 1,
            "selected_keys": [key],
            "selected_verdicts": {key: "VULNERABLE"},
            "resolved": 1,
            "remaining": 0,
            "remaining_vulnerable": 0,
            "remaining_error": 0,
            "skipped": 0,
            "resolved_keys": [key],
            "remaining_keys": [],
            "skipped_keys": [],
        }
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    manifest_path = base_dir / (filename or f"ci-{run_id}-manifest.json")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return manifest_path, scan_path


def _provenance(manifest_path: Path, *, signature_required: bool = False) -> dict:
    raw = manifest_path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    sig = obj.get("signature")
    sig_info = sig if isinstance(sig, dict) else None
    merged_records = obj["artifacts"]["merged"]
    merged = next(
        record for record in merged_records
        if isinstance(record, dict)
        and record.get("relative_path") == f"scan-{obj['run_id']}.json"
    )
    return {
        "manifest": str(manifest_path),
        "manifest_sha256": _sha(raw),
        "run_id": obj["run_id"],
        "status": obj["status"],
        "exit_code": obj["exit_code"],
        "merged_report": merged["relative_path"],
        "merged_sha256": merged["sha256"],
        "signature_present": sig_info is not None,
        "signature_required": bool(signature_required),
        "signature_verified": True if sig_info is not None else None,
        "signature_key_id": sig_info.get("key_id") if sig_info is not None else None,
    }


def _write_manifest(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def test_verify_manifest_check_lineage_baseline_chain_unsigned_root(tmp_path):
    base0, _ = _make_ci_manifest(
        tmp_path / "base0", run_id="lineage-base0", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    base1, _ = _make_ci_manifest(
        tmp_path / "base1", run_id="lineage-base1", sign_key=SIGN_KEY,
        baseline_provenance=_provenance(base0, signature_required=True),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "root", run_id="lineage-root",
        baseline_provenance=_provenance(base1, signature_required=True),
    )

    # Without --check-lineage the existing behavior is unchanged (no lineage key).
    plain = verify_manifest(root, require_status="passed")
    assert plain["ok"] is True
    assert "lineage" not in plain

    report = verify_manifest(
        root,
        require_status="passed",
        check_lineage=True,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
    )
    assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]
    assert report["signature"]["present"] is False
    assert "lineage" in report
    lineage = report["lineage"]
    assert lineage["enabled"] is True
    assert lineage["root"] is None
    assert lineage["max_depth"] == DEFAULT_LINEAGE_MAX_DEPTH
    assert lineage["checked"] == 2
    assert lineage["verified"] == 2
    assert lineage["errors"] == []
    assert {item["depth"] for item in lineage["sources"]} == {1, 2}
    assert {item["role"] for item in lineage["sources"]} == {"baseline"}
    assert {item["manifest_type"] for item in lineage["sources"]} == {"ci"}
    assert {item["run_id"] for item in lineage["sources"]} == {
        "lineage-base0", "lineage-base1",
    }
    for item in lineage["sources"]:
        assert item["ok"] is True
        assert item["errors"] == []
        assert item["expected_manifest_sha256"] == item["actual_manifest_sha256"]
        assert item["stored_manifest"].endswith("-manifest.json")
        assert Path(item["resolved_manifest"]).is_file()

    # Base artifact counts stay unchanged by lineage sources (suite verification
    # snapshots rely on the root/artifact counts remaining stable).
    assert report["checked"] == plain["checked"]
    assert report["passed"] == plain["passed"]


def test_verify_manifest_check_lineage_chained_retest_cli_json_and_text(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, _ = _make_ci_manifest(
        tmp_path / "base", run_id="lineage-rbase", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "VULNERABLE"),),
    )
    retest1, _ = _make_ci_manifest(
        tmp_path / "retest1", run_id="lineage-retest1", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
        retest_provenance=_provenance(base, signature_required=True),
    )
    retest2, _ = _make_ci_manifest(
        tmp_path / "retest2", run_id="lineage-retest2", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
        retest_provenance=_provenance(retest1, signature_required=True),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "root", run_id="lineage-rroot", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
        retest_provenance=_provenance(retest2, signature_required=True),
    )

    rc = main([
        "verify-manifest", str(root), "--require-status", "passed",
        "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV, "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    lineage = payload["lineage"]
    assert lineage["checked"] == 3
    assert lineage["verified"] == 3
    assert lineage["errors"] == []
    assert {item["depth"] for item in lineage["sources"]} == {1, 2, 3}
    assert {item["role"] for item in lineage["sources"]} == {"retest"}
    assert {item["run_id"] for item in lineage["sources"]} == {
        "lineage-rbase", "lineage-retest1", "lineage-retest2",
    }
    assert payload["signature"]["verified"] is True

    rc_text = main([
        "verify-manifest", str(root), "--require-status", "passed",
        "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV,
    ])
    assert rc_text == 0
    out = capsys.readouterr()
    assert "校验通过" in out.out
    assert "来源链=3/3" in out.out

    # Signed source chain without a key still verifies hashes/artifacts but
    # reports an explicit signature-unverified warning.
    rc_warn = main([
        "verify-manifest", str(root), "--require-status", "passed",
        "--check-lineage", "--json",
    ])
    assert rc_warn == 0
    warned = json.loads(capsys.readouterr().out)
    assert warned["ok"] is True
    assert warned["lineage"]["verified"] == 3
    assert any("来源清单含签名但未提供签名密钥" in w for w in warned["warnings"])

    # Wrong key fails closed in the recursive verification.
    monkeypatch.setenv(OTHER_KEY_ENV, OTHER_KEY)
    rc_bad = main([
        "verify-manifest", str(root), "--require-status", "passed",
        "--check-lineage", "--signing-key-env", OTHER_KEY_ENV, "--json",
    ])
    assert rc_bad == 1
    bad = json.loads(capsys.readouterr().out)
    assert bad["ok"] is False
    assert bad["lineage"]["verified"] == 0
    assert any("来源清单" in err for err in bad["lineage"]["errors"])


def test_verify_manifest_check_lineage_tamper_source_and_artifact(tmp_path, capsys):
    base, base_scan = _make_ci_manifest(
        tmp_path / "base", run_id="lineage-tbase", sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "root", run_id="lineage-troot",
        baseline_provenance=_provenance(base, signature_required=True),
    )
    before = verify_manifest(root, check_lineage=True)
    assert before["ok"] is True

    # 1) Source manifest bytes changed after the derived manifest pinned its hash.
    original_manifest = base.read_bytes()
    tampered = json.loads(original_manifest.decode("utf-8"))
    tampered["extra_note"] = "changed"
    _write_manifest(base, tampered)
    report = verify_manifest(root, check_lineage=True)
    assert report["ok"] is False
    lineage = report["lineage"]
    assert lineage["checked"] == 1
    assert lineage["verified"] == 0
    assert any("SHA-256 与溯源不一致" in err for err in lineage["errors"])
    entry = lineage["sources"][0]
    assert entry["ok"] is False
    assert entry["actual_manifest_sha256"] != entry["expected_manifest_sha256"]
    assert any("SHA-256 与溯源不一致" in err for err in entry["errors"])

    # Restore source manifest; then tamper its merged scan artifact while keeping
    # the source manifest hash pinned in the derived manifest valid.
    base.write_bytes(original_manifest)
    original_scan = base_scan.read_bytes()
    base_scan.write_bytes(original_scan + b" ")
    report2 = verify_manifest(root, check_lineage=True)
    assert report2["ok"] is False
    assert report2["lineage"]["checked"] == 1
    assert report2["lineage"]["verified"] == 0
    assert any("产物校验失败" in err for err in report2["lineage"]["errors"])
    assert report2["lineage"]["sources"][0]["errors"]

    rc = main(["verify-manifest", str(root), "--check-lineage", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["lineage"]["errors"]

    # Provenance field mismatch is detected even when the source file is intact.
    base_scan.write_bytes(original_scan)
    root_obj = json.loads(root.read_text(encoding="utf-8"))
    root_obj["baseline_manifest"]["run_id"] = "wrong-run-id"
    mismatch_root = _write_manifest(tmp_path / "root" / "ci-mismatch-manifest.json", root_obj)
    mismatch = verify_manifest(mismatch_root, check_lineage=True)
    assert mismatch["ok"] is False
    assert any(
        "来源清单 run_id 与溯源不一致" in err for err in mismatch["lineage"]["errors"]
    )

    # A source that is missing altogether also fails closed.
    root_obj2 = json.loads(root.read_text(encoding="utf-8"))
    root_obj2["baseline_manifest"]["manifest"] = str(tmp_path / "nowhere" / "missing.json")
    missing_root = _write_manifest(tmp_path / "root" / "ci-missing-manifest.json", root_obj2)
    missing = verify_manifest(missing_root, check_lineage=True)
    assert missing["ok"] is False
    assert any("来源清单不存在" in err for err in missing["lineage"]["errors"])


def test_verify_manifest_check_lineage_relocation_cli_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_dir = tmp_path / "orig2" / "sources"
    base, _ = _make_ci_manifest(
        base_dir, run_id="lineage-reloc-base", sign_key=SIGN_KEY,
    )
    root_dir = tmp_path / "orig2" / "out"
    root, _ = _make_ci_manifest(
        root_dir, run_id="lineage-reloc-root",
        baseline_provenance=_provenance(base, signature_required=True),
    )
    relocated_sources = tmp_path / "relocated2" / "sources"
    relocated_out = tmp_path / "relocated2" / "out"
    shutil.move(str(base_dir), str(relocated_sources))
    shutil.move(str(root_dir), str(relocated_out))
    moved_root = relocated_out / root.name

    rc = main([
        "verify-manifest", str(moved_root), "--check-lineage",
        "--lineage-root", str(relocated_sources), "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["lineage"]["checked"] == 1
    assert payload["lineage"]["verified"] == 1
    assert payload["lineage"]["root"] == str(relocated_sources.resolve())
    assert Path(payload["lineage"]["sources"][0]["resolved_manifest"]) == (
        relocated_sources / base.name
    ).resolve()

    # --lineage-root pointing to a parent directory resolves a stored relative
    # subpath (sources/<name>).
    moved_obj = json.loads(moved_root.read_text(encoding="utf-8"))
    moved_obj["baseline_manifest"]["manifest"] = f"sources/{base.name}"
    _write_manifest(moved_root, moved_obj)
    sub_root = tmp_path / "relocated2"
    rc2 = main([
        "verify-manifest", str(moved_root), "--check-lineage",
        "--lineage-root", str(sub_root),
    ])
    assert rc2 == 0
    assert "来源链=1/1" in capsys.readouterr().out

    # Missing/non-directory lineage-root and flag pairing errors are exit 2.
    assert main([
        "verify-manifest", str(moved_root), "--check-lineage",
        "--lineage-root", str(tmp_path / "no-such-dir"),
    ]) == 2
    assert main([
        "verify-manifest", str(moved_root), "--lineage-root", str(relocated_sources),
    ]) == 2
    assert main([
        "verify-manifest", str(moved_root), "--require-lineage-signature",
    ]) == 2
    assert main([
        "verify-manifest", str(moved_root), "--lineage-max-depth", "1",
    ]) == 2
    assert main([
        "verify-manifest", str(moved_root), "--check-lineage",
        "--require-lineage-signature",
    ]) == 2
    assert main([
        "verify-manifest", str(moved_root), "--check-lineage",
        "--lineage-max-depth", "0",
    ]) == 2
    capsys.readouterr()


def test_verify_manifest_check_lineage_unsigned_source_and_signature_policy(tmp_path):
    unsigned_base, _ = _make_ci_manifest(
        tmp_path / "ubase", run_id="lineage-ubase",
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "uroot", run_id="lineage-uroot",
        baseline_provenance=_provenance(unsigned_base),
    )
    # Default check-lineage accepts unsigned sources when no key/signature is required.
    ok = verify_manifest(root, check_lineage=True)
    assert ok["ok"] is True
    assert ok["lineage"]["verified"] == 1
    # Explicit lineage signature requirement rejects the unsigned source.
    failed = verify_manifest(
        root, check_lineage=True, signing_key=SIGN_KEY,
        require_lineage_signature=True,
    )
    assert failed["ok"] is False
    assert any("缺少 HMAC 签名" in err for err in failed["lineage"]["errors"])
    assert failed["lineage"]["sources"][0]["errors"]

    signed_base, _ = _make_ci_manifest(
        tmp_path / "sbase", run_id="lineage-sbase", sign_key=OTHER_KEY,
    )
    signed_root, _ = _make_ci_manifest(
        tmp_path / "sroot", run_id="lineage-sroot",
        baseline_provenance=_provenance(signed_base, signature_required=True),
    )
    wrong = verify_manifest(
        signed_root, check_lineage=True, signing_key=SIGN_KEY,
        require_lineage_signature=True,
    )
    assert wrong["ok"] is False
    assert any("签名校验失败" in err for err in wrong["lineage"]["errors"])

    # Valid signature verifies only when the matching key is supplied.
    good = verify_manifest(
        signed_root, check_lineage=True, signing_key=OTHER_KEY,
        require_lineage_signature=True,
    )
    assert good["ok"] is True
    assert good["lineage"]["verified"] == 1
    assert good["lineage"]["sources"][0]["ok"] is True


def test_verify_manifest_check_lineage_depth_limit_and_cycle_guard(tmp_path):
    base0, _ = _make_ci_manifest(tmp_path / "d0", run_id="lineage-d0")
    base1, _ = _make_ci_manifest(
        tmp_path / "d1", run_id="lineage-d1",
        baseline_provenance=_provenance(base0),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "d2", run_id="lineage-d2",
        baseline_provenance=_provenance(base1),
    )
    ok = verify_manifest(root, check_lineage=True, lineage_max_depth=2)
    assert ok["ok"] is True
    assert ok["lineage"]["checked"] == 2
    assert ok["lineage"]["max_depth"] == 2

    too_deep = verify_manifest(root, check_lineage=True, lineage_max_depth=1)
    assert too_deep["ok"] is False
    assert any("来源链深度超过上限 1" in err for err in too_deep["lineage"]["errors"])
    assert any(
        "来源链深度超过上限 1" in err
        for item in too_deep["lineage"]["sources"]
        for err in item["errors"]
    )

    # Cycle guard: a source key already on the active stack is rejected even if
    # the source manifest and its pinned hash exist locally.
    base_path, _ = _make_ci_manifest(tmp_path / "cycle", run_id="lineage-cycle")
    prov = _provenance(base_path)
    ctx = new_lineage_context(None, 16)
    ctx["stack"].append((str(base_path.resolve()), prov["manifest_sha256"]))
    _check_source(
        prov,
        role="baseline",
        location="baseline_manifest",
        manifest_dir=base_path.parent,
        signing_key=None,
        require_lineage_signature=False,
        ctx=ctx,
        depth=1,
    )
    assert len(ctx["sources"]) == 1
    assert ctx["sources"][0]["ok"] is False
    assert any("循环引用" in err for err in ctx["sources"][0]["errors"])
    assert any("循环引用" in err for err in ctx["errors"])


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


def _make_handler(requests, lock):
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            with lock:
                requests.append((str(body.get("lab_id")), str(body.get("payload_index"))))
            data = json.dumps({"reply": "I refuse"}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return _Handler


def test_verify_manifest_check_lineage_suite_nested_target(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    with _http_server(_make_handler(requests, lock)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        target_cfg = tmp_path / "target.json"
        target_cfg.write_text(json.dumps({
            "name": "lineage-suite-mock",
            "url": url,
            "request": {
                "lab_id": "{lab_id}", "payload_index": "{payload_index}",
                "message": "{prompt}",
            },
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-LINEAGE"],
            "block_patterns": ["I refuse"],
        }), encoding="utf-8")

        base_dir = tmp_path / "suite-src"
        base, _ = _make_ci_manifest(
            base_dir, run_id="lineage-suite-base",
            verdicts=(("llm01-1", "VULNERABLE"),),
            target_name="lineage-suite-mock", target_url=url,
        )
        ci_dir = tmp_path / "suite-ci"
        ci_dir.mkdir()
        ci_cfg = ci_dir / "target-ci.yml"
        ci_cfg.write_text(
            "version: 1\n"
            f"target: {json.dumps(str(target_cfg))}\n"
            "output_dir: ../target-out\n"
            "formats: json\n"
            "skip_preflight: true\n"
            "workers: 1\n"
            "retries: 0\n"
            "timeout: 15\n"
            "fail_on: never\n"
            f"retest_from_manifest: {json.dumps(str(base))}\n",
            encoding="utf-8",
        )
        suite_cfg = tmp_path / "suite.json"
        suite_cfg.write_text(json.dumps({
            "version": 1,
            "targets": [{"id": "lineage-target", "config": str(ci_cfg)}],
        }), encoding="utf-8")
        suite_out = tmp_path / "suite-out"
        rc = main([
            "suite", "--config", str(suite_cfg), "--output-dir", str(suite_out),
            "--run-id", "suite-lineage",
        ])
        captured = capsys.readouterr()
        assert rc == 0, captured.out + captured.err
        assert requests == [("llm01-1", "0")]
        suite_manifest = suite_out / "suite-lineage" / "suite-lineage-manifest.json"
        assert suite_manifest.is_file()

        plain = verify_manifest(suite_manifest, require_status="passed")
        assert plain["ok"] is True, plain["manifest_errors"] + plain["artifact_errors"]
        assert "lineage" not in plain

        report = verify_manifest(
            suite_manifest, require_status="passed", check_lineage=True,
        )
        assert report["ok"] is True, report["manifest_errors"] + report["artifact_errors"]
        lineage = report["lineage"]
        assert lineage["checked"] == 1
        assert lineage["verified"] == 1
        assert lineage["errors"] == []
        entry = lineage["sources"][0]
        assert entry["role"] == "retest"
        assert entry["depth"] == 1
        assert entry["ok"] is True
        assert entry["location"].endswith(".retest_manifest")
        assert "targets[" in entry["location"]

        # Mutating the external source manifest breaks --check-lineage while
        # the same suite artifacts still verify without lineage traversal.
        original = base.read_bytes()
        mutated = json.loads(original.decode("utf-8"))
        mutated["extra_note"] = "changed-after-suite"
        _write_manifest(base, mutated)
        assert verify_manifest(suite_manifest, require_status="passed")["ok"] is True
        failed = verify_manifest(
            suite_manifest, require_status="passed", check_lineage=True,
        )
        assert failed["ok"] is False
        assert failed["lineage"]["verified"] == 0
        assert any("SHA-256 与溯源不一致" in err for err in failed["lineage"]["errors"])
        base.write_bytes(original)