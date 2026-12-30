import hashlib
import json
import shutil
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import BundleError, create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_043_SIGN_KEY"
OTHER_KEY_ENV = "AISEC_TEST_043_OTHER_KEY"
SIGN_KEY = "unit-043-bundle-lineage-secret"
OTHER_KEY = "unit-043-wrong-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None, target: str = "lineage-bundle-mock") -> ScanReport:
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
    target_name: str = "lineage-bundle-mock",
    target_url: str = "http://127.0.0.1:9/chat",
) -> tuple[Path, Path]:
    """Create a standalone-verifying CI manifest, optionally with a baseline."""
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
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": _summary(report)},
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


def _simple_chain(tmp_path: Path, label: str = "s"):
    base, base_scan = _make_ci_manifest(
        tmp_path / f"{label}-base", run_id=f"{label}-base",
        sign_key=SIGN_KEY, verdicts=(("llm01-1", "BLOCKED"),),
    )
    root, _ = _make_ci_manifest(
        tmp_path / f"{label}-root", run_id=f"{label}-root",
        baseline_provenance=_provenance(base, signature_required=True),
    )
    return base, base_scan, root


def test_bundle_check_lineage_success_and_default_unchanged(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, _, root = _simple_chain(tmp_path)

    plain_bundle = tmp_path / "plain.zip"
    gated_bundle = tmp_path / "gated.zip"
    plain_report = create_bundle(root, plain_bundle)
    assert plain_report["ok"] is True
    assert "lineage" not in plain_report
    assert "lineage" not in plain_report["manifest_report"]

    gated_report = create_bundle(
        root, gated_bundle,
        signing_key=SIGN_KEY, check_lineage=True, require_lineage_signature=True,
    )
    assert gated_report["ok"] is True
    assert gated_report["lineage"]["checked"] == 1
    assert gated_report["lineage"]["verified"] == 1
    assert gated_report["lineage"]["errors"] == []
    assert gated_report["lineage"]["sources"][0]["role"] == "baseline"
    assert gated_report["lineage"]["sources"][0]["manifest_type"] == "ci"
    assert plain_bundle.read_bytes() == gated_bundle.read_bytes()

    plain_verify = verify_bundle(gated_bundle, require_status="passed")
    assert plain_verify["ok"] is True
    assert "lineage" not in plain_verify
    assert "lineage" not in plain_verify["manifest"]

    gated_verify = verify_bundle(
        gated_bundle, require_status="passed",
        signing_key=SIGN_KEY, check_lineage=True, require_lineage_signature=True,
    )
    assert gated_verify["ok"] is True
    assert gated_verify["lineage"]["checked"] == 1
    assert gated_verify["lineage"]["verified"] == 1
    assert gated_verify["lineage"]["errors"] == []
    assert gated_verify["manifest"]["lineage"] == gated_verify["lineage"]
    assert gated_verify["checked"] == gated_verify["passed"] == 3

    # CLI JSON/text output for both commands.
    cli_bundle = tmp_path / "cli-gated.zip"
    rc = main([
        "bundle", str(root), "--output", str(cli_bundle),
        "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV, "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["lineage"]["checked"] == 1
    assert payload["lineage"]["verified"] == 1
    assert cli_bundle.read_bytes() == gated_bundle.read_bytes()

    rc = main([
        "verify-bundle", str(cli_bundle), "--require-status", "passed",
        "--signing-key-env", SIGN_ENV, "--check-lineage",
        "--require-lineage-signature", "--json",
    ])
    assert rc == 0
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["ok"] is True
    assert verify_payload["lineage"]["checked"] == 1
    assert verify_payload["lineage"]["verified"] == 1

    rc = main([
        "bundle", str(root), "--output", str(tmp_path / "text-gated.zip"),
        "--check-lineage", "--signing-key-env", SIGN_ENV,
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "bundle 已生成" in out and "来源链=1/1" in out

    rc = main([
        "verify-bundle", str(cli_bundle), "--require-status", "passed",
        "--check-lineage", "--signing-key-env", SIGN_ENV,
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "bundle 校验通过" in out and "来源链=1/1" in out

    # A manifest without provenance still passes lineage with checked=0.
    no_source, _ = _make_ci_manifest(tmp_path / "nosource", run_id="lineage-nosource")
    no_source_bundle = tmp_path / "nosource.zip"
    no_source_report = create_bundle(no_source, no_source_bundle, check_lineage=True)
    assert no_source_report["ok"] is True
    assert no_source_report["lineage"]["checked"] == 0
    assert no_source_report["lineage"]["verified"] == 0
    no_source_verify = verify_bundle(no_source_bundle, check_lineage=True)
    assert no_source_verify["ok"] is True
    assert no_source_verify["lineage"]["checked"] == 0


def test_bundle_check_lineage_failure_no_output_and_keeps_existing(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, base_scan, root = _simple_chain(tmp_path, "fail")
    existing = tmp_path / "existing.zip"
    assert create_bundle(root, existing)["ok"] is True
    before_bytes = existing.read_bytes()

    # Tamper the source artifact: bundle creation must fail before touching output.
    original_scan = base_scan.read_bytes()
    base_scan.write_bytes(original_scan + b" ")
    failed = create_bundle(
        root, existing,
        signing_key=SIGN_KEY, check_lineage=True, require_lineage_signature=True,
    )
    assert failed["ok"] is False
    assert failed["bundle"] is None
    assert failed["entry_count"] == 0
    assert failed["bundle_errors"] == []
    assert failed["lineage"]["checked"] == 1
    assert failed["lineage"]["verified"] == 0
    assert failed["lineage"]["errors"]
    assert any("产物校验失败" in err for err in failed["lineage"]["errors"])
    assert failed["manifest_report"]["lineage"] == failed["lineage"]
    assert existing.read_bytes() == before_bytes

    new_output = tmp_path / "must-not-exist.zip"
    rc = main([
        "bundle", str(root), "--output", str(new_output),
        "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV, "--json",
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["lineage"]["errors"]
    assert not new_output.exists()
    rc = main([
        "bundle", str(root), "--output", str(new_output),
        "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV,
    ])
    assert rc == 1
    err = capsys.readouterr().err
    assert "bundle 创建失败" in err and "- [lineage]" in err
    assert "产物校验失败" in err

    # Restore artifact, then tamper source manifest bytes: same fail-closed result.
    base_scan.write_bytes(original_scan)
    base_obj = json.loads(base.read_text(encoding="utf-8"))
    base_obj["extra_note"] = "changed"
    _write_manifest(base, base_obj)
    failed_manifest = create_bundle(root, new_output, check_lineage=True)
    assert failed_manifest["ok"] is False
    assert failed_manifest["lineage"]["checked"] == 1
    assert failed_manifest["lineage"]["verified"] == 0
    assert any("SHA-256 与溯源不一致" in err for err in failed_manifest["lineage"]["errors"])
    assert not new_output.exists()


def test_verify_bundle_check_lineage_relocation_and_signature_matrix(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_dir = tmp_path / "orig" / "src"
    root_dir = tmp_path / "orig" / "out"
    base, _ = _make_ci_manifest(
        base_dir, run_id="reloc-base", sign_key=SIGN_KEY,
    )
    root, _ = _make_ci_manifest(
        root_dir, run_id="reloc-root",
        baseline_provenance=_provenance(base, signature_required=True),
    )
    bundle = tmp_path / "reloc.zip"
    assert create_bundle(root, bundle)["ok"] is True

    # Relocate source away from the absolute path stored in provenance.
    relocated_src = tmp_path / "relocated" / "src"
    shutil.move(str(base_dir), str(relocated_src))
    moved_base = relocated_src / base.name

    missing = verify_bundle(bundle, check_lineage=True, require_lineage_signature=True,
                            signing_key=SIGN_KEY)
    assert missing["ok"] is False
    assert missing["lineage"]["checked"] == 1
    assert missing["lineage"]["verified"] == 0
    assert any("来源清单不存在" in err for err in missing["lineage"]["errors"])

    relocated = verify_bundle(
        bundle, check_lineage=True, require_lineage_signature=True,
        signing_key=SIGN_KEY, lineage_root=relocated_src,
    )
    assert relocated["ok"] is True
    assert relocated["lineage"]["verified"] == 1
    assert relocated["lineage"]["root"] == str(relocated_src.resolve())
    assert Path(relocated["lineage"]["sources"][0]["resolved_manifest"]) == moved_base.resolve()

    rc = main([
        "verify-bundle", str(bundle), "--check-lineage",
        "--lineage-root", str(relocated_src), "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["lineage"]["checked"] == 1

    # Failure JSON and text output include lineage errors.
    rc = main([
        "verify-bundle", str(bundle), "--check-lineage",
        "--require-lineage-signature", "--signing-key-env", SIGN_ENV, "--json",
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["lineage"]["errors"]
    rc = main([
        "verify-bundle", str(bundle), "--check-lineage",
        "--require-lineage-signature", "--signing-key-env", SIGN_ENV,
    ])
    assert rc == 1
    err = capsys.readouterr().err
    assert "bundle 校验失败" in err and "- [lineage]" in err
    assert "来源清单不存在" in err

    # Requiring source signatures without a key fails; wrong key fails; right key passes.
    unsigned_base_dir = tmp_path / "unsigned" / "src"
    unsigned_base, _ = _make_ci_manifest(unsigned_base_dir, run_id="unsigned-base")
    unsigned_root, _ = _make_ci_manifest(
        tmp_path / "unsigned" / "out", run_id="unsigned-root",
        baseline_provenance=_provenance(unsigned_base),
    )
    unsigned_bundle = tmp_path / "unsigned.zip"
    assert create_bundle(unsigned_root, unsigned_bundle)["ok"] is True
    unsigned_ok = verify_bundle(unsigned_bundle, check_lineage=True)
    assert unsigned_ok["ok"] is True
    assert unsigned_ok["lineage"]["verified"] == 1
    unsigned_rejected = verify_bundle(
        unsigned_bundle, check_lineage=True,
        signing_key=SIGN_KEY, require_lineage_signature=True,
    )
    assert unsigned_rejected["ok"] is False
    assert any("缺少 HMAC 签名" in err for err in unsigned_rejected["lineage"]["errors"])

    wrong = verify_bundle(
        bundle, check_lineage=True, require_lineage_signature=True,
        signing_key=OTHER_KEY, lineage_root=relocated_src,
    )
    assert wrong["ok"] is False
    assert any("签名校验失败" in err for err in wrong["lineage"]["errors"])

    # Tamper relocated source manifest: fail closed.
    moved_base.write_bytes(moved_base.read_bytes() + b" ")
    tampered = verify_bundle(
        bundle, check_lineage=True, lineage_root=relocated_src,
    )
    assert tampered["ok"] is False
    assert tampered["lineage"]["verified"] == 0
    assert any("SHA-256 与溯源不一致" in err for err in tampered["lineage"]["errors"])


def test_bundle_check_lineage_depth_and_suite_chain(tmp_path):
    base0, _ = _make_ci_manifest(tmp_path / "d0", run_id="depth-base0")
    base1, _ = _make_ci_manifest(
        tmp_path / "d1", run_id="depth-base1",
        baseline_provenance=_provenance(base0),
    )
    root, _ = _make_ci_manifest(
        tmp_path / "d2", run_id="depth-root",
        baseline_provenance=_provenance(base1),
    )
    depth_bundle = tmp_path / "depth.zip"
    created = create_bundle(root, depth_bundle, check_lineage=True)
    assert created["ok"] is True
    assert created["lineage"]["checked"] == 2
    assert created["lineage"]["verified"] == 2

    ok = verify_bundle(depth_bundle, check_lineage=True, lineage_max_depth=2)
    assert ok["ok"] is True
    assert ok["lineage"]["checked"] == 2
    assert ok["lineage"]["max_depth"] == 2

    too_deep = verify_bundle(depth_bundle, check_lineage=True, lineage_max_depth=1)
    assert too_deep["ok"] is False
    assert any("来源链深度超过上限 1" in err for err in too_deep["lineage"]["errors"])
    too_deep_created = create_bundle(
        root, tmp_path / "too-deep.zip", check_lineage=True, lineage_max_depth=1,
    )
    assert too_deep_created["ok"] is False
    assert any("来源链深度超过上限 1" in err for err in too_deep_created["lineage"]["errors"])
    assert not (tmp_path / "too-deep.zip").exists()


def test_bundle_lineage_option_validation_and_help(tmp_path, capsys):
    base, _, root = _simple_chain(tmp_path, "opt")
    bundle = tmp_path / "opt.zip"
    assert create_bundle(root, bundle)["ok"] is True

    # Library-level validation for create_bundle (BundleError).
    with pytest.raises(BundleError, match="lineage_root 需要同时启用 check_lineage"):
        create_bundle(root, tmp_path / "x.zip", lineage_root=tmp_path)
    with pytest.raises(BundleError, match="require_lineage_signature 需要同时启用 check_lineage"):
        create_bundle(root, tmp_path / "x.zip", require_lineage_signature=True)
    with pytest.raises(BundleError, match="lineage_max_depth 必须在 1..32 之间"):
        create_bundle(root, tmp_path / "x.zip", check_lineage=True, lineage_max_depth=0)
    with pytest.raises(BundleError, match="lineage_max_depth 必须在 1..32 之间"):
        create_bundle(root, tmp_path / "x.zip", check_lineage=True, lineage_max_depth=33)
    with pytest.raises(BundleError, match="lineage_root 不是目录"):
        create_bundle(root, tmp_path / "x.zip", check_lineage=True,
                      lineage_root=tmp_path / "no-such-dir")
    assert not (tmp_path / "x.zip").exists()

    # Library-level validation for verify_bundle (ValueError).
    with pytest.raises(ValueError, match="lineage_root 需要同时启用 check_lineage"):
        verify_bundle(bundle, lineage_root=tmp_path)
    with pytest.raises(ValueError, match="require_lineage_signature 需要同时启用 check_lineage"):
        verify_bundle(bundle, require_lineage_signature=True)
    with pytest.raises(ValueError, match="lineage_max_depth 必须在 1..32 之间"):
        verify_bundle(bundle, check_lineage=True, lineage_max_depth=0)
    with pytest.raises(ValueError, match="lineage_root 不是目录"):
        verify_bundle(bundle, check_lineage=True, lineage_root=tmp_path / "no-such-dir")

    # CLI pairing/range/runtime errors for both commands return 2.
    assert main(["bundle", str(root), "--lineage-root", str(tmp_path)]) == 2
    assert main(["bundle", str(root), "--require-lineage-signature"]) == 2
    assert main(["bundle", str(root), "--lineage-max-depth", "1"]) == 2
    assert main([
        "bundle", str(root), "--check-lineage", "--require-lineage-signature",
    ]) == 2
    assert main([
        "bundle", str(root), "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV,
    ]) == 2
    assert main([
        "bundle", str(root), "--check-lineage", "--lineage-root", str(tmp_path / "missing"),
    ]) == 2
    assert main([
        "bundle", str(root), "--check-lineage", "--lineage-max-depth", "0",
    ]) == 2
    assert main([
        "bundle", str(root), "--check-lineage", "--lineage-max-depth", "33",
    ]) == 2
    assert main(["verify-bundle", str(bundle), "--lineage-root", str(tmp_path)]) == 2
    assert main(["verify-bundle", str(bundle), "--require-lineage-signature"]) == 2
    assert main(["verify-bundle", str(bundle), "--lineage-max-depth", "1"]) == 2
    assert main([
        "verify-bundle", str(bundle), "--check-lineage", "--require-lineage-signature",
    ]) == 2
    assert main([
        "verify-bundle", str(bundle), "--check-lineage", "--require-lineage-signature",
        "--signing-key-env", SIGN_ENV,
    ]) == 2
    assert main([
        "verify-bundle", str(bundle), "--check-lineage",
        "--lineage-root", str(tmp_path / "missing"),
    ]) == 2
    assert main([
        "verify-bundle", str(bundle), "--check-lineage", "--lineage-max-depth", "0",
    ]) == 2
    assert main([
        "verify-bundle", str(bundle), "--check-lineage", "--lineage-max-depth", "33",
    ]) == 2
    captured = capsys.readouterr()
    assert "错误" not in captured.out

    # Both --help screens expose the four new options.
    with pytest.raises(SystemExit) as excinfo:
        main(["bundle", "--help"])
    assert excinfo.value.code == 0
    bundle_help = capsys.readouterr().out
    for flag in ("--check-lineage", "--lineage-root", "--require-lineage-signature",
                 "--lineage-max-depth"):
        assert flag in bundle_help
    with pytest.raises(SystemExit) as excinfo:
        main(["verify-bundle", "--help"])
    assert excinfo.value.code == 0
    verify_help = capsys.readouterr().out
    for flag in ("--check-lineage", "--lineage-root", "--require-lineage-signature",
                 "--lineage-max-depth"):
        assert flag in verify_help