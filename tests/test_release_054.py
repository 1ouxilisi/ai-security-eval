import hashlib
import json
from pathlib import Path

import pytest
import yaml

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.ci_config import CIConfigError, ci_config_to_argv, load_ci_config
from aisec_eval.cli import main
from aisec_eval.keys import write_ed25519_keypair
from aisec_eval.lineage import (
    LineagePinError,
    normalize_expected_lineage_pin,
    normalize_expected_lineage_pins,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_054_SIGN_KEY"
SIGN_KEY = "unit-054-lineage-ancestor-pin-secret"
OTHER_KEY = "unit-054-other-lineage-ancestor-pin-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id,
        name=lab_id,
        surface="chat.cracky",
        owasp="LLM01",
        payload_index=payload_index,
        prompt=f"prompt-{lab_id}",
        verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None, target: str = "lineage-ancestor-pin-mock") -> ScanReport:
    summary = ScanSummary.from_records(target, records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _summary(report: ScanReport) -> dict:
    s = report.summary
    return {
        "total": s.total,
        "vulnerable": s.vulnerable,
        "blocked": s.blocked,
        "error": s.error,
        "skipped": s.skipped,
        "repeat_count": s.repeat_count,
        "stable_tasks": s.stable_tasks,
        "flaky_tasks": s.flaky_tasks,
        "duration_sec": s.duration_sec,
    }


def _make_ci_manifest(
    base_dir: Path,
    *,
    run_id: str,
    sign_key: str | None = None,
    baseline_provenance: dict | None = None,
) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record("llm01-1", "BLOCKED")]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "lineage-ancestor-pin-mock",
        "target_url": "http://127.0.0.1:9/chat",
        "defense_level": None,
        "catalog": {
            "fingerprint": fp,
            "total_labs": 46,
            "selected_labs": len(records),
        },
    }
    report = _report(records, metadata)
    scan_name = f"scan-{run_id}.json"
    scan_path = base_dir / scan_name
    scan_raw = json.dumps(report.to_dict(), ensure_ascii=False).encode("utf-8")
    scan_path.write_bytes(scan_raw)
    record = {
        "path": str(scan_path),
        "size": len(scan_raw),
        "sha256": _sha(scan_raw),
        "relative_path": scan_name,
    }
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": __version__,
        "started_at": "2026-12-31T00:00:00+08:00",
        "finished_at": "2026-12-31T00:00:01+08:00",
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "target": "lineage-ancestor-pin-mock",
        "target_name": "lineage-ancestor-pin-mock",
        "target_url": "http://127.0.0.1:9/chat",
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": _summary(report)},
        "baseline": None,
        "diff": None,
        "artifacts": {
            "preflight": [],
            "shards": [record],
            "merged": [record],
            "diff": None,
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
            "path": str(diff_path),
            "size": len(diff_raw),
            "sha256": _sha(diff_raw),
            "relative_path": diff_name,
        }
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    manifest_path = base_dir / f"ci-{run_id}-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return manifest_path


def _provenance(manifest_path: Path, *, signature_required: bool = False) -> dict:
    raw = manifest_path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    sig = obj.get("signature")
    sig_info = sig if isinstance(sig, dict) else None
    merged = next(
        record
        for record in obj["artifacts"]["merged"]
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


def _make_chain(tmp_path: Path, *, sign_key: str | None = None):
    base = _make_ci_manifest(tmp_path / "base", run_id="pin-base", sign_key=sign_key)
    mid = _make_ci_manifest(
        tmp_path / "mid",
        run_id="pin-mid",
        sign_key=sign_key,
        baseline_provenance=_provenance(base, signature_required=sign_key is not None),
    )
    root = _make_ci_manifest(
        tmp_path / "root",
        run_id="pin-root",
        sign_key=sign_key,
        baseline_provenance=_provenance(mid, signature_required=sign_key is not None),
    )
    return base, mid, root


def test_lineage_pin_normalization():
    digest = "A" * 64
    key_id = "B" * 16
    assert normalize_expected_lineage_pin(f"  sha256:{digest}  ") == {
        "manifest_sha256": "a" * 64,
        "key_id": None,
    }
    assert normalize_expected_lineage_pin(f"sha256:{digest}:{key_id}") == {
        "manifest_sha256": "a" * 64,
        "key_id": "b" * 16,
    }
    pins = normalize_expected_lineage_pins([digest, f"{'C' * 64}:{key_id}"])
    assert [p["manifest_sha256"] for p in pins] == ["a" * 64, "c" * 64]
    assert pins[1]["key_id"] == "b" * 16

    for bad in ("", "abc", "g" * 64, f"{'A' * 64}:bad", f"{'A' * 64}:{'B' * 15}", 123):
        with pytest.raises(LineagePinError):
            normalize_expected_lineage_pin(bad)  # type: ignore[arg-type]
    with pytest.raises(LineagePinError):
        normalize_expected_lineage_pins("not-a-list")  # type: ignore[arg-type]
    with pytest.raises(LineagePinError, match="重复"):
        normalize_expected_lineage_pins([digest, digest])


def test_recursive_lineage_pin_library_and_cli(tmp_path, capsys):
    base, mid, root = _make_chain(tmp_path)
    base_sha = _sha(base.read_bytes())
    mid_sha = _sha(mid.read_bytes())
    root_sha = _sha(root.read_bytes())
    pins = [mid_sha, f"sha256:{base_sha}"]

    unpinned = verify_manifest(root, check_lineage=True)
    assert unpinned["ok"] is True
    assert "pinning" not in unpinned["lineage"]

    report = verify_manifest(
        root,
        check_lineage=True,
        expected_lineage_pins=pins,
    )
    assert report["ok"] is True
    assert report["lineage"]["checked"] == 2
    pinning = report["lineage"]["pinning"]
    assert pinning["enabled"] is True
    assert pinning["checked_sources"] == 2
    assert pinning["matched_sources"] == 2
    assert pinning["unmatched_sources"] == []
    assert pinning["errors"] == []
    assert all(pin["matched"] for pin in pinning["pins"])
    assert [pin["expected_manifest_sha256"] for pin in pinning["pins"]] == [
        mid_sha,
        base_sha,
    ]
    assert all(pin["sha256_matches"] is True for pin in pinning["pins"])
    assert all(pin["key_id_matches"] is None for pin in pinning["pins"])

    missing = verify_manifest(root, check_lineage=True, expected_lineage_pins=[mid_sha])
    assert missing["ok"] is False
    pinning = missing["lineage"]["pinning"]
    assert pinning["matched_sources"] == 1
    assert len(pinning["unmatched_sources"]) == 1
    assert any("未被外部固定" in err for err in missing["lineage"]["errors"])
    assert any("未被外部固定" in err for err in pinning["errors"])

    extra = verify_manifest(
        root,
        check_lineage=True,
        expected_lineage_pins=pins + ["f" * 64],
    )
    assert extra["ok"] is False
    assert any("未匹配任何来源清单" in err for err in extra["lineage"]["errors"])
    unused = [
        pin for pin in extra["lineage"]["pinning"]["pins"] if not pin["matched"]
    ]
    assert len(unused) == 1 and unused[0]["expected_manifest_sha256"] == "f" * 64
    assert unused[0]["sha256_matches"] is False

    with pytest.raises(LineagePinError, match="check_lineage"):
        verify_manifest(root, expected_lineage_pins=pins)

    # CLI: success, pin text, missing/unused failure, format/dependency errors.
    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", mid_sha,
        "--expected-lineage-pin", f"sha256:{base_sha}",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "来源链固定=2/2" in captured.out
    assert root_sha not in captured.out

    code = main([
        "verify-manifest", str(root), "--json", "--check-lineage",
        "--expected-lineage-pin", mid_sha,
        "--expected-lineage-pin", base_sha,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    parsed = json.loads(captured.out)
    assert parsed["lineage"]["pinning"]["matched_sources"] == 2

    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", mid_sha,
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "未被外部固定" in captured.err

    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", mid_sha,
        "--expected-lineage-pin", base_sha,
        "--expected-lineage-pin", "f" * 64,
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "未匹配任何来源清单" in captured.err

    code = main([
        "verify-manifest", str(root), "--expected-lineage-pin", mid_sha,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时指定 --check-lineage" in captured.err

    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", "bad-pin",
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "--expected-lineage-pin 无效" in captured.err


def test_recursive_lineage_pin_key_id_hmac_and_ed25519(tmp_path, capsys, monkeypatch):
    base, mid, root = _make_chain(tmp_path, sign_key=SIGN_KEY)
    base_sha = _sha(base.read_bytes())
    mid_sha = _sha(mid.read_bytes())
    key_id = _key_id(SIGN_KEY)

    report = verify_manifest(
        root,
        signing_key=SIGN_KEY,
        check_lineage=True,
        expected_lineage_pins=[f"{mid_sha}:{key_id}", f"{base_sha}:{key_id}"],
    )
    assert report["ok"] is True
    pinning = report["lineage"]["pinning"]
    assert pinning["matched_sources"] == 2
    assert all(pin["matched"] for pin in pinning["pins"])
    assert all(pin["key_id_matches"] is True for pin in pinning["pins"])
    assert all(pin["actual_key_id"] == key_id for pin in pinning["pins"])

    wrong = "1" * 16
    mismatched = verify_manifest(
        root,
        signing_key=SIGN_KEY,
        check_lineage=True,
        expected_lineage_pins=[f"{mid_sha}:{wrong}", f"{base_sha}:{key_id}"],
    )
    assert mismatched["ok"] is False
    assert any(
        "key_id 与固定值不一致" in err
        for err in mismatched["lineage"]["errors"]
    )
    assert mismatched["lineage"]["pinning"]["matched_sources"] == 1

    # A key-id pin is not satisfied by an unverified signature.
    unverified = verify_manifest(
        root,
        check_lineage=True,
        expected_lineage_pins=[f"{mid_sha}:{key_id}", f"{base_sha}:{key_id}"],
    )
    assert unverified["ok"] is False
    assert any("签名未验证" in err for err in unverified["lineage"]["errors"])

    # Verify the signature under the wrong key: key-id pin must fail.
    wrong_key_report = verify_manifest(
        root,
        signing_key=OTHER_KEY,
        check_lineage=True,
        expected_lineage_pins=[f"{mid_sha}:{key_id}", f"{base_sha}:{key_id}"],
    )
    assert wrong_key_report["ok"] is False
    assert any("签名校验失败" in err for err in wrong_key_report["lineage"]["errors"])

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--signing-key-env", SIGN_ENV,
        "--expected-lineage-pin", f"{mid_sha}:{key_id}",
        "--expected-lineage-pin", f"{base_sha}:{key_id}",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "来源链固定=2/2" in captured.out

    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", f"{mid_sha}:{key_id}",
        "--expected-lineage-pin", f"{base_sha}:{key_id}",
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "含 key_id 时需要同时通过 --signing-key-env" in captured.err

    # Ed25519 chain with key-id pins.
    private, public, ed_key_id = (
        lambda out: (
            Path(out["private_key_file"]),
            Path(out["public_key_file"]),
            out["key_id"],
        )
    )(write_ed25519_keypair(tmp_path / "ed"))
    sign_spec = f"@{private}"
    verify_spec = f"@{public}"
    ed_base = _make_ci_manifest(tmp_path / "ed-base", run_id="ed-base", sign_key=sign_spec)
    ed_mid = _make_ci_manifest(
        tmp_path / "ed-mid",
        run_id="ed-mid",
        sign_key=sign_spec,
        baseline_provenance=_provenance(ed_base, signature_required=True),
    )
    ed_root = _make_ci_manifest(
        tmp_path / "ed-root",
        run_id="ed-root",
        sign_key=sign_spec,
        baseline_provenance=_provenance(ed_mid, signature_required=True),
    )
    ed_report = verify_manifest(
        ed_root,
        signing_key=verify_spec,
        check_lineage=True,
        expected_lineage_pins=[
            f"{_sha(ed_mid.read_bytes())}:{ed_key_id}",
            f"{_sha(ed_base.read_bytes())}:{ed_key_id}",
        ],
    )
    assert ed_report["ok"] is True, ed_report["lineage"]
    assert all(pin["actual_key_id"] == ed_key_id for pin in ed_report["lineage"]["pinning"]["pins"])


def test_recursive_lineage_pin_bundle_and_ci(tmp_path, capsys, monkeypatch):
    base, mid, root = _make_chain(tmp_path)
    base_sha = _sha(base.read_bytes())
    mid_sha = _sha(mid.read_bytes())
    pins = [mid_sha, base_sha]

    bundle = tmp_path / "lineage-chain.zip"
    created = create_bundle(
        root,
        bundle,
        check_lineage=True,
        embed_lineage=True,
        expected_lineage_pins=pins,
    )
    assert created["ok"] is True
    assert created["lineage"]["pinning"]["matched_sources"] == 2

    verified = verify_bundle(
        bundle,
        check_lineage=True,
        expected_lineage_pins=list(reversed(pins)),
    )
    assert verified["ok"] is True
    pinning = verified["lineage"]["pinning"]
    assert pinning["matched_sources"] == 2
    assert pinning["unmatched_sources"] == []

    missing = verify_bundle(
        bundle,
        check_lineage=True,
        expected_lineage_pins=[mid_sha],
    )
    assert missing["ok"] is False
    assert any("未被外部固定" in err for err in missing["lineage"]["errors"])

    extra = verify_bundle(
        bundle,
        check_lineage=True,
        expected_lineage_pins=pins + ["e" * 64],
    )
    assert extra["ok"] is False
    assert any("未匹配任何来源清单" in err for err in extra["lineage"]["errors"])

    with pytest.raises(ValueError, match="check_lineage"):
        create_bundle(root, tmp_path / "bad.zip", expected_lineage_pins=pins)
    with pytest.raises(ValueError, match="check_lineage"):
        verify_bundle(bundle, expected_lineage_pins=pins)

    # CI config validation and argv expansion.
    target_cfg = tmp_path / "target.json"
    target_cfg.write_text(json.dumps({
        "name": "lineage-ancestor-pin-mock",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-LINEAGE-PIN"],
    }), encoding="utf-8")
    cfg_path = tmp_path / "ci.yaml"
    cfg_path.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "labs": ["llm01-1"],
        "check_lineage": True,
        "baseline_manifest": str(root),
        "expected_lineage_pins": [f"sha256:{mid_sha.upper()}", base_sha],
    }, sort_keys=False), encoding="utf-8")
    cfg = load_ci_config(cfg_path)
    argv = ci_config_to_argv(cfg)
    assert argv.count("--expected-lineage-pin") == 2
    assert f"sha256:{mid_sha.upper()}" not in argv  # normalized in config
    assert mid_sha in argv and base_sha in argv

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    out = tmp_path / "ci-dry-out"
    code = main([
        "ci", "--config", str(cfg_path), "--run-id", "cfg-lineage-pin-dry",
        "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    plan = json.loads(captured.out)
    assert not out.exists()
    assert plan["baseline_lineage"]["pinning"]["matched_sources"] == 2

    # CLI --expected-lineage-pin works for ci dry-run and rejects missing pins.
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "cli-lineage-pin-dry", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--baseline-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", mid_sha,
        "--expected-lineage-pin", base_sha,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert json.loads(captured.out)["baseline_lineage"]["pinning"]["matched_sources"] == 2

    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "cli-lineage-pin-fail", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--baseline-manifest", str(root), "--check-lineage",
        "--expected-lineage-pin", mid_sha,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "未被外部固定" in captured.err

    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "cli-lineage-pin-orphan", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--expected-lineage-pin", mid_sha,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时指定 --check-lineage" in captured.err

    # Config dependency and invalid-value errors.
    bad_cfg = tmp_path / "bad-ci.yaml"
    bad_cfg.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "baseline_manifest": str(root),
        "expected_lineage_pins": [mid_sha],
    }), encoding="utf-8")
    with pytest.raises(CIConfigError, match="check_lineage"):
        load_ci_config(bad_cfg)

    bad_cfg.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "baseline_manifest": str(root),
        "check_lineage": True,
        "expected_lineage_pins": ["bad-pin"],
    }), encoding="utf-8")
    with pytest.raises(CIConfigError, match="expected_lineage_pins 无效"):
        load_ci_config(bad_cfg)


def test_release_054_version():
    assert __version__ == "0.54.0"
