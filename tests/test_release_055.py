"""Tests for 0.55.0 key revocation lists across signature verification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.ci_config import ci_config_to_argv, load_ci_config
from aisec_eval.cli import main
from aisec_eval.key_policy import (
    KEY_REVOCATION_SCHEMA,
    KeyRevocationError,
    bind_key_revocation_policy,
    load_key_revocation_file,
    normalize_revoked_key_id,
    write_key_revocation_file,
)
from aisec_eval.keys import (
    KeyMaterialError,
    validate_signing_key_material,
    write_ed25519_keypair,
)
from aisec_eval.lineage import (
    LINEAGE_ROOT_SNAPSHOT_SIGNATURE,
    sign_lineage_snapshot,
    verify_lineage_snapshot,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import (
    ManifestSigningError,
    sign_manifest,
    verify_manifest,
)

SIGN_ENV = "AISEC_TEST_055_SIGN_KEY"
OTHER_ENV = "AISEC_TEST_055_OTHER_KEY"
SIGN_KEY = "unit-055-key-revocation-secret"
OTHER_KEY = "unit-055-other-key-revocation-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_id(key: str | bytes) -> str:
    raw = key.encode("utf-8") if isinstance(key, str) else key
    return hashlib.sha256(raw).hexdigest()[:16]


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


def _report(records, metadata=None, target: str = "revocation-mock") -> ScanReport:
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
        "target": "revocation-mock",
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
        "target": "revocation-mock",
        "target_name": "revocation-mock",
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


def _revocation_file(path: Path, key_id: str, reason: str = "compromised") -> Path:
    write_key_revocation_file(path, [key_id], reason=reason)
    return path


def _keys(tmp_path: Path, label: str):
    out = write_ed25519_keypair(tmp_path / f"ed-{label}")
    return Path(out["private_key_file"]), Path(out["public_key_file"]), out["key_id"]


def test_key_revocation_list_validation_and_cli(tmp_path, capsys):
    assert normalize_revoked_key_id("  ABCDEF0123456789  ") == "abcdef0123456789"
    for bad in ("", "abc", "g" * 16, 123):
        with pytest.raises(KeyRevocationError):
            normalize_revoked_key_id(bad)  # type: ignore[arg-type]

    path = tmp_path / "revocations.json"
    first = "a" * 16
    second = "b" * 16
    report = write_key_revocation_file(path, [first], reason="  key leaked  ")
    assert report["ok"] is True
    assert report["schema_version"] == KEY_REVOCATION_SCHEMA
    assert report["revoked_count"] == 1
    assert report["added_key_ids"] == [first]
    assert report["existing_key_ids"] == []
    assert report["file_sha256"] == _sha(path.read_bytes())

    # Appending is idempotent for existing ids and preserves existing reasons.
    appended = write_key_revocation_file(path, [first, second], reason="rotated")
    assert appended["added_key_ids"] == [second]
    assert appended["existing_key_ids"] == [first]
    assert appended["revoked_count"] == 2
    loaded = load_key_revocation_file(path)
    assert [entry.to_dict() for entry in loaded.entries] == [
        {"key_id": first, "reason": "key leaked"},
        {"key_id": second, "reason": "rotated"},
    ]
    assert loaded.source == str(path.resolve())
    assert loaded.file_sha256 == _sha(path.read_bytes())

    replaced = write_key_revocation_file(path, [second.upper()], replace=True)
    assert replaced["added_key_ids"] == [second]
    assert replaced["revoked_count"] == 1
    assert load_key_revocation_file(path).entries[0].reason is None

    with pytest.raises(KeyRevocationError, match="--key-id 重复"):
        write_key_revocation_file(tmp_path / "dup.json", [first, first])

    # Strict document validation.
    bad_docs = [
        {"revoked_keys": []},
        {"schema_version": "wrong", "revoked_keys": []},
        {"schema_version": KEY_REVOCATION_SCHEMA, "revoked_keys": [], "extra": 1},
        {"schema_version": KEY_REVOCATION_SCHEMA, "revoked_keys": "nope"},
        {
            "schema_version": KEY_REVOCATION_SCHEMA,
            "revoked_keys": [{"key_id": first}, {"key_id": first.upper()}],
        },
        {
            "schema_version": KEY_REVOCATION_SCHEMA,
            "revoked_keys": [{"key_id": first, "reason": "   "}],
        },
        {
            "schema_version": KEY_REVOCATION_SCHEMA,
            "revoked_keys": [{"key_id": first, "unknown": True}],
        },
    ]
    for idx, doc in enumerate(bad_docs):
        bad_path = tmp_path / f"bad-{idx}.json"
        bad_path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(KeyRevocationError):
            load_key_revocation_file(bad_path)
    duplicate_json = tmp_path / "duplicate.json"
    duplicate_json.write_text(
        '{"schema_version":"aisec-key-revocation-list/1","schema_version":"x","revoked_keys":[]}',
        encoding="utf-8",
    )
    with pytest.raises(KeyRevocationError, match="重复字段"):
        load_key_revocation_file(duplicate_json)
    with pytest.raises(KeyRevocationError, match="不存在"):
        load_key_revocation_file(tmp_path / "missing.json")

    # CLI key-revoke create / append / JSON output / errors.
    cli_path = tmp_path / "cli-revocations.json"
    code = main([
        "key-revoke", "--output", str(cli_path), "--key-id", first,
        "--reason", "compromised", "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    data = json.loads(captured.out)
    assert data["revoked_count"] == 1
    assert data["added_key_ids"] == [first]
    code = main([
        "key-revoke", "--output", str(cli_path), "--key-id", second,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "已吊销=2" in captured.out
    code = main([
        "key-revoke", "--output", str(cli_path), "--key-id", "bad",
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "key_id 必须是 16 位十六进制" in captured.err


def test_revocation_manifest_hmac_ed25519_and_cli(tmp_path, capsys, monkeypatch):
    private, public, ed_key_id = _keys(tmp_path, "a")
    ed_sign_spec = f"@{private}"
    ed_verify_spec = f"@{public}"

    hmac_manifest = _make_ci_manifest(
        tmp_path / "hmac", run_id="rev-hmac", sign_key=SIGN_KEY
    )
    hmac_key_id = _key_id(SIGN_KEY)
    hmac_policy = load_key_revocation_file(
        _revocation_file(tmp_path / "hmac-rev.json", hmac_key_id, "hmac leaked")
    )
    wrapped_hmac = bind_key_revocation_policy(SIGN_KEY, hmac_policy)
    baseline_report = verify_manifest(hmac_manifest, signing_key=SIGN_KEY)
    assert baseline_report["ok"] is True
    assert "key_revocation" not in baseline_report

    revoked_report = verify_manifest(hmac_manifest, signing_key=wrapped_hmac)
    assert revoked_report["ok"] is False
    assert revoked_report["signature"]["revoked"] is True
    assert revoked_report["signature"]["verified"] is False
    assert any(
        "manifest 签名已被吊销" in err and hmac_key_id in err and "hmac leaked" in err
        for err in revoked_report["manifest_errors"]
    )
    rev_block = revoked_report["key_revocation"]
    assert rev_block["enabled"] is True
    assert rev_block["revoked_count"] == 1
    assert rev_block["matched_key_ids"] == [hmac_key_id]
    assert rev_block["revoked_keys"][0]["key_id"] == hmac_key_id

    other_policy = load_key_revocation_file(
        _revocation_file(tmp_path / "other-rev.json", "f" * 16)
    )
    allowed_report = verify_manifest(
        hmac_manifest,
        signing_key=bind_key_revocation_policy(SIGN_KEY, other_policy),
    )
    assert allowed_report["ok"] is True
    assert allowed_report["signature"]["revoked"] is False
    assert allowed_report["key_revocation"]["matched_key_ids"] == []

    # Signing and prevalidation reject revoked key material.
    hmac_obj = json.loads(hmac_manifest.read_text(encoding="utf-8"))
    with pytest.raises(KeyMaterialError, match="已被吊销"):
        validate_signing_key_material(wrapped_hmac)
    with pytest.raises(ManifestSigningError, match="已被吊销"):
        sign_manifest(hmac_obj, wrapped_hmac)

    # Ed25519 manifest signature revocation.
    ed_manifest = _make_ci_manifest(
        tmp_path / "ed", run_id="rev-ed", sign_key=ed_sign_spec
    )
    ed_policy = load_key_revocation_file(
        _revocation_file(tmp_path / "ed-rev.json", ed_key_id, "ed leaked")
    )
    wrapped_ed_verify = bind_key_revocation_policy(ed_verify_spec, ed_policy)
    ed_report = verify_manifest(ed_manifest, signing_key=wrapped_ed_verify)
    assert ed_report["ok"] is False
    assert ed_report["signature"]["algorithm"] == "ed25519"
    assert ed_report["signature"]["revoked"] is True
    assert ed_report["signature"]["key_id"] == ed_key_id
    assert any("已被吊销" in err for err in ed_report["manifest_errors"])
    with pytest.raises(KeyMaterialError, match="已被吊销"):
        validate_signing_key_material(
            bind_key_revocation_policy(ed_sign_spec, ed_policy)
        )
    ed_obj = json.loads(ed_manifest.read_text(encoding="utf-8"))
    with pytest.raises(ManifestSigningError, match="已被吊销"):
        sign_manifest(ed_obj, bind_key_revocation_policy(ed_sign_spec, ed_policy))

    # CLI verify-manifest and dependency / format errors.
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    code = main([
        "verify-manifest", str(hmac_manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(tmp_path / "hmac-rev.json"),
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "已被吊销" in captured.err
    assert "hmac leaked" in captured.err

    code = main([
        "verify-manifest", str(hmac_manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(tmp_path / "other-rev.json"),
        "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    parsed = json.loads(captured.out)
    assert parsed["key_revocation"]["matched_key_ids"] == []

    code = main([
        "verify-manifest", str(hmac_manifest),
        "--key-revocation-file", str(tmp_path / "hmac-rev.json"),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时通过 --signing-key-env" in captured.err

    bad_policy = tmp_path / "bad-rev.json"
    bad_policy.write_text("{}", encoding="utf-8")
    code = main([
        "verify-manifest", str(hmac_manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(bad_policy),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "--key-revocation-file 无效" in captured.err


def test_revocation_recursive_lineage_bundle_and_snapshot(tmp_path, capsys, monkeypatch):
    old_priv, old_pub, old_id = _keys(tmp_path, "old")
    new_priv, new_pub, new_id = _keys(tmp_path, "new")
    index_priv, index_pub, index_id = _keys(tmp_path, "index")
    old_spec = f"@{old_priv}"
    new_spec = f"@{new_priv}"
    verify_both = f"@{old_pub},@{new_pub}"

    base = _make_ci_manifest(tmp_path / "base", run_id="rev-base", sign_key=old_spec)
    mid = _make_ci_manifest(
        tmp_path / "mid",
        run_id="rev-mid",
        sign_key=old_spec,
        baseline_provenance=_provenance(base, signature_required=True),
    )
    root = _make_ci_manifest(
        tmp_path / "root",
        run_id="rev-root",
        sign_key=new_spec,
        baseline_provenance=_provenance(mid, signature_required=True),
    )

    # Without revocation, old+new keys verify the mixed chain.
    clean = verify_manifest(root, signing_key=verify_both, check_lineage=True)
    assert clean["ok"] is True, clean["lineage"]

    old_policy_path = _revocation_file(tmp_path / "old-rev.json", old_id, "old retired")
    old_policy = load_key_revocation_file(old_policy_path)
    old_wrapped = bind_key_revocation_policy(verify_both, old_policy)
    blocked = verify_manifest(root, signing_key=old_wrapped, check_lineage=True)
    assert blocked["ok"] is False
    assert blocked["signature"]["verified"] is True
    assert blocked["signature"]["revoked"] is False
    assert any("已被吊销" in err for err in blocked["lineage"]["errors"])
    assert blocked["key_revocation"]["matched_key_ids"] == []

    # CLI lineage verification fails closed on the revoked ancestor key.
    monkeypatch.setenv("AISEC_TEST_055_VERIFY_KEYS", verify_both)
    code = main([
        "verify-manifest", str(root), "--check-lineage",
        "--signing-key-env", "AISEC_TEST_055_VERIFY_KEYS",
        "--key-revocation-file", str(old_policy_path),
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "已被吊销" in captured.err

    # Bundle creation/verification applies the same revocation policy.
    clean_bundle = tmp_path / "clean.zip"
    created = create_bundle(root, clean_bundle, signing_key=verify_both, check_lineage=True)
    assert created["ok"] is True
    verified_clean = verify_bundle(clean_bundle, signing_key=verify_both, check_lineage=True)
    assert verified_clean["ok"] is True
    verified_blocked = verify_bundle(
        clean_bundle, signing_key=old_wrapped, check_lineage=True
    )
    assert verified_blocked["ok"] is False
    assert verified_blocked["key_revocation"]["enabled"] is True
    assert any("已被吊销" in err for err in verified_blocked["lineage"]["errors"])

    bundle_blocked = create_bundle(
        root, tmp_path / "blocked.zip", signing_key=old_wrapped, check_lineage=True
    )
    assert bundle_blocked["ok"] is False
    assert any("已被吊销" in err for err in bundle_blocked["lineage"]["errors"])

    # Snapshot index and source signatures are covered separately.
    root_only = _make_ci_manifest(
        tmp_path / "root-only",
        run_id="rev-root-only",
        sign_key=old_spec,
        baseline_provenance=_provenance(base, signature_required=True),
    )
    embedded = tmp_path / "embedded.zip"
    exported = tmp_path / "exported"
    made = create_bundle(
        root_only,
        embedded,
        signing_key=f"@{old_pub}",
        check_lineage=True,
        embed_lineage=True,
    )
    assert made["ok"] is True
    extracted = verify_bundle(
        embedded,
        signing_key=f"@{old_pub}",
        check_lineage=True,
        extract_lineage=exported,
    )
    assert extracted["ok"] is True
    signed = sign_lineage_snapshot(exported, f"@{index_priv}")
    assert signed["signature"]["key_id"] == index_id
    clean_snapshot = verify_lineage_snapshot(
        exported,
        signing_key=f"@{old_pub},@{index_pub}",
        require_signature=True,
        require_index_signature=True,
    )
    assert clean_snapshot["ok"] is True, clean_snapshot["errors"]

    index_policy_path = _revocation_file(tmp_path / "index-rev.json", index_id, "index retired")
    index_policy = load_key_revocation_file(index_policy_path)
    index_blocked = verify_lineage_snapshot(
        exported,
        signing_key=bind_key_revocation_policy(
            f"@{old_pub},@{index_pub}", index_policy
        ),
        require_signature=True,
        require_index_signature=True,
    )
    assert index_blocked["ok"] is False
    assert index_blocked["index_signature"]["revoked"] is True
    assert index_blocked["index_signature"]["verified"] is False
    assert index_blocked["sources"][0]["signature"]["verified"] is True
    assert index_blocked["key_revocation"]["matched_key_ids"] == [index_id]
    assert any("索引签名已被吊销" in err for err in index_blocked["index_signature"]["errors"])

    source_policy = load_key_revocation_file(old_policy_path)
    source_blocked = verify_lineage_snapshot(
        exported,
        signing_key=bind_key_revocation_policy(
            f"@{old_pub},@{index_pub}", source_policy
        ),
        require_signature=True,
        require_index_signature=True,
    )
    assert source_blocked["ok"] is False
    assert source_blocked["index_signature"]["verified"] is True
    assert source_blocked["sources"][0]["signature"]["revoked"] is True
    assert source_blocked["sources"][0]["signature"]["verified"] is False
    assert source_blocked["key_revocation"]["matched_key_ids"] == [old_id]
    source_entry = source_blocked["sources"][0]
    assert any(
        "已被吊销" in err
        for err in list(source_entry.get("errors", []))
        + list(source_entry.get("manifest_errors", []))
    )

    # CLI snapshot verification and signing revocation gates.
    monkeypatch.setenv("AISEC_TEST_055_INDEX_KEY", f"@{index_priv}")
    monkeypatch.setenv("AISEC_TEST_055_VERIFY_KEYS", f"@{old_pub},@{index_pub}")
    code = main([
        "verify-lineage-snapshot", str(exported),
        "--signing-key-env", "AISEC_TEST_055_VERIFY_KEYS",
        "--require-lineage-signature", "--require-index-signature",
        "--key-revocation-file", str(index_policy_path),
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "已被吊销" in captured.err

    code = main([
        "sign-lineage-snapshot", str(exported),
        "--signing-key-env", "AISEC_TEST_055_INDEX_KEY",
        "--key-revocation-file", str(index_policy_path),
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "已被吊销" in captured.err

    # Snapshot JSON report keeps the key_revocation block.
    code = main([
        "verify-lineage-snapshot", str(exported),
        "--signing-key-env", "AISEC_TEST_055_VERIFY_KEYS",
        "--require-lineage-signature", "--require-index-signature",
        "--key-revocation-file", str(tmp_path / "index-rev.json"),
        "--json",
    ])
    captured = capsys.readouterr()
    assert code == 1
    parsed = json.loads(captured.out)
    assert parsed["key_revocation"]["matched_key_ids"] == [index_id]


def test_revocation_ci_suite_and_config(tmp_path, capsys, monkeypatch):
    target_cfg = tmp_path / "target.json"
    target_cfg.write_text(json.dumps({
        "name": "revocation-mock",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-REVOCATION"],
    }), encoding="utf-8")
    base = _make_ci_manifest(tmp_path / "base", run_id="ci-rev-base", sign_key=OTHER_KEY)
    other_id = _key_id(OTHER_KEY)
    sign_id = _key_id(SIGN_KEY)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(OTHER_ENV, OTHER_KEY)
    out = tmp_path / "ci-out"

    # Revoked final manifest signing key fails during prevalidation.
    sign_rev = _revocation_file(tmp_path / "sign-rev.json", sign_id, "sign retired")
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "ci-rev-sign", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(sign_rev),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "签名密钥已被吊销" in captured.err
    assert not out.exists()

    # Revoked baseline verification key rejects the baseline manifest.
    baseline_rev = _revocation_file(tmp_path / "baseline-rev.json", other_id, "base retired")
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "ci-rev-base", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--baseline-manifest", str(base), "--require-baseline-signature",
        "--manifest-signing-key-env", SIGN_ENV,
        "--baseline-signing-key-env", OTHER_ENV,
        "--key-revocation-file", str(baseline_rev),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已被吊销" in captured.err

    # Policy without any actually loaded signing key is a config error.
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "ci-rev-nokey", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--key-revocation-file", str(baseline_rev),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "必须提供实际使用的签名密钥环境变量" in captured.err

    # CI config exposes key_revocation_file and expands to argv.
    cfg_path = tmp_path / "ci.yaml"
    cfg_path.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "labs": ["llm01-1"],
        "baseline_manifest": str(base),
        "baseline_signing_key_env": OTHER_ENV,
        "key_revocation_file": str(baseline_rev),
    }, sort_keys=False), encoding="utf-8")
    cfg = load_ci_config(cfg_path)
    argv = ci_config_to_argv(cfg)
    assert "--key-revocation-file" in argv
    assert str(baseline_rev) in argv
    code = main([
        "ci", "--config", str(cfg_path), "--run-id", "ci-rev-config",
        "--output-dir", str(out), "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已被吊销" in captured.err

    # Suite validates revocation file / signing key before touching outputs.
    mock_target = Path(__file__).resolve().parents[1] / "examples" / "mock-target.json"
    ci_target_cfg = tmp_path / "suite-target-ci.yml"
    ci_target_cfg.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(mock_target))}\n"
        "skip_preflight: true\n"
        "formats: json\n"
        "fail_on: never\n"
        "fail_on_new: never\n",
        encoding="utf-8",
    )
    suite_cfg = tmp_path / "suite.yml"
    suite_cfg.write_text(yaml.safe_dump({
        "version": 1,
        "targets": [{"id": "t1", "config": str(ci_target_cfg)}],
    }, sort_keys=False), encoding="utf-8")
    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(tmp_path / "suite-out"),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(sign_rev),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "签名密钥已被吊销" in captured.err
    assert not (tmp_path / "suite-out").exists()

    bad_policy = tmp_path / "bad-suite-rev.json"
    bad_policy.write_text('{"schema_version": "x"}', encoding="utf-8")
    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(tmp_path / "suite-out"),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(bad_policy),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "--key-revocation-file 无效" in captured.err


def test_release_055_version():
    assert __version__ == "0.56.0"
