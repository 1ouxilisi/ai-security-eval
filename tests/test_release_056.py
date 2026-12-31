"""Tests for 0.56.0 signed, expiring key revocation lists."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.ci_config import (
    CIConfigError,
    ci_config_to_argv,
    load_ci_config,
)
from aisec_eval.cli import main
from aisec_eval.key_policy import (
    KEY_REVOCATION_SCHEMA,
    KeyRevocationError,
    load_key_revocation_file,
    validate_key_revocation_policy,
    write_key_revocation_file,
)
from aisec_eval.keys import write_ed25519_keypair
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest

SIGN_ENV = "AISEC_TEST_056_MANIFEST_KEY"
REV_ENV = "AISEC_TEST_056_REVOCATION_KEY"
OTHER_REV_ENV = "AISEC_TEST_056_OTHER_REVOCATION_KEY"
SIGN_KEY = "unit-056-manifest-signing-secret"
REV_KEY = "unit-056-revocation-signing-secret"
OTHER_REV_KEY = "unit-056-other-revocation-signing-secret"
ISSUED = "2026-12-31T00:00:00Z"
NOW = datetime(2026, 12, 31, 1, 0, 0, tzinfo=timezone.utc)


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


def _report(records, metadata=None, target: str = "signed-revocation-mock") -> ScanReport:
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
) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record("llm01-1", "BLOCKED")]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "signed-revocation-mock",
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
        "target": "signed-revocation-mock",
        "target_name": "signed-revocation-mock",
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
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    manifest_path = base_dir / f"ci-{run_id}-manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return manifest_path


def _keys(tmp_path: Path, label: str):
    out = write_ed25519_keypair(tmp_path / f"ed-{label}")
    return Path(out["private_key_file"]), Path(out["public_key_file"]), out["key_id"]


def _write_doc(path: Path, doc: dict) -> Path:
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def _minimal_ci_target(tmp_path: Path) -> Path:
    target_cfg = tmp_path / "target.json"
    target_cfg.write_text(json.dumps({
        "name": "signed-revocation-mock",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-SIGNED-REFUSAL"],
    }), encoding="utf-8")
    return target_cfg


def test_revocation_signed_timed_schema_and_report_compat(tmp_path):
    # Signed HMAC list with an explicit validity window.
    signed_path = tmp_path / "signed-hmac.json"
    summary = write_key_revocation_file(
        signed_path,
        ["a" * 16],
        reason="compromised",
        signing_key=REV_KEY,
        issued_at=ISSUED,
        valid_days=7,
    )
    assert summary["issued_at"] == ISSUED
    assert summary["next_update"] == "2027-01-07T00:00:00Z"
    assert summary["signature_algorithm"] == "hmac-sha256"
    assert summary["signature_key_id"] == _key_id(REV_KEY)
    assert summary["signature_verified"] is True
    policy = load_key_revocation_file(signed_path)
    assert policy.issued_at == ISSUED
    assert policy.next_update == "2027-01-07T00:00:00Z"
    assert policy.signature is not None
    assert policy.signature.algorithm == "hmac-sha256"
    validated = validate_key_revocation_policy(
        policy, signing_key=REV_KEY, now=NOW
    )
    assert validated.signature_verified is True
    report = validated.to_report()
    assert set(report) == {
        "enabled", "source", "file_sha256", "revoked_count", "revoked_keys",
        "matched_key_ids", "issued_at", "next_update", "signature",
    }
    assert report["signature"] == {
        "algorithm": "hmac-sha256",
        "key_id": _key_id(REV_KEY),
        "verified": True,
    }

    # Legacy unsigned list keeps the exact 0.55 six-key report and behavior.
    unsigned_path = tmp_path / "unsigned.json"
    write_key_revocation_file(unsigned_path, ["b" * 16])
    unsigned = load_key_revocation_file(unsigned_path)
    assert unsigned.issued_at is None and unsigned.next_update is None
    assert unsigned.signature is None
    assert validate_key_revocation_policy(unsigned, now=NOW) == unsigned
    assert unsigned.to_report() == {
        "enabled": True,
        "source": str(unsigned_path.resolve()),
        "file_sha256": _sha(unsigned_path.read_bytes()),
        "revoked_count": 1,
        "revoked_keys": [{"key_id": "b" * 16}],
        "matched_key_ids": [],
    }

    # Ed25519 signed list verifies with the public key.
    private, public, ed_key_id = _keys(tmp_path, "revocation")
    ed_path = tmp_path / "signed-ed.json"
    write_key_revocation_file(
        ed_path,
        ["c" * 16],
        signing_key=f"@{private}",
        issued_at=ISSUED,
        valid_days=2,
    )
    ed_policy = load_key_revocation_file(ed_path)
    assert ed_policy.signature is not None
    assert ed_policy.signature.algorithm == "ed25519"
    assert ed_policy.signature.key_id == ed_key_id
    ed_validated = validate_key_revocation_policy(
        ed_policy, signing_key=f"@{public}", now=NOW
    )
    assert ed_validated.to_report()["signature"]["verified"] is True

    # Signature, key and freshness failures are all fail-closed.
    with pytest.raises(KeyRevocationError, match="必须通过 --revocation-signing-key-env"):
        validate_key_revocation_policy(policy, now=NOW)
    with pytest.raises(KeyRevocationError, match="签名校验失败"):
        validate_key_revocation_policy(policy, signing_key="wrong-secret", now=NOW)
    with pytest.raises(KeyRevocationError, match="未签名"):
        validate_key_revocation_policy(unsigned, signing_key=REV_KEY, now=NOW)
    with pytest.raises(KeyRevocationError, match="尚未生效"):
        validate_key_revocation_policy(
            policy, signing_key=REV_KEY,
            now=datetime(2026, 12, 30, 23, 59, 59, tzinfo=timezone.utc),
        )
    with pytest.raises(KeyRevocationError, match="已过期"):
        validate_key_revocation_policy(
            policy, signing_key=REV_KEY,
            now=datetime(2027, 1, 7, 0, 0, 0, tzinfo=timezone.utc),
        )

    # Tampering with signed content invalidates the Ed25519 signature.
    tampered = json.loads(ed_path.read_text(encoding="utf-8"))
    tampered["revoked_keys"][0]["reason"] = "tampered"
    _write_doc(ed_path, tampered)
    with pytest.raises(KeyRevocationError, match="签名校验失败"):
        validate_key_revocation_policy(
            load_key_revocation_file(ed_path),
            signing_key=f"@{public}",
            now=NOW,
        )

    # Strict schema checks for the optional timestamps and signature.
    base_doc = json.loads(signed_path.read_text(encoding="utf-8"))
    cases: list[tuple[str, dict, str]] = []

    missing_next = json.loads(json.dumps(base_doc))
    del missing_next["next_update"]
    cases.append(("missing-next", missing_next, "必须同时出现"))

    bad_timestamp = json.loads(json.dumps(base_doc))
    bad_timestamp["issued_at"] = "2026-12-31 00:00:00"
    cases.append(("bad-timestamp", bad_timestamp, "UTC 秒级时间戳"))

    reversed_window = json.loads(json.dumps(base_doc))
    reversed_window["next_update"] = reversed_window["issued_at"]
    cases.append(("reversed-window", reversed_window, "必须晚于"))

    sig_without_time = json.loads(unsigned_path.read_text(encoding="utf-8"))
    sig_without_time["signature"] = base_doc["signature"]
    cases.append(("signature-without-time", sig_without_time, "必须同时包含 issued_at 与 next_update"))

    bad_algorithm = json.loads(json.dumps(base_doc))
    bad_algorithm["signature"]["algorithm"] = "rsa"
    cases.append(("bad-algorithm", bad_algorithm, "algorithm 非法"))

    unknown_sig = json.loads(json.dumps(base_doc))
    unknown_sig["signature"]["extra"] = "x"
    cases.append(("unknown-signature-field", unknown_sig, "signature 含未知字段"))

    short_value = json.loads(json.dumps(base_doc))
    short_value["signature"]["value"] = "0" * 16
    cases.append(("short-signature", short_value, "64 位小写十六进制"))

    upper_key_id = json.loads(json.dumps(base_doc))
    upper_key_id["signature"]["key_id"] = upper_key_id["signature"]["key_id"].upper()
    cases.append(("upper-signature-key-id", upper_key_id, "16 位小写十六进制"))

    for name, doc, pattern in cases:
        bad = _write_doc(tmp_path / f"bad-{name}.json", doc)
        with pytest.raises(KeyRevocationError, match=pattern):
            load_key_revocation_file(bad)

    with pytest.raises(KeyRevocationError, match="--issued-at 或 --valid-days"):
        write_key_revocation_file(tmp_path / "no-key.json", ["d" * 16], issued_at=ISSUED)
    with pytest.raises(KeyRevocationError, match="--valid-days 必须在"):
        write_key_revocation_file(
            tmp_path / "bad-days.json", ["d" * 16],
            signing_key=REV_KEY, issued_at=ISSUED, valid_days=0,
        )
    with pytest.raises(KeyRevocationError, match="--issued-at 必须是 UTC 秒级时间戳"):
        write_key_revocation_file(
            tmp_path / "bad-issued.json", ["d" * 16],
            signing_key=REV_KEY, issued_at="not-a-timestamp",
        )


def test_key_revoke_cli_signed_update_and_replace(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(REV_ENV, REV_KEY)
    monkeypatch.setenv(OTHER_REV_ENV, OTHER_REV_KEY)
    path = tmp_path / "cli-signed-rev.json"
    first, second = "1" * 16, "2" * 16

    code = main([
        "key-revoke", "--output", str(path), "--key-id", first,
        "--reason", "compromised", "--signing-key-env", REV_ENV,
        "--valid-days", "7", "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    data = json.loads(captured.out)
    assert data["revoked_count"] == 1
    assert data["signature_algorithm"] == "hmac-sha256"
    assert data["signature_key_id"] == _key_id(REV_KEY)
    assert data["signature_verified"] is True
    assert data["issued_at"].endswith("Z")
    assert data["next_update"].endswith("Z")
    original_issued = data["issued_at"]

    # Same-key append requires the existing signature to verify.
    code = main([
        "key-revoke", "--output", str(path), "--key-id", second,
        "--signing-key-env", REV_ENV, "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    data = json.loads(captured.out)
    assert data["revoked_count"] == 2
    assert data["added_key_ids"] == [second]
    assert data["issued_at"] == original_issued

    code = main([
        "key-revoke", "--output", str(path), "--key-id", "3" * 16,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已有吊销列表带签名" in captured.err

    code = main([
        "key-revoke", "--output", str(path), "--key-id", "3" * 16,
        "--signing-key-env", OTHER_REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已有吊销列表签名校验失败" in captured.err

    # --replace with a new signing key rotates the revocation signing key.
    code = main([
        "key-revoke", "--output", str(path), "--key-id", second,
        "--replace", "--signing-key-env", OTHER_REV_ENV, "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    data = json.loads(captured.out)
    assert data["revoked_count"] == 1
    assert data["signature_key_id"] == _key_id(OTHER_REV_KEY)
    rotated = load_key_revocation_file(path)
    with pytest.raises(KeyRevocationError, match="签名校验失败"):
        validate_key_revocation_policy(rotated, signing_key=REV_KEY)
    assert validate_key_revocation_policy(
        rotated, signing_key=OTHER_REV_KEY
    ).signature_verified is True

    # Invalid CLI combinations and unsigned legacy behavior.
    code = main([
        "key-revoke", "--output", str(tmp_path / "x.json"),
        "--key-id", first, "--issued-at", ISSUED,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时通过 --signing-key-env" in captured.err

    monkeypatch.delenv(REV_ENV)
    code = main([
        "key-revoke", "--output", str(tmp_path / "missing-env.json"),
        "--key-id", first, "--signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "未设置或为空" in captured.err

    unsigned_path = tmp_path / "cli-unsigned-rev.json"
    code = main(["key-revoke", "--output", str(unsigned_path), "--key-id", first])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert "有效期至=" not in captured.out
    unsigned = load_key_revocation_file(unsigned_path)
    assert unsigned.signature is None and unsigned.issued_at is None
    assert set(unsigned.to_report()) == {
        "enabled", "source", "file_sha256", "revoked_count", "revoked_keys",
        "matched_key_ids",
    }


def test_verify_manifest_signed_revocation_cli_gates(tmp_path, capsys, monkeypatch):
    manifest = _make_ci_manifest(tmp_path / "m", run_id="signed-rev", sign_key=SIGN_KEY)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(REV_ENV, REV_KEY)
    monkeypatch.setenv(OTHER_REV_ENV, OTHER_REV_KEY)

    unrelated = "e" * 16
    signed_path = tmp_path / "signed-revocation.json"
    write_key_revocation_file(
        signed_path, [unrelated], signing_key=REV_KEY, issued_at=ISSUED, valid_days=7
    )

    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", REV_ENV,
        "--json",
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    parsed = json.loads(captured.out)
    assert parsed["ok"] is True
    assert parsed["signature"]["revoked"] is False
    rev = parsed["key_revocation"]
    assert rev["signature"] == {
        "algorithm": "hmac-sha256",
        "key_id": _key_id(REV_KEY),
        "verified": True,
    }
    assert rev["issued_at"] == ISSUED
    assert rev["next_update"] == "2027-01-07T00:00:00Z"
    assert rev["matched_key_ids"] == []

    # Missing / wrong verification key and unsigned-plus-key are config errors.
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已签名，必须通过 --revocation-signing-key-env" in captured.err

    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", OTHER_REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "签名校验失败" in captured.err

    unsigned_path = tmp_path / "unsigned-revocation.json"
    write_key_revocation_file(unsigned_path, [unrelated])
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(unsigned_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "未签名" in captured.err

    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时指定 --key-revocation-file" in captured.err

    missing_env = "AISEC_TEST_056_UNSET_REV_KEY"
    monkeypatch.delenv(missing_env, raising=False)
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", missing_env,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "未设置或为空" in captured.err

    # Expired and not-yet-valid signed lists fail closed before verification.
    expired_path = tmp_path / "expired-revocation.json"
    write_key_revocation_file(
        expired_path, [unrelated], signing_key=REV_KEY,
        issued_at="2020-01-01T00:00:00Z", valid_days=1,
    )
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(expired_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已过期" in captured.err

    future_path = tmp_path / "future-revocation.json"
    write_key_revocation_file(
        future_path, [unrelated], signing_key=REV_KEY,
        issued_at="2099-01-01T00:00:00Z", valid_days=1,
    )
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(future_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "尚未生效" in captured.err

    # A valid signed list that actually revokes the manifest key fails closed.
    revoked_path = tmp_path / "revoked-manifest-key.json"
    write_key_revocation_file(
        revoked_path, [_key_id(SIGN_KEY)], reason="manifest key retired",
        signing_key=REV_KEY, issued_at=ISSUED, valid_days=7,
    )
    code = main([
        "verify-manifest", str(manifest),
        "--signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(revoked_path),
        "--revocation-signing-key-env", REV_ENV,
        "--json",
    ])
    captured = capsys.readouterr()
    assert code == 1
    parsed = json.loads(captured.out)
    assert parsed["signature"]["revoked"] is True
    assert parsed["key_revocation"]["signature"]["verified"] is True
    assert parsed["key_revocation"]["matched_key_ids"] == [_key_id(SIGN_KEY)]


def test_signed_revocation_ci_suite_and_config(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(REV_ENV, REV_KEY)
    monkeypatch.setenv(OTHER_REV_ENV, OTHER_REV_KEY)
    target_cfg = _minimal_ci_target(tmp_path)
    unsigned_path = tmp_path / "unsigned-revocation.json"
    write_key_revocation_file(unsigned_path, ["f" * 16])
    signed_path = tmp_path / "signed-revocation.json"
    write_key_revocation_file(
        signed_path, ["f" * 16], signing_key=REV_KEY, issued_at=ISSUED, valid_days=7
    )
    out = tmp_path / "ci-out"

    # CI: a signed policy without its verification key is a config error.
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "signed-rev-ci", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "--key-revocation-file 无效" in captured.err
    assert "已签名，必须通过 --revocation-signing-key-env" in captured.err
    assert not out.exists()

    # CI: correct verification key passes dry-run prevalidation.
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "signed-rev-ci", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert not out.exists()

    # CI: expired signed policy fails closed at config time.
    expired_path = tmp_path / "expired-ci.json"
    write_key_revocation_file(
        expired_path, ["f" * 16], signing_key=REV_KEY,
        issued_at="2020-01-01T00:00:00Z", valid_days=1,
    )
    code = main([
        "ci", "--target", str(target_cfg), "--labs", "llm01-1",
        "--run-id", "signed-rev-expired", "--output-dir", str(out),
        "--formats", "json", "--timeout", "5", "--skip-preflight",
        "--fail-on", "never", "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(expired_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "已过期" in captured.err

    # CI config supports revocation_signing_key_env and validates dependency.
    cfg_path = tmp_path / "ci-signed.yaml"
    cfg_path.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "labs": ["llm01-1"],
        "skip_preflight": True,
        "formats": "json",
        "fail_on": "never",
        "fail_on_new": "never",
        "key_revocation_file": str(signed_path),
        "revocation_signing_key_env": REV_ENV,
    }, sort_keys=False), encoding="utf-8")
    cfg = load_ci_config(cfg_path)
    argv = ci_config_to_argv(cfg)
    assert "--revocation-signing-key-env" in argv
    assert argv[argv.index("--revocation-signing-key-env") + 1] == REV_ENV
    code = main([
        "ci", "--config", str(cfg_path), "--run-id", "signed-rev-config",
        "--output-dir", str(out), "--dry-run",
        "--manifest-signing-key-env", SIGN_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err

    bad_cfg_path = tmp_path / "ci-bad-env.yaml"
    bad_cfg_path.write_text(yaml.safe_dump({
        "version": 1,
        "target": str(target_cfg),
        "revocation_signing_key_env": REV_ENV,
    }, sort_keys=False), encoding="utf-8")
    with pytest.raises(CIConfigError, match="需要同时设置 key_revocation_file"):
        load_ci_config(bad_cfg_path)

    # Suite: signed policy gating and config-time verification.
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
    suite_out = tmp_path / "suite-out"

    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(suite_out),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "[suite] 配置错误" in captured.err
    assert "已签名，必须通过 --revocation-signing-key-env" in captured.err
    assert not suite_out.exists()

    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(suite_out),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", OTHER_REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "签名校验失败" in captured.err

    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(suite_out),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--key-revocation-file", str(signed_path),
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 0, captured.err
    assert not suite_out.exists()

    code = main([
        "suite", "--config", str(suite_cfg),
        "--output-dir", str(suite_out),
        "--dry-run", "--manifest-signing-key-env", SIGN_ENV,
        "--revocation-signing-key-env", REV_ENV,
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "需要同时指定 --key-revocation-file" in captured.err


def test_release_056_version():
    assert __version__ == "0.57.0"
    assert KEY_REVOCATION_SCHEMA == "aisec-key-revocation-list/1"
