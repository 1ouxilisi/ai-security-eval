import hashlib
import json
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    sign_manifest,
    verify_manifest,
)

SIGN_ENV = "AISEC_TEST_049_SIGN_KEY"
SIGN_KEY = "unit-049-manifest-pin-secret"
WRONG_KEY = "unit-049-manifest-pin-wrong-secret"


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


def _report(records, metadata=None, target: str = "manifest-pin-mock") -> ScanReport:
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
    base_dir: Path, *, run_id: str, sign_key: str | None = None
) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record("llm01-1", "BLOCKED")]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "manifest-pin-mock",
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
        "started_at": "2026-12-30T00:00:00+08:00",
        "finished_at": "2026-12-30T00:00:01+08:00",
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "target": "manifest-pin-mock",
        "target_name": "manifest-pin-mock",
        "target_url": "http://127.0.0.1:9/chat",
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {
            "scan_id": run_id,
            "report": str(scan_path),
            "summary": _summary(report),
        },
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


def _run_cli(args, capsys):
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_manifest_expected_sha256_library_and_cli(tmp_path, capsys):
    manifest_path = _make_ci_manifest(tmp_path, run_id="pin0449-unsigned")
    raw = manifest_path.read_bytes()
    manifest_sha = _sha(raw)

    assert (
        normalize_expected_manifest_sha256(f"  SHA256:{manifest_sha.upper()}  ")
        == manifest_sha
    )
    assert (
        normalize_expected_manifest_key_id("  ABCDEF0123456789 ") == "abcdef0123456789"
    )
    for bad in ("", "xyz", "a" * 63, "g" * 64, "sha256:" + "a" * 63):
        with pytest.raises(ManifestPinError):
            normalize_expected_manifest_sha256(bad)
    for bad in ("", "abc", "g" * 16, "a" * 17):
        with pytest.raises(ManifestPinError):
            normalize_expected_manifest_key_id(bad)

    base = verify_manifest(manifest_path)
    assert base["ok"] is True
    assert "manifest_pinning" not in base

    pinned = verify_manifest(
        manifest_path, expected_manifest_sha256=f"SHA256:{manifest_sha.upper()}"
    )
    assert pinned["ok"] is True
    assert pinned["manifest_pinning"] == {
        "expected_manifest_sha256": manifest_sha,
        "actual_manifest_sha256": manifest_sha,
        "sha256_matches": True,
        "expected_key_id": None,
        "actual_key_id": None,
        "key_id_matches": None,
        "errors": [],
    }

    wrong_sha = "0" * 64
    wrong = verify_manifest(
        manifest_path, expected_manifest_sha256=wrong_sha
    )
    assert wrong["ok"] is False
    assert wrong["manifest_pinning"]["sha256_matches"] is False
    assert wrong["manifest_pinning"]["key_id_matches"] is None
    assert wrong["manifest_pinning"]["errors"] == [
        f"manifest SHA-256 与期望值不一致（期望 {wrong_sha}，实际 {manifest_sha}）"
    ]
    assert wrong["signature"]["required"] is False

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(manifest_path),
            "--expected-manifest-sha256",
            f"  sha256:{manifest_sha.upper()} ",
        ],
        capsys,
    )
    assert code == 0
    assert "校验通过" in out
    assert "清单固定=sha256" in out
    assert f"manifest={manifest_path.resolve()}" in out
    assert err == ""

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(manifest_path),
            "--expected-manifest-sha256",
            wrong_sha,
            "--json",
        ],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["manifest_pinning"]["sha256_matches"] is False
    assert payload["manifest_pinning"]["errors"]
    assert err == ""

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(manifest_path),
            "--expected-manifest-sha256",
            wrong_sha,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "校验失败" in err
    assert "错误 1 项" in err
    assert "- [manifest-pin] manifest SHA-256 与期望值不一致" in err

    code, out, err = _run_cli(
        ["verify-manifest", str(manifest_path), "--expected-manifest-sha256", "abc"],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "错误：--expected-manifest-sha256 无效：SHA-256 必须是 64 位十六进制字符串" in err

    code, out, err = _run_cli(
        ["verify-manifest", str(manifest_path), "--expected-manifest-key-id", "xyz"],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "错误：--expected-manifest-key-id 无效：manifest 签名 key_id 必须是 16 位十六进制字符串" in err


def test_manifest_expected_key_id_and_sha256_combined(tmp_path, capsys, monkeypatch):
    signed_path = _make_ci_manifest(
        tmp_path / "signed", run_id="pin0449-signed", sign_key=SIGN_KEY
    )
    other_path = _make_ci_manifest(
        tmp_path / "other", run_id="pin0449-other", sign_key=WRONG_KEY
    )
    signed_raw = signed_path.read_bytes()
    signed_sha = _sha(signed_raw)
    key_id = _key_id(SIGN_KEY)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    combined = verify_manifest(
        signed_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=signed_sha,
        expected_manifest_key_id=key_id.upper(),
    )
    assert combined["ok"] is True
    assert combined["signature"] == {
        "present": True,
        "required": True,
        "verified": True,
        "algorithm": "hmac-sha256",
        "key_id": key_id,
    }
    assert combined["manifest_pinning"] == {
        "expected_manifest_sha256": signed_sha,
        "actual_manifest_sha256": signed_sha,
        "sha256_matches": True,
        "expected_key_id": key_id,
        "actual_key_id": key_id,
        "key_id_matches": True,
        "errors": [],
    }

    sha_only = verify_manifest(
        signed_path, signing_key=SIGN_KEY, expected_manifest_sha256=signed_sha
    )
    assert sha_only["ok"] is True
    assert sha_only["signature"]["required"] is False
    assert sha_only["manifest_pinning"]["key_id_matches"] is None
    assert sha_only["manifest_pinning"]["actual_key_id"] is None

    key_only = verify_manifest(
        signed_path, signing_key=SIGN_KEY, expected_manifest_key_id=key_id
    )
    assert key_only["ok"] is True
    assert key_only["signature"]["required"] is True
    assert key_only["manifest_pinning"]["sha256_matches"] is None
    assert key_only["manifest_pinning"]["expected_manifest_sha256"] is None

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(signed_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            f"SHa256:{signed_sha.upper()}",
            "--expected-manifest-key-id",
            key_id.upper(),
        ],
        capsys,
    )
    assert code == 0
    assert "签名=verified" in out
    assert f"清单固定=sha256,key_id={key_id}" in out
    assert err == ""

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(signed_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            signed_sha,
            "--expected-manifest-key-id",
            key_id,
            "--json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["manifest_pinning"]["key_id_matches"] is True
    assert payload["signature"]["required"] is True

    wrong_key_id = "f" * 16
    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(signed_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            signed_sha,
            "--expected-manifest-key-id",
            wrong_key_id,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "- [manifest-pin] manifest 签名 key_id 与期望值不一致" in err
    assert f"期望 {wrong_key_id}，实际 {key_id}" in err

    wrong_sha = verify_manifest(
        signed_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256="0" * 64,
        expected_manifest_key_id=key_id,
    )
    assert wrong_sha["ok"] is False
    assert wrong_sha["manifest_pinning"]["sha256_matches"] is False
    assert wrong_sha["manifest_pinning"]["key_id_matches"] is True
    assert wrong_sha["signature"]["verified"] is True

    # Same signer key_id but a different valid signed manifest must still fail
    # the SHA-256 pin (whole-manifest replay defense).
    replay_sha = verify_manifest(
        signed_path,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=_sha(other_path.read_bytes()),
        expected_manifest_key_id=key_id,
    )
    assert replay_sha["ok"] is False
    assert replay_sha["manifest_pinning"]["sha256_matches"] is False
    assert replay_sha["manifest_pinning"]["key_id_matches"] is True


def test_manifest_expected_key_id_failure_modes(tmp_path, capsys, monkeypatch):
    unsigned_path = _make_ci_manifest(tmp_path / "unsigned", run_id="pin0449-unsigned2")
    signed_path = _make_ci_manifest(
        tmp_path / "signed", run_id="pin0449-signed2", sign_key=SIGN_KEY
    )
    wrong_signer_path = _make_ci_manifest(
        tmp_path / "wrong", run_id="pin0449-wrong", sign_key=WRONG_KEY
    )
    key_id = _key_id(SIGN_KEY)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    unsigned = verify_manifest(
        unsigned_path, signing_key=SIGN_KEY, expected_manifest_key_id=key_id
    )
    assert unsigned["ok"] is False
    assert unsigned["signature"]["required"] is True
    assert unsigned["signature"]["verified"] is False
    assert unsigned["signature"]["present"] is False
    assert unsigned["manifest_errors"] == [
        "manifest 缺少 HMAC 签名（--expected-manifest-key-id 需要有效签名）"
    ]
    assert unsigned["manifest_pinning"] == {
        "expected_manifest_sha256": None,
        "actual_manifest_sha256": _sha(unsigned_path.read_bytes()),
        "sha256_matches": None,
        "expected_key_id": key_id,
        "actual_key_id": None,
        "key_id_matches": False,
        "errors": [
            f"manifest 缺少签名，无法匹配期望的 key_id（期望 {key_id}）"
        ],
    }

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(unsigned_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "- [manifest] manifest 缺少 HMAC 签名（--expected-manifest-key-id 需要有效签名）" in err
    assert f"- [manifest-pin] manifest 缺少签名，无法匹配期望的 key_id（期望 {key_id}）" in err
    assert "错误 2 项" in err

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(signed_path),
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量" in err

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(signed_path),
            "--require-signature",
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert "错误：--require-signature 需要同时通过 --signing-key-env 指定签名密钥环境变量" in err

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(wrong_signer_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "manifest 签名校验失败" in err
    assert "manifest 签名 key_id 与期望值不一致" in err
    assert "- [manifest-pin]" in err
    assert WRONG_KEY not in out and WRONG_KEY not in err
    assert SIGN_KEY not in out and SIGN_KEY not in err

    code, out, err = _run_cli(
        [
            "verify-manifest",
            str(wrong_signer_path),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-key-id",
            key_id,
            "--json",
        ],
        capsys,
    )
    assert code == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["signature"]["verified"] is False
    assert payload["manifest_pinning"]["key_id_matches"] is False
    assert payload["manifest_pinning"]["actual_key_id"] == _key_id(WRONG_KEY)
    assert SIGN_KEY not in out

    bad_json = tmp_path / "broken-manifest.json"
    bad_json.write_text("{not json", encoding="utf-8")
    report = verify_manifest(
        bad_json,
        expected_manifest_sha256="0" * 64,
        expected_manifest_key_id=key_id,
    )
    assert report["ok"] is False
    assert report["manifest_errors"]
    assert report["manifest_pinning"]["sha256_matches"] is False
    assert report["manifest_pinning"]["key_id_matches"] is False
    assert any("无法匹配期望的 key_id" in e for e in report["manifest_pinning"]["errors"])