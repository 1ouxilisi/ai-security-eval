import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import (
    ManifestPinError,
    sign_manifest,
    verify_manifest,
)

SIGN_ENV = "AISEC_TEST_050_SIGN_KEY"
SIGN_KEY = "unit-050-bundle-manifest-pin-secret"
OTHER_KEY = "unit-050-bundle-manifest-pin-other-secret"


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


def _report(records, metadata=None, target: str = "bundle-manifest-pin-mock") -> ScanReport:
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
    verdicts=(("llm01-1", "BLOCKED"),),
    baseline_provenance: dict | None = None,
) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record(lab_id, verdict) for lab_id, verdict in verdicts]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": "bundle-manifest-pin-mock",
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
        "target": "bundle-manifest-pin-mock",
        "target_name": "bundle-manifest-pin-mock",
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


def _make_bundle(
    tmp_path: Path,
    label: str,
    *,
    sign_key: str | None = None,
    baseline_provenance: dict | None = None,
    bundle_name: str | None = None,
    embed_lineage: bool = False,
    check_lineage: bool = False,
    require_lineage_signature: bool = False,
):
    manifest_path = _make_ci_manifest(
        tmp_path / f"{label}-artifacts",
        run_id=f"pinbundle-{label}",
        sign_key=sign_key,
        baseline_provenance=baseline_provenance,
    )
    bundle_path = tmp_path / (bundle_name or f"{label}.zip")
    if check_lineage or embed_lineage or require_lineage_signature:
        created = create_bundle(
            manifest_path,
            bundle_path,
            signing_key=sign_key,
            check_lineage=check_lineage or embed_lineage,
            embed_lineage=embed_lineage,
            require_lineage_signature=require_lineage_signature,
        )
    else:
        created = create_bundle(manifest_path, bundle_path)
    assert created["ok"] is True
    return manifest_path, bundle_path


def _repack_zip(source: Path, target: Path) -> None:
    with zipfile.ZipFile(source, "r") as src, zipfile.ZipFile(
        target, "w", compression=zipfile.ZIP_DEFLATED
    ) as dst:
        for info in src.infolist():
            data = b"" if info.is_dir() else src.read(info.filename)
            zi = zipfile.ZipInfo(info.filename, date_time=(2026, 1, 2, 3, 4, 6))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = info.external_attr
            dst.writestr(zi, data)


def _run_cli(args, capsys):
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_verify_bundle_manifest_sha_pin_repack_and_cli(tmp_path, capsys):
    manifest_path, bundle = _make_bundle(
        tmp_path, "sha", sign_key=SIGN_KEY
    )
    manifest_sha = _sha(manifest_path.read_bytes())
    bundle_sha = _sha(bundle.read_bytes())

    # Default behavior (no pin args) is unchanged.
    base = verify_bundle(bundle, require_status="passed")
    assert base["ok"] is True
    assert "manifest_pinning" not in base
    assert "manifest_pinning" not in base["manifest"]

    # Library-level pin accepts the same normalized SHA forms as verify-manifest.
    pinned = verify_bundle(
        bundle,
        require_status="passed",
        expected_manifest_sha256=f"  SHA256:{manifest_sha.upper()}  ",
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
    assert pinned["manifest"]["manifest_pinning"] == pinned["manifest_pinning"]
    assert pinned["signature"]["present"] is True
    assert pinned["signature"]["verified"] is None
    assert pinned["signature"]["required"] is False
    assert any("签名未验证" in warning for warning in pinned["warnings"])

    # The pinned value identifies the embedded manifest bytes, matching a
    # standalone verify-manifest run on the source manifest.
    direct = verify_manifest(
        manifest_path, expected_manifest_sha256=manifest_sha
    )
    assert direct["ok"] is True
    assert direct["manifest_sha256"] == manifest_sha

    # Repackaging changes archive bytes but preserves the logical manifest
    # identity: whole-bundle pinning fails while manifest pinning still passes.
    repacked = tmp_path / "repacked.zip"
    _repack_zip(bundle, repacked)
    repacked_sha = _sha(repacked.read_bytes())
    assert repacked_sha != bundle_sha
    whole_pin_failed = verify_bundle(repacked, expected_sha256=bundle_sha)
    assert whole_pin_failed["ok"] is False
    assert whole_pin_failed["expected_sha256_match"] is False
    assert "manifest_pinning" not in whole_pin_failed
    repacked_pin_ok = verify_bundle(
        repacked, expected_manifest_sha256=manifest_sha
    )
    assert repacked_pin_ok["ok"] is True
    assert repacked_pin_ok["bundle_sha256"] == repacked_sha
    assert repacked_pin_ok["manifest_pinning"]["sha256_matches"] is True

    # Wrong SHA fails closed in both library and CLI (JSON and text modes).
    wrong_sha = "0" * 64
    wrong = verify_bundle(bundle, expected_manifest_sha256=wrong_sha)
    assert wrong["ok"] is False
    assert wrong["manifest_pinning"]["sha256_matches"] is False
    assert wrong["manifest_pinning"]["key_id_matches"] is None
    assert wrong["manifest_pinning"]["errors"] == [
        "manifest SHA-256 与期望值不一致"
        f"（期望 {wrong_sha}，实际 {manifest_sha}）"
    ]
    assert wrong["manifest"]["ok"] is False

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--require-status",
            "passed",
            "--expected-manifest-sha256",
            f"sha256:{manifest_sha.upper()}",
            "--json",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["manifest_pinning"]["sha256_matches"] is True
    assert payload["manifest_pinning"]["key_id_matches"] is None
    assert SIGN_KEY not in out and SIGN_KEY not in err

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--require-status",
            "passed",
            "--expected-manifest-sha256",
            manifest_sha,
        ],
        capsys,
    )
    assert code == 0
    assert "bundle 校验通过：" in out
    assert "清单固定=sha256" in out
    assert "警告：" in err and "签名未验证" in err

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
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

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--expected-manifest-sha256",
            wrong_sha,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "bundle 校验失败：" in err
    assert "错误 1 项" in err
    assert "- [manifest-pin] manifest SHA-256 与期望值不一致" in err
    assert "（期望 " in err and "，实际 " in err

    # Invalid pin formats fail as usage errors (exit 2), both library and CLI.
    for bad in ("", "xyz", "a" * 63, "sha256:" + "g" * 64):
        with pytest.raises(ManifestPinError):
            verify_bundle(bundle, expected_manifest_sha256=bad)
        code, out, err = _run_cli(
            ["verify-bundle", str(bundle), "--expected-manifest-sha256", bad],
            capsys,
        )
        assert code == 2
        assert out == ""
        assert "错误：--expected-manifest-sha256 无效：" in err

    assert SIGN_KEY not in err


def test_verify_bundle_manifest_key_id_pin_matrix(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    manifest_path, bundle = _make_bundle(
        tmp_path, "keyid", sign_key=SIGN_KEY
    )
    manifest_sha = _sha(manifest_path.read_bytes())
    key_id = _key_id(SIGN_KEY)
    other_key_id = _key_id(OTHER_KEY)

    # Pinning key id implies signature verification and requires the signing key.
    signed_only = verify_bundle(
        bundle,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=f"  {key_id.upper()}  ",
    )
    assert signed_only["ok"] is True
    assert signed_only["manifest_pinning"] == {
        "expected_manifest_sha256": None,
        "actual_manifest_sha256": manifest_sha,
        "sha256_matches": None,
        "expected_key_id": key_id,
        "actual_key_id": key_id,
        "key_id_matches": True,
        "errors": [],
    }
    assert signed_only["signature"]["required"] is True
    assert signed_only["signature"]["verified"] is True
    assert signed_only["manifest"]["signature"]["required"] is True

    both = verify_bundle(
        bundle,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=manifest_sha,
        expected_manifest_key_id=key_id,
    )
    assert both["ok"] is True
    assert both["manifest_pinning"]["sha256_matches"] is True
    assert both["manifest_pinning"]["key_id_matches"] is True
    assert both["manifest_pinning"]["errors"] == []

    # CLI text and JSON modes expose the combined pin summary.
    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--require-status",
            "passed",
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            f"sha256:{manifest_sha.upper()}",
            "--expected-manifest-key-id",
            key_id.upper(),
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["manifest_pinning"]["key_id_matches"] is True
    assert payload["signature"]["verified"] is True
    assert SIGN_KEY not in out and SIGN_KEY not in err

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--require-status",
            "passed",
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            manifest_sha,
            "--expected-manifest-key-id",
            key_id.upper(),
        ],
        capsys,
    )
    assert code == 0
    assert "bundle 校验通过：" in out
    assert "签名=verified" in out
    assert f"清单固定=sha256,key_id={key_id}" in out
    assert err == ""

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 0
    assert f"清单固定=key_id={key_id}" in out
    assert "sha256,key_id" not in out

    # Expected key id of another signer fails even though the signature verifies.
    wrong_key_id = verify_bundle(
        bundle,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=other_key_id,
    )
    assert wrong_key_id["ok"] is False
    assert wrong_key_id["signature"]["verified"] is True
    assert wrong_key_id["manifest_pinning"]["key_id_matches"] is False
    assert wrong_key_id["manifest_pinning"]["errors"] == [
        "manifest 签名 key_id 与期望值不一致"
        f"（期望 {other_key_id}，实际 {key_id}）"
    ]

    # Wrong signing key fails signature verification; pin match alone cannot
    # turn the bundle report into ok because manifest_errors still fail closed.
    wrong_key = verify_bundle(
        bundle,
        signing_key=OTHER_KEY,
        expected_manifest_key_id=key_id,
    )
    assert wrong_key["ok"] is False
    assert wrong_key["signature"]["verified"] is False
    assert wrong_key["manifest_pinning"]["key_id_matches"] is True
    assert any("签名校验失败" in msg for msg in wrong_key["manifest"]["manifest_errors"])

    # Missing signature fails closed with a key-id-specific manifest error and
    # a pin error, both surfaced by the CLI text output/count.
    unsigned_manifest, unsigned_bundle = _make_bundle(tmp_path, "unsigned")
    missing_sig = verify_bundle(
        unsigned_bundle,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=key_id,
    )
    assert missing_sig["ok"] is False
    assert missing_sig["signature"]["required"] is True
    assert missing_sig["signature"]["verified"] is False
    assert missing_sig["manifest_pinning"]["actual_key_id"] is None
    assert missing_sig["manifest_pinning"]["key_id_matches"] is False
    assert missing_sig["manifest"]["manifest_errors"] == [
        "manifest 缺少 HMAC 签名（--expected-manifest-key-id 需要有效签名）"
    ]
    assert missing_sig["manifest_pinning"]["errors"] == [
        f"manifest 缺少签名，无法匹配期望的 key_id（期望 {key_id}）"
    ]

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(unsigned_bundle),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "bundle 校验失败：" in err
    assert "错误 2 项" in err
    assert "- [manifest] manifest 缺少 HMAC 签名" in err
    assert "- [manifest-pin] manifest 缺少签名，无法匹配期望的 key_id" in err
    assert SIGN_KEY not in err

    # Missing --signing-key-env is a usage error (exit 2) before bundle checks.
    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--expected-manifest-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 2
    assert out == ""
    assert err.strip() == (
        "错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量"
    )

    # Replay against a second bundle validly signed by the SAME key: only the
    # pinned logical identity distinguishes the manifests.
    other_manifest, other_bundle = _make_bundle(
        tmp_path, "other", sign_key=SIGN_KEY
    )
    other_sha = _sha(other_manifest.read_bytes())
    assert other_sha != manifest_sha
    assert _key_id(SIGN_KEY) == key_id
    other_key_only = verify_bundle(
        other_bundle,
        signing_key=SIGN_KEY,
        expected_manifest_key_id=key_id,
    )
    assert other_key_only["ok"] is True
    replay_blocked = verify_bundle(
        other_bundle,
        signing_key=SIGN_KEY,
        expected_manifest_sha256=manifest_sha,
        expected_manifest_key_id=key_id,
    )
    assert replay_blocked["ok"] is False
    assert replay_blocked["manifest_pinning"]["sha256_matches"] is False
    assert replay_blocked["manifest_pinning"]["key_id_matches"] is True
    assert replay_blocked["manifest_pinning"]["errors"] == [
        "manifest SHA-256 与期望值不一致"
        f"（期望 {manifest_sha}，实际 {other_sha}）"
    ]

    # Invalid key-id formats: library raises ManifestPinError, CLI exits 2.
    for bad in ("", "abc", "g" * 16, "a" * 17):
        with pytest.raises(ManifestPinError):
            verify_bundle(bundle, expected_manifest_key_id=bad)
        code, out, err = _run_cli(
            [
                "verify-bundle",
                str(bundle),
                "--signing-key-env",
                SIGN_ENV,
                "--expected-manifest-key-id",
                bad,
            ],
            capsys,
        )
        assert code == 2
        assert out == ""
        assert "错误：--expected-manifest-key-id 无效：" in err

    assert SIGN_KEY not in err


def test_verify_bundle_manifest_pin_composes_with_lineage(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base_manifest = _make_ci_manifest(
        tmp_path / "base-artifacts",
        run_id="pinbundle-chain-base",
        sign_key=SIGN_KEY,
    )
    root_manifest = _make_ci_manifest(
        tmp_path / "root-artifacts",
        run_id="pinbundle-chain-root",
        sign_key=SIGN_KEY,
        baseline_provenance=_provenance(base_manifest, signature_required=True),
    )
    bundle = tmp_path / "chain.zip"
    created = create_bundle(
        root_manifest,
        bundle,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert created["ok"] is True

    root_sha = _sha(root_manifest.read_bytes())
    key_id = _key_id(SIGN_KEY)
    report = verify_bundle(
        bundle,
        require_status="passed",
        signing_key=SIGN_KEY,
        expected_manifest_sha256=root_sha,
        expected_manifest_key_id=key_id,
        check_lineage=True,
        require_lineage_signature=True,
    )
    assert report["ok"] is True
    assert report["manifest_pinning"]["sha256_matches"] is True
    assert report["manifest_pinning"]["key_id_matches"] is True
    assert report["manifest_pinning"]["errors"] == []
    assert report["lineage_snapshot"]["used"] is True
    assert report["lineage"]["checked"] == report["lineage"]["verified"] >= 1
    assert report["lineage"]["errors"] == []
    # Only the embedded top-level manifest is pinned; nested source reports
    # do not acquire a fabricated manifest_pinning block.
    assert report["manifest"]["manifest_pinning"] == report["manifest_pinning"]
    assert "manifest_pinning" not in report["lineage"]["sources"][0]
    # Pinning does not break extraction of the embedded lineage snapshot.
    export_dir = tmp_path / "exported-lineage"
    exported = verify_bundle(
        bundle,
        require_status="passed",
        signing_key=SIGN_KEY,
        expected_manifest_sha256=root_sha,
        expected_manifest_key_id=key_id,
        check_lineage=True,
        require_lineage_signature=True,
        extract_lineage=export_dir,
    )
    assert exported["ok"] is True
    assert exported["lineage_extracted"]["source_count"] >= 1
    assert export_dir.joinpath("lineage-snapshot.json").is_file()

    # A manifest SHA pin failure still fails the composed check with both
    # lineage ok and pin errors reported.
    wrong_sha = "0" * 64
    failed = verify_bundle(
        bundle,
        require_status="passed",
        signing_key=SIGN_KEY,
        expected_manifest_sha256=wrong_sha,
        expected_manifest_key_id=key_id,
        check_lineage=True,
        require_lineage_signature=True,
    )
    assert failed["ok"] is False
    assert failed["lineage"]["errors"] == []
    assert failed["lineage"]["checked"] == failed["lineage"]["verified"] >= 1
    assert failed["manifest_pinning"]["sha256_matches"] is False
    assert failed["manifest_pinning"]["key_id_matches"] is True

    code, out, err = _run_cli(
        [
            "verify-bundle",
            str(bundle),
            "--require-status",
            "passed",
            "--signing-key-env",
            SIGN_ENV,
            "--expected-manifest-sha256",
            root_sha,
            "--expected-manifest-key-id",
            key_id,
            "--check-lineage",
            "--require-lineage-signature",
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["manifest_pinning"]["sha256_matches"] is True
    assert payload["lineage"]["checked"] == payload["lineage"]["verified"] >= 1
    assert payload["lineage_snapshot"]["used"] is True
    assert SIGN_KEY not in out and SIGN_KEY not in err