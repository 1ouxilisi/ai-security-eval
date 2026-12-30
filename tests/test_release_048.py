import hashlib
import json
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.lineage import (
    LINEAGE_ROOT_SNAPSHOT_INDEX,
    LINEAGE_ROOT_SNAPSHOT_SIGNATURE,
    LineageSnapshotPinError,
    normalize_expected_index_key_id,
    normalize_expected_index_sha256,
    sign_lineage_snapshot,
    verify_lineage_snapshot,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest

SIGN_ENV = "AISEC_TEST_048_SIGN_KEY"
SIGN_KEY = "unit-048-lineage-index-pin-secret"
WRONG_KEY = "unit-048-lineage-index-pin-wrong-secret"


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


def _report(records, metadata=None, target: str = "lineage-pin-mock") -> ScanReport:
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
        "target": "lineage-pin-mock",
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
        "target": "lineage-pin-mock",
        "target_name": "lineage-pin-mock",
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


def _embed_and_extract(tmp_path: Path, *, sign_key: str | None = SIGN_KEY):
    base = _make_ci_manifest(
        tmp_path / "base", run_id="pin-base", sign_key=sign_key
    )
    root = _make_ci_manifest(
        tmp_path / "root",
        run_id="pin-root",
        baseline_provenance=_provenance(base, signature_required=sign_key is not None),
    )
    embedded = tmp_path / "embedded.zip"
    report = create_bundle(
        root,
        embedded,
        signing_key=sign_key,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=sign_key is not None,
    )
    assert report["ok"] is True
    exported = tmp_path / "exported"
    vrep = verify_bundle(
        embedded,
        signing_key=sign_key,
        require_lineage_signature=sign_key is not None,
        check_lineage=True,
        extract_lineage=exported,
    )
    assert vrep["ok"] is True
    return exported


def _run_cli(args, capsys):
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_snapshot_expected_sha256_library_and_cli(tmp_path, capsys, monkeypatch):
    exported = _embed_and_extract(tmp_path, sign_key=None)
    index_sha = _sha((exported / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes())

    assert normalize_expected_index_sha256(
        f"  SHA256:{index_sha.upper()}  "
    ) == index_sha
    assert normalize_expected_index_key_id("  ABCDEF0123456789 ") == "abcdef0123456789"
    for bad in ("", "abc", "g" * 64, "0" * 63, 123):
        with pytest.raises(LineageSnapshotPinError):
            normalize_expected_index_sha256(bad)  # type: ignore[arg-type]
    for bad in ("", "abc", "g" * 16, "0" * 15, None):
        with pytest.raises(LineageSnapshotPinError):
            normalize_expected_index_key_id(bad)  # type: ignore[arg-type]

    baseline = verify_lineage_snapshot(exported)
    assert baseline["ok"] is True
    assert "index_pinning" not in baseline

    pinned = verify_lineage_snapshot(exported, expected_index_sha256=index_sha)
    assert pinned["ok"] is True
    assert pinned["errors"] == [] and pinned["warnings"] == []
    pin = pinned["index_pinning"]
    assert pin["expected_index_sha256"] == index_sha
    assert pin["actual_index_sha256"] == index_sha
    assert pin["sha256_matches"] is True
    assert pin["expected_key_id"] is None
    assert pin["actual_key_id"] is None
    assert pin["key_id_matches"] is None
    assert pin["errors"] == []

    wrong_sha = "0" * 64
    mismatch = verify_lineage_snapshot(exported, expected_index_sha256=wrong_sha)
    assert mismatch["ok"] is False
    assert mismatch["index_pinning"]["sha256_matches"] is False
    assert any(
        "快照索引 SHA-256 与期望值不一致" in err
        and wrong_sha in err
        and index_sha in err
        for err in mismatch["index_pinning"]["errors"]
    )
    assert mismatch["index_signature"]["present"] is False

    with pytest.raises(LineageSnapshotPinError, match="64 位十六进制"):
        verify_lineage_snapshot(exported, expected_index_sha256="not-a-sha")

    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--expected-index-sha256",
            f"sha256:{index_sha.upper()}",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert "来源链快照校验通过" in out
    assert "索引固定=sha256" in out

    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--expected-index-sha256",
            wrong_sha,
            "--json",
        ],
        capsys,
    )
    assert code == 1
    data = json.loads(out)
    assert data["ok"] is False
    assert data["index_pinning"]["sha256_matches"] is False
    assert data["index_pinning"]["expected_index_sha256"] == wrong_sha

    code, out, err = _run_cli(
        ["verify-lineage-snapshot", str(exported), "--expected-index-sha256", wrong_sha],
        capsys,
    )
    assert code == 1 and out == ""
    assert "来源链快照校验失败" in err
    assert "- [index-pin] 快照索引 SHA-256 与期望值不一致" in err

    code, out, err = _run_cli(
        ["verify-lineage-snapshot", str(exported), "--expected-index-sha256", "xyz"],
        capsys,
    )
    assert code == 2 and out == ""
    assert "错误：--expected-index-sha256 无效：SHA-256 必须是 64 位十六进制字符串" in err

    code, out, err = _run_cli(
        ["verify-lineage-snapshot", str(exported), "--expected-index-key-id", "xyz"],
        capsys,
    )
    assert code == 2 and out == ""
    assert "错误：--expected-index-key-id 无效：索引签名 key_id 必须是 16 位十六进制字符串" in err


def test_snapshot_expected_key_id_trust_anchor(tmp_path, capsys, monkeypatch):
    exported = _embed_and_extract(tmp_path)
    index_sha = _sha((exported / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes())
    signed = sign_lineage_snapshot(exported, SIGN_KEY)
    key_id = signed["signature"]["key_id"]
    assert key_id == _key_id(SIGN_KEY)

    report = verify_lineage_snapshot(
        exported,
        signing_key=SIGN_KEY,
        expected_index_sha256=index_sha,
        expected_index_key_id=key_id,
    )
    assert report["ok"] is True
    assert report["index_signature"]["required"] is True
    assert report["index_signature"]["verified"] is True
    assert report["index_signature"]["key_id"] == key_id
    pin = report["index_pinning"]
    assert pin["sha256_matches"] is True
    assert pin["expected_key_id"] == key_id
    assert pin["actual_key_id"] == key_id
    assert pin["key_id_matches"] is True
    assert pin["errors"] == []

    code, out, err = _run_cli(
        ["verify-lineage-snapshot", str(exported), "--json"], capsys
    )
    assert code == 0 and out
    # Default JSON shape is unchanged when no pin flags are given.
    assert "index_pinning" not in json.loads(out)

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-index-sha256",
            index_sha,
            "--expected-index-key-id",
            key_id.upper(),
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert "索引签名=verified" in out
    assert f"索引固定=sha256,key_id={key_id}" in out
    assert SIGN_KEY not in out

    wrong_key_id = "f" * 16
    wrong_pin = verify_lineage_snapshot(
        exported,
        signing_key=SIGN_KEY,
        expected_index_key_id=wrong_key_id,
    )
    assert wrong_pin["ok"] is False
    assert wrong_pin["index_pinning"]["key_id_matches"] is False
    assert any(
        "key_id 与期望值不一致" in err and wrong_key_id in err and key_id in err
        for err in wrong_pin["index_pinning"]["errors"]
    )

    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-index-key-id",
            wrong_key_id,
        ],
        capsys,
    )
    assert code == 1 and out == ""
    assert "- [index-pin] 快照索引签名 key_id 与期望值不一致" in err
    assert SIGN_KEY not in err

    no_key = verify_lineage_snapshot(
        exported, expected_index_key_id=key_id
    )
    assert no_key["ok"] is False
    assert no_key["index_signature"]["required"] is True
    assert no_key["index_signature"]["verified"] is None
    assert any("未提供签名密钥" in err for err in no_key["index_signature"]["errors"])

    monkeypatch.delenv(SIGN_ENV)
    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--expected-index-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 2 and out == ""
    assert (
        "错误：--expected-index-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量"
        in err
    )

    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--require-index-signature",
            "--expected-index-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 2 and out == ""
    assert (
        "错误：--require-index-signature 与 --expected-index-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量"
        in err
    )

    monkeypatch.setenv(SIGN_ENV, WRONG_KEY)
    wrong_sig = verify_lineage_snapshot(
        exported,
        signing_key=WRONG_KEY,
        expected_index_key_id=key_id,
    )
    assert wrong_sig["ok"] is False
    assert wrong_sig["index_signature"]["verified"] is False
    assert wrong_sig["index_pinning"]["key_id_matches"] is True
    assert any(
        "快照索引签名校验失败" in err
        for err in wrong_sig["index_signature"]["errors"]
    )
    code, out, err = _run_cli(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--expected-index-key-id",
            key_id,
        ],
        capsys,
    )
    assert code == 1 and out == ""
    assert "- [index-signature] 快照索引签名校验失败" in err
    assert WRONG_KEY not in err and WRONG_KEY not in out

    unsigned = _embed_and_extract(tmp_path / "unsigned")
    unsigned_key_pin = verify_lineage_snapshot(
        unsigned,
        signing_key=SIGN_KEY,
        expected_index_key_id=key_id,
    )
    assert unsigned_key_pin["ok"] is False
    assert unsigned_key_pin["index_signature"]["required"] is True
    assert any(
        "缺少索引签名（--expected-index-key-id 需要有效索引签名）" in err
        for err in unsigned_key_pin["index_signature"]["errors"]
    )
    assert unsigned_key_pin["index_pinning"]["key_id_matches"] is False
    assert any(
        "快照缺少索引签名，无法匹配期望的 key_id" in err
        for err in unsigned_key_pin["index_pinning"]["errors"]
    )


def test_snapshot_pin_rejects_replayed_valid_snapshot(tmp_path):
    first = _embed_and_extract(tmp_path / "first")
    second = _embed_and_extract(tmp_path / "second")
    first_sha = _sha((first / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes())
    second_sha = _sha((second / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes())
    assert first_sha != second_sha
    first_signed = sign_lineage_snapshot(first, SIGN_KEY)
    second_signed = sign_lineage_snapshot(second, SIGN_KEY)
    assert first_signed["signature"]["key_id"] == second_signed["signature"]["key_id"]

    # Both snapshots are signed by the same trusted key and individually valid,
    # but only the first one is pinned by the out-of-band ticket.
    second_self = verify_lineage_snapshot(
        second, signing_key=SIGN_KEY, require_index_signature=True
    )
    assert second_self["ok"] is True

    replayed = verify_lineage_snapshot(
        second,
        signing_key=SIGN_KEY,
        expected_index_sha256=first_sha,
        expected_index_key_id=first_signed["signature"]["key_id"],
    )
    assert replayed["ok"] is False
    assert replayed["index_signature"]["verified"] is True
    assert replayed["index_pinning"]["key_id_matches"] is True
    assert replayed["index_pinning"]["sha256_matches"] is False
    assert any(
        "快照索引 SHA-256 与期望值不一致" in err and first_sha in err and second_sha in err
        for err in replayed["index_pinning"]["errors"]
    )

    # A different signer is rejected even when the snapshot index is replayed
    # under the pinned SHA-256 unless the pinned key_id is also respected.
    other_signed = sign_lineage_snapshot(second, WRONG_KEY)
    key_replayed = verify_lineage_snapshot(
        second,
        signing_key=WRONG_KEY,
        expected_index_sha256=second_sha,
        expected_index_key_id=first_signed["signature"]["key_id"],
    )
    assert other_signed["signature"]["key_id"] == _key_id(WRONG_KEY)
    assert other_signed["signature"]["key_id"] != first_signed["signature"]["key_id"]
    assert key_replayed["ok"] is False
    assert key_replayed["index_signature"]["verified"] is True
    assert key_replayed["index_pinning"]["sha256_matches"] is True
    assert key_replayed["index_pinning"]["key_id_matches"] is False
    assert any(
        "key_id 与期望值不一致" in err and _key_id(WRONG_KEY) in err
        for err in key_replayed["index_pinning"]["errors"]
    )

    # When the snapshot index is not readable, a pinned SHA-256 fails closed
    # without crashing and still reports the missing index file.
    broken = _embed_and_extract(tmp_path / "broken")
    index_path = broken / LINEAGE_ROOT_SNAPSHOT_INDEX
    index_path.unlink()
    missing_index = verify_lineage_snapshot(
        broken, expected_index_sha256=first_sha
    )
    assert missing_index["ok"] is False
    assert any("缺少 lineage-snapshot.json" in err for err in missing_index["errors"])