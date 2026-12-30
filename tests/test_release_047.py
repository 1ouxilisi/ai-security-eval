import hashlib
import json
import shutil
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.lineage import (
    LINEAGE_ROOT_SNAPSHOT_INDEX,
    LINEAGE_ROOT_SNAPSHOT_SIGNATURE,
    LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA,
    LineageSnapshotSigningError,
    sign_lineage_snapshot,
    snapshot_index_signature_payload,
    verify_lineage_snapshot,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest

SIGN_ENV = "AISEC_TEST_047_SIGN_KEY"
SIGN_KEY = "unit-047-lineage-index-sign-secret"
WRONG_KEY = "unit-047-lineage-index-wrong-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _report(records, metadata=None, target: str = "lineage-index-mock") -> ScanReport:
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
        "target": "lineage-index-mock",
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
        "target": "lineage-index-mock",
        "target_name": "lineage-index-mock",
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
        tmp_path / "base", run_id="ind-base", sign_key=sign_key
    )
    root = _make_ci_manifest(
        tmp_path / "root",
        run_id="ind-root",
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
    from aisec_eval.bundling import verify_bundle

    vrep = verify_bundle(
        embedded,
        signing_key=sign_key,
        require_lineage_signature=sign_key is not None,
        check_lineage=True,
        extract_lineage=exported,
    )
    assert vrep["ok"] is True
    return exported


def test_sign_snapshot_library_and_cli(tmp_path, capsys, monkeypatch):
    exported = _embed_and_extract(tmp_path)
    original_index = (exported / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes()
    index_sha = _sha(original_index)

    signed = sign_lineage_snapshot(exported, SIGN_KEY)
    assert signed["ok"] is True
    assert signed["root"] == str(exported.resolve())
    assert signed["index_sha256"] == index_sha
    assert signed["source_count"] == 1 and signed["file_count"] == 2
    assert signed["schema_version"] == LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA
    assert signed["signature_file"] == str(
        (exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).resolve()
    )
    key_id = hashlib.sha256(SIGN_KEY.encode("utf-8")).hexdigest()[:16]
    assert signed["signature"]["algorithm"] == "hmac-sha256"
    assert signed["signature"]["key_id"] == key_id
    assert len(signed["signature"]["value"]) == 64
    assert (exported / LINEAGE_ROOT_SNAPSHOT_INDEX).read_bytes() == original_index
    sig_raw = (exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).read_bytes()
    assert SIGN_KEY.encode("utf-8") not in sig_raw
    sig_obj = json.loads(sig_raw.decode("utf-8"))
    assert set(sig_obj) == {
        "schema_version",
        "algorithm",
        "key_id",
        "index_sha256",
        "source_count",
        "file_count",
        "value",
    }
    assert sig_obj["schema_version"] == LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA
    assert sig_obj["index_sha256"] == index_sha
    assert not list(exported.glob(".lineage-snapshot.sig.*"))

    report = verify_lineage_snapshot(
        exported,
        signing_key=SIGN_KEY,
        require_signature=True,
        require_index_signature=True,
    )
    assert report["ok"] is True
    assert report["checked"] == 1 and report["verified"] == 1
    assert report["errors"] == [] and report["warnings"] == []
    index_sig = report["index_signature"]
    assert index_sig["present"] is True and index_sig["required"] is True
    assert index_sig["verified"] is True
    assert index_sig["algorithm"] == "hmac-sha256"
    assert index_sig["key_id"] == key_id
    assert index_sig["index_sha256"] == index_sha
    assert index_sig["schema_version"] == LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA
    assert index_sig["errors"] == []

    unsigned_view = verify_lineage_snapshot(exported)
    assert unsigned_view["ok"] is True
    assert unsigned_view["index_signature"]["present"] is True
    assert unsigned_view["index_signature"]["verified"] is None
    assert any("快照索引：签名未验证" in item for item in unsigned_view["warnings"])

    no_key_required = verify_lineage_snapshot(
        exported, require_index_signature=True
    )
    assert no_key_required["ok"] is False
    assert any(
        "未提供签名密钥" in err
        for err in no_key_required["index_signature"]["errors"]
    )

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    rc = main(["sign-lineage-snapshot", str(exported), "--signing-key-env", SIGN_ENV, "--json"])
    captured = capsys.readouterr()
    assert rc == 0 and SIGN_KEY not in captured.out + captured.err
    data = json.loads(captured.out)
    assert data["ok"] is True and data["index_sha256"] == index_sha
    assert data["signature"]["key_id"] == key_id

    rc = main(["sign-lineage-snapshot", str(exported), "--signing-key-env", SIGN_ENV])
    captured = capsys.readouterr()
    assert rc == 0
    assert "已签名来源链快照：来源=1/1 文件=2" in captured.out
    assert f"key_id={key_id}" in captured.out
    assert f"签名文件={exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE}" in captured.out
    assert SIGN_KEY not in captured.out + captured.err

    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-lineage-signature",
            "--require-index-signature",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0 and SIGN_KEY not in captured.out + captured.err
    data = json.loads(captured.out)
    assert data["ok"] is True
    assert data["index_signature"]["verified"] is True
    assert data["sources"][0]["signature"]["verified"] is True

    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-index-signature",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "索引签名=verified" in captured.out
    assert captured.err == ""

    rc = main(["verify-lineage-snapshot", str(exported)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "索引签名=未验证" in captured.out
    assert "快照索引：签名未验证" in captured.err and SIGN_KEY not in captured.err

    rc = main(
        ["verify-lineage-snapshot", str(exported), "--require-index-signature"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "--require-index-signature 需要同时通过 --signing-key-env" in captured.err

    with pytest.raises(SystemExit) as exc:
        main(["verify-lineage-snapshot", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--require-index-signature" in help_text

    with pytest.raises(SystemExit) as exc:
        main(["sign-lineage-snapshot", "--help"])
    assert exc.value.code == 0
    assert "--signing-key-env" in capsys.readouterr().out


def test_sign_snapshot_usage_and_invalid_snapshot(tmp_path, capsys, monkeypatch):
    missing = tmp_path / "missing"
    rc = main(["sign-lineage-snapshot", str(missing), "--signing-key-env", SIGN_ENV])
    captured = capsys.readouterr()
    assert rc == 2 and "不存在或不是目录" in captured.err

    not_dir = tmp_path / "not-dir"
    not_dir.write_text("x", encoding="utf-8")
    rc = main(["sign-lineage-snapshot", str(not_dir), "--signing-key-env", SIGN_ENV])
    assert rc == 2 and "不是目录" in capsys.readouterr().err

    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(LineageSnapshotSigningError, match="拒绝签名"):
        sign_lineage_snapshot(empty, SIGN_KEY)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    rc = main(["sign-lineage-snapshot", str(empty), "--signing-key-env", SIGN_ENV])
    captured = capsys.readouterr()
    assert rc == 1
    assert "来源链快照签名失败" in captured.err
    assert not (empty / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).exists()

    with pytest.raises(LineageSnapshotSigningError, match="签名密钥不能为空"):
        sign_lineage_snapshot(empty, "")

    exported = _embed_and_extract(tmp_path / "valid")
    rc = main(["sign-lineage-snapshot", str(exported)])
    captured = capsys.readouterr()
    assert rc == 2 and "--signing-key-env" in captured.err

    rc = main(
        ["sign-lineage-snapshot", str(exported), "--signing-key-env", "AISEC_047_NOT_SET"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "未设置或为空（来源链快照签名密钥）" in captured.err

    tampered = tmp_path / "tampered"
    shutil.copytree(exported, tampered)
    artifact = (
        tampered
        / "lineage"
        / "sources"
        / "0001"
        / "scan-ind-base.json"
    )
    assert artifact.is_file()
    original = artifact.read_bytes()
    artifact.write_bytes(original.replace(b"ind-base", b"ind-bxse", 1))
    with pytest.raises(LineageSnapshotSigningError, match="拒绝签名"):
        sign_lineage_snapshot(tampered, SIGN_KEY)
    rc = main(
        ["sign-lineage-snapshot", str(tampered), "--signing-key-env", SIGN_ENV]
    )
    captured = capsys.readouterr()
    assert rc == 1 and "来源链快照签名失败" in captured.err
    assert not (tampered / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).exists()


def test_snapshot_index_signature_fail_closed(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    exported = _embed_and_extract(tmp_path, sign_key=None)
    signed = sign_lineage_snapshot(exported, SIGN_KEY)
    sig_path = exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE
    valid_sig = json.loads(sig_path.read_text(encoding="utf-8"))

    wrong_key_report = verify_lineage_snapshot(
        exported,
        signing_key=WRONG_KEY,
        require_signature=True,
        require_index_signature=True,
    )
    assert wrong_key_report["ok"] is False
    assert wrong_key_report["index_signature"]["verified"] is False
    assert any(
        "快照索引签名校验失败（索引可能被篡改或密钥不匹配）" in err
        for err in wrong_key_report["index_signature"]["errors"]
    )
    assert all(
        item["signature"]["present"] is False for item in wrong_key_report["sources"]
    )
    assert WRONG_KEY not in json.dumps(wrong_key_report, ensure_ascii=False)

    wrong_env = "AISEC_TEST_047_WRONG_KEY"
    monkeypatch.setenv(wrong_env, WRONG_KEY)
    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            wrong_env,
            "--require-index-signature",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.out)
    assert data["ok"] is False and data["index_signature"]["verified"] is False
    assert data["index_signature"]["errors"]
    assert WRONG_KEY not in captured.out + captured.err

    index_path = exported / LINEAGE_ROOT_SNAPSHOT_INDEX
    raw_index = index_path.read_bytes()
    index_path.write_bytes(raw_index.replace(b'"sources"', b'"sources" ', 1))
    try:
        tampered_index = verify_lineage_snapshot(
            exported, signing_key=SIGN_KEY, require_index_signature=True
        )
        assert tampered_index["ok"] is False
        assert tampered_index["index_signature"]["verified"] is False
        assert any(
            "index_sha256 与当前索引不一致" in err
            for err in tampered_index["index_signature"]["errors"]
        )
    finally:
        index_path.write_bytes(raw_index)

    def verify_with_sig(obj, **kwargs):
        sig_path.write_text(json.dumps(obj), encoding="utf-8")
        return verify_lineage_snapshot(exported, **kwargs)

    mutations = [
        ({**valid_sig, "algorithm": "sha256"}, "不支持的快照索引签名算法"),
        ({**valid_sig, "key_id": ""}, "key_id 非法"),
        ({**valid_sig, "index_sha256": "0" * 64}, "index_sha256 与当前索引不一致"),
        ({**valid_sig, "source_count": 99}, "source_count 与当前快照不一致"),
        ({**valid_sig, "file_count": 99}, "file_count 与当前快照不一致"),
        ({**valid_sig, "value": "0" * 64}, "快照索引签名校验失败"),
        ({**valid_sig, "extra": 1}, "字段集合非法"),
        ({**valid_sig, "schema_version": "bad"}, "schema_version 非法"),
        ({**valid_sig, "source_count": True}, "source_count 非法"),
        ({**valid_sig, "value": "not-hex"}, "value 非法"),
        ([1, 2], "顶层必须是 JSON 对象"),
    ]
    for mutated, expected in mutations:
        report = verify_with_sig(
            mutated, signing_key=SIGN_KEY, require_index_signature=True
        )
        assert report["ok"] is False, mutated
        assert any(expected in err for err in report["index_signature"]["errors"]), (
            mutated,
            report["index_signature"]["errors"],
        )

    sig_path.write_text("{not-json", encoding="utf-8")
    bad_json = verify_lineage_snapshot(exported, signing_key=SIGN_KEY)
    assert bad_json["ok"] is False
    assert any("不是有效 JSON" in err for err in bad_json["index_signature"]["errors"])
    sig_path.write_text(json.dumps(valid_sig), encoding="utf-8")

    sig_path.unlink()
    missing = verify_lineage_snapshot(
        exported, signing_key=SIGN_KEY, require_index_signature=True
    )
    assert missing["ok"] is False
    assert any(
        "缺少索引签名" in err for err in missing["index_signature"]["errors"]
    )
    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-index-signature",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "- [index-signature] 来源链快照缺少索引签名" in captured.err

    sig_path.mkdir()
    try:
        not_file = verify_lineage_snapshot(exported, signing_key=SIGN_KEY)
        assert not_file["ok"] is False
        assert any(
            "不是普通文件" in err for err in not_file["index_signature"]["errors"]
        )
    finally:
        sig_path.rmdir()

    assert snapshot_index_signature_payload(
        index_sha256=signed["index_sha256"],
        source_count=signed["source_count"],
        file_count=signed["file_count"],
    ) == snapshot_index_signature_payload(
        index_sha256=signed["index_sha256"],
        source_count=signed["source_count"],
        file_count=signed["file_count"],
    )


def test_snapshot_index_signature_empty_snapshot_and_resign(tmp_path, capsys, monkeypatch):
    empty = tmp_path / "empty-valid"
    empty.mkdir()
    (empty / LINEAGE_ROOT_SNAPSHOT_INDEX).write_text(
        json.dumps({"schema_version": "aisec-lineage-snapshot/1", "sources": []}),
        encoding="utf-8",
    )
    signed = sign_lineage_snapshot(empty, SIGN_KEY)
    assert signed["source_count"] == 0 and signed["file_count"] == 0
    report = verify_lineage_snapshot(
        empty, signing_key=SIGN_KEY, require_index_signature=True
    )
    assert report["ok"] is True
    assert report["checked"] == 0 and report["verified"] == 0
    assert report["index_signature"]["verified"] is True
    assert report["index_signature"]["index_sha256"] == signed["index_sha256"]
    assert report["errors"] == [] and report["warnings"] == []

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    rc = main(
        [
            "verify-lineage-snapshot",
            str(empty),
            "--signing-key-env",
            SIGN_ENV,
            "--require-index-signature",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "来源链快照校验通过：来源=0/0 文件=0" in captured.out
    assert "索引签名=verified" in captured.out

    rc = main(
        [
            "sign-lineage-snapshot",
            str(empty),
            "--signing-key-env",
            SIGN_ENV,
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "已签名来源链快照：来源=0/0 文件=0" in captured.out
    sig_path = empty / LINEAGE_ROOT_SNAPSHOT_SIGNATURE
    first = json.loads(sig_path.read_text(encoding="utf-8"))

    monkeypatch.setenv(SIGN_ENV, WRONG_KEY)
    rc = main(
        [
            "sign-lineage-snapshot",
            str(empty),
            "--signing-key-env",
            SIGN_ENV,
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0 and WRONG_KEY not in captured.out + captured.err
    second = json.loads(sig_path.read_text(encoding="utf-8"))
    assert second["key_id"] != first["key_id"]
    assert second["value"] != first["value"]

    ok_new = verify_lineage_snapshot(
        empty, signing_key=WRONG_KEY, require_index_signature=True
    )
    assert ok_new["ok"] is True and ok_new["index_signature"]["verified"] is True
    old_key = verify_lineage_snapshot(
        empty, signing_key=SIGN_KEY, require_index_signature=True
    )
    assert old_key["ok"] is False
    assert old_key["index_signature"]["verified"] is False
    assert not list(empty.glob(".lineage-snapshot.sig.*"))