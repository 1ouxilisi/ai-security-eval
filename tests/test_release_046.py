import hashlib
import json
import shutil
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.lineage import verify_lineage_snapshot
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest

SIGN_ENV = "AISEC_TEST_046_SIGN_KEY"
SIGN_KEY = "unit-046-lineage-snapshot-verify-secret"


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


def _report(records, metadata=None, target: str = "lineage-snapshot-mock") -> ScanReport:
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
    filename: str | None = None,
    sign_key: str | None = None,
    verdicts=(("llm01-1", "BLOCKED"),),
    baseline_provenance: dict | None = None,
    target_name: str = "lineage-snapshot-mock",
    target_url: str = "http://127.0.0.1:9/chat",
) -> tuple[Path, Path]:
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
            "fingerprint": fp,
            "total_labs": 46,
            "selected_labs": len(records),
        },
    }
    report = _report(records, metadata, target=target_name)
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
        "target": target_name,
        "target_name": target_name,
        "target_url": target_url,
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


def _chain(tmp_path: Path, label: str, *, levels: int = 1, sign_key: str | None = SIGN_KEY):
    base, base_scan = _make_ci_manifest(
        tmp_path / f"{label}-base",
        run_id=f"{label}-base",
        sign_key=sign_key,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    parent = base
    parent_scan = base_scan
    for idx in range(1, levels):
        nxt, scan = _make_ci_manifest(
            tmp_path / f"{label}-mid{idx}",
            run_id=f"{label}-mid{idx}",
            sign_key=sign_key,
            baseline_provenance=_provenance(
                parent, signature_required=sign_key is not None
            ),
        )
        parent, parent_scan = nxt, scan
    root, root_scan = _make_ci_manifest(
        tmp_path / f"{label}-root",
        run_id=f"{label}-root",
        baseline_provenance=_provenance(
            parent, signature_required=sign_key is not None
        ),
    )
    return base, root, root_scan


def _embed_and_extract(
    tmp_path: Path, *, levels: int = 2, sign_key: str | None = SIGN_KEY
):
    base, root, _ = _chain(tmp_path, "snap", levels=levels, sign_key=sign_key)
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
    return base, root, embedded, exported, report, vrep


def test_verify_snapshot_signed_cli_and_library(tmp_path, capsys, monkeypatch):
    _, _, _, exported, _, _ = _embed_and_extract(tmp_path)
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    report = verify_lineage_snapshot(
        exported, signing_key=SIGN_KEY, require_signature=True
    )
    assert report["ok"] is True
    assert report["root"] == str(exported.resolve())
    assert report["index_file"] == str((exported / "lineage-snapshot.json").resolve())
    assert report["index_sha256"] == _sha((exported / "lineage-snapshot.json").read_bytes())
    assert report["schema_version"] == "aisec-lineage-snapshot/1"
    assert report["source_count"] == 2 and report["file_count"] == 5
    assert report["checked"] == 2 and report["verified"] == 2
    assert report["errors"] == [] and report["warnings"] == []
    sources = report["sources"]
    assert [item["id"] for item in sources] == ["0001", "0002"]
    assert [item["role"] for item in sources] == ["baseline", "baseline"]
    assert [item["depth"] for item in sources] == [1, 2]
    assert all(item["ok"] is True for item in sources)
    assert all(item["manifest_type"] == "ci" for item in sources)
    assert [item["run_id"] for item in sources] == ["snap-mid1", "snap-base"]
    assert [item["status"] for item in sources] == ["passed", "passed"]
    assert [item["file_count"] for item in sources] == [3, 2]
    assert all(
        item["checked"] == item["file_count"]
        and item["passed"] == item["file_count"]
        and item["failed"] == 0
        for item in sources
    )
    assert all(item["actual_manifest_sha256"] == item["manifest_sha256"] for item in sources)
    assert all(
        str(exported.resolve() / "lineage" / "sources") in item["resolved_manifest"]
        for item in sources
    )
    for item in sources:
        sig = item["signature"]
        assert sig["present"] is True and sig["required"] is True
        assert sig["verified"] is True and sig["key_id"]
        assert SIGN_KEY not in json.dumps(item, ensure_ascii=False)

    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-lineage-signature",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    data = json.loads(captured.out)
    assert data["ok"] is True and data["verified"] == 2 and data["file_count"] == 5
    assert data["errors"] == [] and data["warnings"] == []
    assert SIGN_KEY not in captured.out + captured.err

    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-lineage-signature",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "来源链快照校验通过：来源=2/2 文件=5 目录=" in captured.out
    assert captured.err == ""
    assert SIGN_KEY not in captured.out + captured.err

    unsigned_view = verify_lineage_snapshot(exported)
    assert unsigned_view["ok"] is True
    assert unsigned_view["verified"] == 2
    assert len(unsigned_view["warnings"]) == 2
    assert all("签名未验证" in warning for warning in unsigned_view["warnings"])
    assert all(item["signature"]["verified"] is None for item in unsigned_view["sources"])

    with pytest.raises(SystemExit) as exc:
        main(["verify-lineage-snapshot", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--signing-key-env" in help_text
    assert "--require-lineage-signature" in help_text


def test_verify_snapshot_usage_missing_index_and_missing_key(tmp_path, capsys):
    missing = tmp_path / "missing"
    rc = main(["verify-lineage-snapshot", str(missing)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "来源链快照目录不存在或不是目录" in captured.err

    not_dir = tmp_path / "not-dir"
    not_dir.write_text("x", encoding="utf-8")
    rc = main(["verify-lineage-snapshot", str(not_dir)])
    captured = capsys.readouterr()
    assert rc == 2 and "不是目录" in captured.err

    empty = tmp_path / "empty"
    empty.mkdir()
    report = verify_lineage_snapshot(empty)
    assert report["ok"] is False
    assert report["checked"] == 0 and report["verified"] == 0
    assert any("缺少 lineage-snapshot.json" in err for err in report["errors"])
    rc = main(["verify-lineage-snapshot", str(empty)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "- [snapshot] 来源链快照目录缺少 lineage-snapshot.json" in captured.err

    _, _, _, exported, _, _ = _embed_and_extract(tmp_path / "valid")
    rc = main(
        ["verify-lineage-snapshot", str(exported), "--require-lineage-signature"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "--require-lineage-signature 需要同时通过 --signing-key-env" in captured.err

    rc = main(
        [
            "verify-lineage-snapshot",
            str(exported),
            "--signing-key-env",
            "AISEC_TEST_046_ENV_NOT_SET",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "未设置或为空" in captured.err


def test_verify_snapshot_integrity_fail_closed(tmp_path, capsys):
    _, _, _, exported, _, _ = _embed_and_extract(tmp_path)

    def clone(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(exported, target)
        return target

    tampered_artifact = clone("tampered-artifact")
    artifact = tampered_artifact / "lineage" / "sources" / "0002" / "scan-snap-base.json"
    assert artifact.is_file()
    original = artifact.read_bytes()
    assert b"snap-base" in original
    artifact.write_bytes(original.replace(b"snap-base", b"snxp-base", 1))
    report = verify_lineage_snapshot(tampered_artifact)
    assert report["ok"] is False
    assert any("SHA-256 与声明不一致" in err for err in report["errors"])
    assert report["sources"][0]["ok"] is True
    assert report["sources"][1]["ok"] is False
    assert report["sources"][1]["artifact_errors"]
    assert any(
        "来源清单产物校验失败" in err for err in report["sources"][1]["errors"]
    )
    rc = main(["verify-lineage-snapshot", str(tampered_artifact)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "来源链快照校验失败" in captured.err
    assert "- [snapshot] 来源链快照目录条目 SHA-256 与声明不一致" in captured.err
    assert "- [source 0002] 来源清单产物校验失败" in captured.err

    extra = clone("extra")
    extra_file = extra / "lineage" / "sources" / "0001" / "extra.txt"
    extra_file.write_text("extra", encoding="utf-8")
    report = verify_lineage_snapshot(extra)
    assert report["ok"] is False
    assert any("未声明的条目" in err for err in report["errors"])

    missing = clone("missing")
    (missing / "lineage" / "sources" / "0001" / "manifest.json").unlink()
    report = verify_lineage_snapshot(missing)
    assert report["ok"] is False
    assert any("缺少文件" in err for err in report["errors"])

    corrupt = clone("corrupt-index")
    (corrupt / "lineage-snapshot.json").write_bytes(b"{not-json")
    report = verify_lineage_snapshot(corrupt)
    assert report["ok"] is False
    assert report["sources"] == [] and report["source_count"] == 0
    assert any("无法解析" in err for err in report["errors"])
    rc = main(["verify-lineage-snapshot", str(corrupt), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.out)
    assert data["ok"] is False and data["errors"]

    wrong_schema = clone("wrong-schema")
    index_path = wrong_schema / "lineage-snapshot.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["schema_version"] = "aisec-lineage-snapshot/999"
    index_path.write_text(json.dumps(index), encoding="utf-8")
    report = verify_lineage_snapshot(wrong_schema)
    assert report["ok"] is False
    assert any("schema_version" in err for err in report["errors"])


def test_verify_snapshot_checks_manifest_semantics_after_index_rehash(tmp_path, capsys):
    _, _, _, exported, _, _ = _embed_and_extract(tmp_path)
    target = tmp_path / "semantic"
    shutil.copytree(exported, target)
    manifest_path = target / "lineage" / "sources" / "0002" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["status"] = "passed"
    manifest["exit_code"] = 2
    manifest_raw = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    manifest_path.write_bytes(manifest_raw)
    new_sha = _sha(manifest_raw)

    index_path = target / "lineage-snapshot.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    source = next(item for item in index["sources"] if item["id"] == "0002")
    source["manifest_sha256"] = new_sha
    record = next(
        item for item in source["files"] if item["path"] == source["manifest_path"]
    )
    record["size"] = len(manifest_raw)
    record["sha256"] = new_sha
    index_path.write_text(
        json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    report = verify_lineage_snapshot(target)
    assert report["errors"] == []
    assert report["ok"] is False
    assert report["checked"] == 2 and report["verified"] == 1
    assert report["sources"][0]["ok"] is True
    failed = report["sources"][1]
    assert failed["ok"] is False
    assert failed["manifest_type"] == "ci"
    assert failed["manifest_errors"]
    assert any("status=passed" in err for err in failed["manifest_errors"])
    assert any("来源清单校验失败" in err for err in failed["errors"])
    rc = main(["verify-lineage-snapshot", str(target)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "- [source 0002] 来源清单校验失败" in captured.err


def test_verify_snapshot_signature_required_wrong_key_and_unsigned(tmp_path, capsys, monkeypatch):
    _, _, _, signed_exported, _, _ = _embed_and_extract(tmp_path / "signed")
    wrong_key = "wrong-046-secret"
    report = verify_lineage_snapshot(
        signed_exported, signing_key=wrong_key, require_signature=True
    )
    assert report["ok"] is False
    assert report["verified"] == 0
    assert all(item["ok"] is False for item in report["sources"])
    assert all(item["signature"]["verified"] is False for item in report["sources"])
    assert all(item["manifest_errors"] for item in report["sources"])
    assert wrong_key not in json.dumps(report, ensure_ascii=False)
    monkeypatch.setenv("AISEC_TEST_046_WRONG_KEY", wrong_key)
    rc = main(
        [
            "verify-lineage-snapshot",
            str(signed_exported),
            "--signing-key-env",
            "AISEC_TEST_046_WRONG_KEY",
            "--require-lineage-signature",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    data = json.loads(captured.out)
    assert data["ok"] is False and data["verified"] == 0
    assert wrong_key not in captured.out + captured.err

    _, _, _, unsigned_exported, _, _ = _embed_and_extract(
        tmp_path / "unsigned", sign_key=None
    )
    report = verify_lineage_snapshot(unsigned_exported)
    assert report["ok"] is True
    assert report["verified"] == 2 and report["warnings"] == []
    assert all(item["signature"]["present"] is False for item in report["sources"])
    assert all(item["signature"]["verified"] is None for item in report["sources"])

    report = verify_lineage_snapshot(
        unsigned_exported, signing_key=SIGN_KEY, require_signature=True
    )
    assert report["ok"] is False and report["verified"] == 0
    assert all(item["manifest_errors"] for item in report["sources"])

    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    rc = main(
        [
            "verify-lineage-snapshot",
            str(unsigned_exported),
            "--signing-key-env",
            SIGN_ENV,
            "--require-lineage-signature",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "来源链快照校验失败" in captured.err
    assert SIGN_KEY not in captured.out + captured.err


def test_verify_snapshot_accepts_empty_sources_and_rejects_bad_index_shape(tmp_path, capsys):
    empty_valid = tmp_path / "empty-valid"
    empty_valid.mkdir()
    (empty_valid / "lineage-snapshot.json").write_text(
        json.dumps({"schema_version": "aisec-lineage-snapshot/1", "sources": []}, indent=2),
        encoding="utf-8",
    )
    report = verify_lineage_snapshot(empty_valid)
    assert report["ok"] is True
    assert report["source_count"] == 0 and report["file_count"] == 0
    assert report["checked"] == 0 and report["verified"] == 0
    assert report["errors"] == [] and report["warnings"] == [] and report["sources"] == []
    rc = main(["verify-lineage-snapshot", str(empty_valid), "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    assert json.loads(captured.out)["ok"] is True
    rc = main(["verify-lineage-snapshot", str(empty_valid)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "来源链快照校验通过：来源=0/0 文件=0 目录=" in captured.out

    bad_shape = tmp_path / "bad-shape"
    bad_shape.mkdir()
    (bad_shape / "lineage-snapshot.json").write_text(
        json.dumps({"schema_version": "aisec-lineage-snapshot/1", "sources": {}}, indent=2),
        encoding="utf-8",
    )
    report = verify_lineage_snapshot(bad_shape)
    assert report["ok"] is False
    assert report["errors"]
    rc = main(["verify-lineage-snapshot", str(bad_shape)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "来源链快照校验失败" in captured.err
