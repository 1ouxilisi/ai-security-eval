import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import BundleError, create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_045_SIGN_KEY"
SIGN_KEY = "unit-045-lineage-extract-secret"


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


def _report(records, metadata=None, target: str = "lineage-extract-mock") -> ScanReport:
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
    target_name: str = "lineage-extract-mock",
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


def _chain(tmp_path: Path, label: str, *, levels: int = 1):
    base, base_scan = _make_ci_manifest(
        tmp_path / f"{label}-base",
        run_id=f"{label}-base",
        sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    parent = base
    parent_scan = base_scan
    for idx in range(1, levels):
        nxt, scan = _make_ci_manifest(
            tmp_path / f"{label}-mid{idx}",
            run_id=f"{label}-mid{idx}",
            sign_key=SIGN_KEY,
            baseline_provenance=_provenance(parent, signature_required=True),
        )
        parent, parent_scan = nxt, scan
    root, root_scan = _make_ci_manifest(
        tmp_path / f"{label}-root",
        run_id=f"{label}-root",
        baseline_provenance=_provenance(parent, signature_required=True),
    )
    return base, root, root_scan


def _embed_and_extract(tmp_path: Path, *, levels: int = 2):
    base, root, _ = _chain(tmp_path, "rt", levels=levels)
    embedded = tmp_path / "embedded.zip"
    report = create_bundle(
        root,
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert report["ok"] is True
    exported = tmp_path / "exported"
    vrep = verify_bundle(
        embedded,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
        check_lineage=True,
        extract_lineage=exported,
    )
    assert vrep["ok"] is True
    return base, root, embedded, exported, report, vrep


def test_extract_lineage_roundtrip_and_snapshot_root_reuse(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, root, embedded, exported, embed_report, vrep = _embed_and_extract(
        tmp_path, levels=2
    )
    assert embed_report["lineage_snapshot"]["source_count"] == 2
    assert embed_report["lineage_snapshot"]["file_count"] == 5
    assert vrep["lineage"]["checked"] == 2
    assert vrep["lineage"]["verified"] == 2
    info = vrep["lineage_extracted"]
    assert info == {
        "directory": str(exported.resolve()),
        "source_count": 2,
        "file_count": 5,
        "index_file": str(exported.resolve() / "lineage-snapshot.json"),
    }

    # 导出目录布局与归档内嵌快照字节完全一致，且无额外文件
    with zipfile.ZipFile(embedded, "r") as zf:
        snapshot_names = sorted(
            name
            for name in zf.namelist()
            if name == "lineage-snapshot.json" or name.startswith("lineage/")
        )
        for name in snapshot_names:
            assert (exported / name).read_bytes() == zf.read(name)
    extracted_files = sorted(
        path.relative_to(exported).as_posix()
        for path in exported.rglob("*")
        if path.is_file()
    )
    assert extracted_files == snapshot_names
    index = json.loads((exported / "lineage-snapshot.json").read_text(encoding="utf-8"))
    assert index["schema_version"] == "aisec-lineage-snapshot/1"
    assert len(index["sources"]) == 2

    # 删除原外部来源目录后，导出目录可直接作为 --lineage-root 快照根验真
    shutil.rmtree(base.parent)
    shutil.rmtree(tmp_path / "rt-mid1")
    rep = verify_manifest(
        root,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
        check_lineage=True,
        lineage_root=exported,
    )
    assert rep["ok"] is True
    lineage = rep["lineage"]
    assert lineage.get("root_snapshot") is True
    assert lineage["checked"] == 2
    assert lineage["verified"] == 2
    assert lineage["errors"] == []
    for source in lineage["sources"]:
        resolved = Path(source["resolved_manifest"])
        assert resolved.is_relative_to(exported.resolve())
        assert "/lineage/sources/" in source["resolved_manifest"].replace("\\", "/")

    # verify-bundle 显式传入导出目录作为 --lineage-root 同样识别快照根
    with_root = verify_bundle(
        embedded,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
        check_lineage=True,
        lineage_root=exported,
    )
    assert with_root["ok"] is True
    assert with_root["lineage_snapshot"]["used"] is False
    assert with_root["lineage"].get("root_snapshot") is True
    assert with_root["lineage"]["verified"] == 2

    # CLI verify-manifest 通过快照根离线验真并报告 root_snapshot
    code = main(
        [
            "verify-manifest",
            str(root),
            "--check-lineage",
            "--lineage-root",
            str(exported),
            "--require-lineage-signature",
            "--signing-key-env",
            SIGN_ENV,
            "--json",
        ]
    )
    captured = capsys.readouterr()
    cli_report = json.loads(captured.out)
    assert code == 0
    assert cli_report["ok"] is True
    assert cli_report["lineage"].get("root_snapshot") is True
    assert cli_report["lineage"]["verified"] == 2

    # 以导出快照根重新打包并内嵌，再次离线验真
    rebundled = tmp_path / "rebundled.zip"
    rebundle_report = create_bundle(
        root,
        rebundled,
        signing_key=SIGN_KEY,
        check_lineage=True,
        lineage_root=exported,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert rebundle_report["ok"] is True
    assert rebundle_report["lineage_snapshot"]["source_count"] == 2
    assert rebundle_report["lineage_snapshot"]["embedded"] is True
    verified = verify_bundle(
        rebundled,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
        check_lineage=True,
    )
    assert verified["ok"] is True
    assert verified["lineage_snapshot"]["used"] is True
    assert verified["lineage"]["checked"] == 2
    assert verified["lineage"]["verified"] == 2


def test_extract_cli_usage_errors_and_text_output(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, root, _ = _chain(tmp_path, "cli", levels=1)
    plain = tmp_path / "plain.zip"
    embedded = tmp_path / "embedded.zip"
    create_bundle(root, plain)
    create_bundle(
        root,
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )

    target = tmp_path / "plain-export"
    code = main(
        [
            "verify-bundle",
            str(plain),
            "--check-lineage",
            "--extract-lineage",
            str(target),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert not target.exists()
    assert "[lineage-extract]" in captured.err
    assert "bundle 不含可用的内嵌来源链快照" in captured.err

    code = main(
        ["verify-bundle", str(embedded), "--extract-lineage", str(target)]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "--check-lineage" in captured.err
    assert not target.exists()

    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--lineage-root",
            str(base.parent),
            "--extract-lineage",
            str(target),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "不能与 --lineage-root" in captured.err
    assert not target.exists()

    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--extract-lineage",
            "",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "目录不能为空" in captured.err

    target.mkdir()
    marker = target / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--extract-lineage",
            str(target),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "目标已存在" in captured.err
    assert marker.read_text(encoding="utf-8") == "keep"

    existing_file = tmp_path / "existing.bin"
    existing_file.write_bytes(b"x")
    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--extract-lineage",
            str(existing_file),
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert existing_file.read_bytes() == b"x"

    target2 = tmp_path / "exported"
    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--require-lineage-signature",
            "--signing-key-env",
            SIGN_ENV,
            "--extract-lineage",
            str(target2),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "来源链快照=已使用" in captured.out
    assert "已导出内嵌来源链=1" in captured.out
    assert f"目录={target2.resolve()}" in captured.out
    assert (target2 / "lineage-snapshot.json").is_file()

    target3 = tmp_path / "exported-json"
    code = main(
        [
            "verify-bundle",
            str(embedded),
            "--check-lineage",
            "--require-lineage-signature",
            "--signing-key-env",
            SIGN_ENV,
            "--extract-lineage",
            str(target3),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["ok"] is True
    assert payload["lineage_extracted"]["source_count"] == 1
    assert payload["lineage_extracted"]["file_count"] == 2

    with pytest.raises(BundleError):
        verify_bundle(embedded, extract_lineage=tmp_path / "direct-bad")
    with pytest.raises(BundleError):
        verify_bundle(
            embedded,
            check_lineage=True,
            lineage_root=base.parent,
            extract_lineage=tmp_path / "direct-bad",
        )


def test_snapshot_root_tamper_extra_missing_and_index_fail_closed(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, root, embedded, exported, _, _ = _embed_and_extract(tmp_path, levels=2)
    shutil.rmtree(base.parent)
    shutil.rmtree(tmp_path / "rt-mid1")

    def verify(export_root: Path):
        return verify_manifest(
            root,
            signing_key=SIGN_KEY,
            require_lineage_signature=True,
            check_lineage=True,
            lineage_root=export_root,
        )

    # 1) 篡改导出目录中的来源产物：快照目录校验失败并入 lineage.errors
    tampered = tmp_path / "tampered"
    shutil.copytree(exported, tampered)
    artifact = sorted(tampered.rglob("scan-*.json"))[0]
    artifact.write_bytes(artifact.read_bytes() + b"tamper")
    rep = verify(tampered)
    assert rep["ok"] is False
    assert rep["lineage"].get("root_snapshot") is True
    joined = "\n".join(rep["lineage"]["errors"])
    assert "来源链快照目录校验失败" in joined
    assert "SHA-256" in joined
    code = main(
        [
            "verify-manifest",
            str(root),
            "--check-lineage",
            "--lineage-root",
            str(tampered),
            "--require-lineage-signature",
            "--signing-key-env",
            SIGN_ENV,
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "[lineage]" in captured.err
    assert "来源链快照目录校验失败" in captured.err

    # 2) lineage/ 下多出未声明文件
    extra_dir = tmp_path / "extra"
    shutil.copytree(exported, extra_dir)
    (extra_dir / "lineage" / "sources" / "0001" / "extra.txt").write_text(
        "x", encoding="utf-8"
    )
    rep = verify(extra_dir)
    assert rep["ok"] is False
    assert any("未声明的条目" in err for err in rep["lineage"]["errors"])

    # 3) 缺少声明文件
    missing_dir = tmp_path / "missing"
    shutil.copytree(exported, missing_dir)
    victim = sorted(missing_dir.rglob("scan-*.json"))[0]
    victim.unlink()
    rep = verify(missing_dir)
    assert rep["ok"] is False
    assert any("缺少文件" in err for err in rep["lineage"]["errors"])

    # 4) 索引 JSON 损坏：fail-closed 不回退到普通目录探测
    bad_index = tmp_path / "bad-index"
    shutil.copytree(exported, bad_index)
    (bad_index / "lineage-snapshot.json").write_text("{not-json", encoding="utf-8")
    rep = verify(bad_index)
    assert rep["ok"] is False
    assert rep["lineage"].get("root_snapshot") is True
    assert any(
        "lineage-snapshot.json 无法解析" in err
        for err in rep["lineage"]["errors"]
    )
    assert rep["lineage"]["verified"] == 0

    # 5) 索引缺少某个来源条目：明确报快照目录缺少来源清单
    dropped = tmp_path / "dropped"
    shutil.copytree(exported, dropped)
    index_path = dropped / "lineage-snapshot.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    removed = index["sources"].pop()
    for item in removed["files"]:
        (dropped / item["path"]).unlink()
    index_path.write_text(
        json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    rep = verify(dropped)
    assert rep["ok"] is False
    assert rep["lineage"].get("root_snapshot") is True
    joined = "\n".join(rep["lineage"]["errors"])
    assert "来源链快照目录缺少来源清单（manifest_sha256=" in joined
    assert rep["lineage"]["verified"] == 0


def test_plain_lineage_root_without_index_keeps_legacy_probe(tmp_path):
    base, root, _ = _chain(tmp_path, "flat", levels=1)
    flat = tmp_path / "relocated"
    shutil.copytree(base.parent, flat)
    shutil.rmtree(base.parent)
    rep = verify_manifest(
        root,
        signing_key=SIGN_KEY,
        require_lineage_signature=True,
        check_lineage=True,
        lineage_root=flat,
    )
    assert rep["ok"] is True
    assert "root_snapshot" not in rep["lineage"]
    assert rep["lineage"]["checked"] == 1
    assert rep["lineage"]["verified"] == 1
    resolved = Path(rep["lineage"]["sources"][0]["resolved_manifest"])
    assert resolved.parent == flat.resolve()


def test_extract_lineage_help_exposed(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["verify-bundle", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--extract-lineage" in out
    assert "--check-lineage" in out