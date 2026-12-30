import hashlib
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.bundling import (
    BUNDLE_LINEAGE_INDEX_NAME,
    BundleError,
    create_bundle,
    verify_bundle,
)
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest, verify_manifest

SIGN_ENV = "AISEC_TEST_044_SIGN_KEY"
SIGN_KEY = "unit-044-embedded-lineage-secret"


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


def _chain(tmp_path: Path, label: str, *, levels: int = 1, filename: str | None = None):
    base, base_scan = _make_ci_manifest(
        tmp_path / f"{label}-base",
        run_id=f"{label}-base",
        filename=filename,
        sign_key=SIGN_KEY,
        verdicts=(("llm01-1", "BLOCKED"),),
    )
    parent = base
    parent_scan = base_scan
    for idx in range(1, levels):
        nxt, scan = _make_ci_manifest(
            tmp_path / f"{label}-mid{idx}",
            run_id=f"{label}-mid{idx}",
            filename=filename,
            sign_key=SIGN_KEY,
            baseline_provenance=_provenance(parent, signature_required=True),
        )
        parent, parent_scan = nxt, scan
    root, root_scan = _make_ci_manifest(
        tmp_path / f"{label}-root",
        run_id=f"{label}-root",
        filename=filename,
        baseline_provenance=_provenance(parent, signature_required=True),
    )
    return base, root, root_scan


def _rewrite_zip(path: Path, transform) -> None:
    with zipfile.ZipFile(path, "r") as zf:
        data = {info.filename: zf.read(info) for info in zf.infolist()}
    transform(data)
    tmp = path.with_name(path.stem + "-rewrite.zip")
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(data):
            zf.writestr(name, data[name])
    tmp.replace(path)


def test_embed_lineage_offline_roundtrip_and_default_unchanged(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    base, root, _ = _chain(tmp_path, "rt")
    base_dir = base.parent

    plain = tmp_path / "plain.zip"
    gated = tmp_path / "gated.zip"
    embedded = tmp_path / "embedded.zip"
    plain_report = create_bundle(root, plain)
    gated_report = create_bundle(
        root,
        gated,
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
    )
    embed_report = create_bundle(
        root,
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert plain_report["ok"] is True
    assert "lineage_snapshot" not in plain_report
    assert "lineage_snapshot" not in gated_report
    assert plain.read_bytes() == gated.read_bytes()
    assert embed_report["ok"] is True
    assert embed_report["lineage"]["checked"] == 1
    assert embed_report["lineage"]["verified"] == 1
    assert embed_report["lineage_snapshot"] == {
        "embedded": True,
        "schema_version": "aisec-lineage-snapshot/1",
        "source_count": 1,
        "file_count": 2,
    }
    assert embedded.read_bytes() != gated.read_bytes()
    names = {item["name"] for item in embed_report["entries"]}
    assert BUNDLE_LINEAGE_INDEX_NAME in names
    assert "lineage/sources/0001/manifest.json" in names
    assert "lineage/sources/0001/scan-rt-base.json" in names
    assert embed_report["entry_count"] == len(embed_report["entries"])
    assert sum(1 for name in names if name.startswith("lineage/")) == 2

    # Basic verification without --check-lineage still passes and validates snapshot structure.
    basic = verify_bundle(embedded, require_status="passed")
    assert basic["ok"] is True
    assert "lineage" not in basic
    assert basic["lineage_snapshot"] == {
        "present": True,
        "used": False,
        "source_count": 1,
        "file_count": 2,
    }
    assert basic["checked"] == basic["passed"] == embed_report["manifest_report"]["checked"]

    # Remove the original source directory entirely; embedded snapshot must verify offline.
    rc = main([
        "bundle",
        str(root),
        "--output",
        str(tmp_path / "cli-embedded.zip"),
        "--check-lineage",
        "--embed-lineage",
        "--require-lineage-signature",
        "--signing-key-env",
        SIGN_ENV,
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["lineage_snapshot"]["embedded"] is True
    assert payload["lineage_snapshot"]["source_count"] == 1
    assert (tmp_path / "cli-embedded.zip").read_bytes() == embedded.read_bytes()

    rc = main([
        "bundle",
        str(root),
        "--output",
        str(tmp_path / "text-embedded.zip"),
        "--check-lineage",
        "--embed-lineage",
        "--signing-key-env",
        SIGN_ENV,
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "bundle 已生成" in out and "来源链=1/1" in out and "内嵌来源链=1" in out

    shutil.rmtree(base_dir)
    assert not base.exists()
    offline = verify_bundle(
        embedded,
        require_status="passed",
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
    )
    assert offline["ok"] is True
    assert offline["lineage"]["checked"] == 1
    assert offline["lineage"]["verified"] == 1
    assert offline["lineage"]["errors"] == []
    assert offline["lineage_snapshot"]["used"] is True
    source = offline["lineage"]["sources"][0]
    assert source["ok"] is True
    assert source["resolved_manifest"] == (
        f"{embedded.resolve()}!lineage/sources/0001/manifest.json"
    )
    assert offline["manifest"]["lineage"] == offline["lineage"]

    # CLI verify from an unrelated cwd after sources are gone uses embedded snapshot.
    rc = main([
        "verify-bundle",
        str(embedded),
        "--require-status",
        "passed",
        "--check-lineage",
        "--require-lineage-signature",
        "--signing-key-env",
        SIGN_ENV,
        "--json",
    ])
    assert rc == 0
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["ok"] is True
    assert verify_payload["lineage_snapshot"]["used"] is True
    assert verify_payload["lineage"]["verified"] == 1

    rc = main([
        "verify-bundle",
        str(embedded),
        "--check-lineage",
        "--signing-key-env",
        SIGN_ENV,
    ])
    assert rc == 0
    out = capsys.readouterr().out
    assert "来源链=1/1" in out and "来源链快照=已使用" in out

    rc = main(["verify-bundle", str(embedded)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "来源链快照=未使用" in out


def test_embed_lineage_three_levels_duplicate_basenames_and_root_precedence(
    tmp_path, capsys
):
    # Every directory uses manifest.json: basename collisions must not break resolution.
    base, root, _ = _chain(tmp_path, "tri", levels=2, filename="manifest.json")
    embedded = tmp_path / "tri.zip"
    created = create_bundle(
        root,
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert created["ok"] is True
    assert created["lineage_snapshot"]["source_count"] == 2
    assert created["lineage_snapshot"]["file_count"] == 5
    assert created["lineage"]["checked"] == 2

    # Delete all external source/manifest directories.
    for name in ("tri-base", "tri-mid1"):
        shutil.rmtree(tmp_path / name)
    assert not base.exists()
    ok = verify_bundle(
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
        lineage_max_depth=2,
    )
    assert ok["ok"] is True
    assert ok["lineage_snapshot"]["used"] is True
    assert ok["lineage"]["checked"] == 2
    assert ok["lineage"]["verified"] == 2
    assert [item["resolved_manifest"] for item in ok["lineage"]["sources"]] == [
        f"{embedded.resolve()}!lineage/sources/0001/manifest.json",
        f"{embedded.resolve()}!lineage/sources/0002/manifest.json",
    ]
    assert [item["role"] for item in ok["lineage"]["sources"]] == ["baseline", "baseline"]

    too_deep = verify_bundle(
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
        lineage_max_depth=1,
    )
    assert too_deep["ok"] is False
    assert any("来源链深度超过上限 1" in err for err in too_deep["lineage"]["errors"])
    # Snapshot validation itself succeeds; lineage depth is enforced by the embedded chain.
    assert too_deep["lineage_snapshot"]["used"] is True

    # An explicit lineage_root overrides the embedded snapshot and must resolve externally.
    empty_root = tmp_path / "empty-root"
    empty_root.mkdir()
    override = verify_bundle(
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
        lineage_root=empty_root,
    )
    assert override["ok"] is False
    assert override["lineage_snapshot"]["used"] is False
    assert override["lineage"]["root"] == str(empty_root.resolve())
    assert any("来源清单不存在" in err for err in override["lineage"]["errors"])


def test_embedded_snapshot_tamper_extra_entries_and_index_forgery_fail(tmp_path):
    base, root, _ = _chain(tmp_path, "tamper")
    embedded = tmp_path / "tamper.zip"
    created = create_bundle(
        root,
        embedded,
        signing_key=SIGN_KEY,
        check_lineage=True,
        embed_lineage=True,
        require_lineage_signature=True,
    )
    assert created["ok"] is True

    # 1) Tamper an embedded source artifact: snapshot hash check + lineage must fail.
    tampered = tmp_path / "tampered-artifact.zip"
    shutil.copyfile(embedded, tampered)
    _rewrite_zip(
        tampered,
        lambda data: data.__setitem__(
            "lineage/sources/0001/scan-tamper-base.json",
            data["lineage/sources/0001/scan-tamper-base.json"] + b" ",
        ),
    )
    result = verify_bundle(
        tampered,
        signing_key=SIGN_KEY,
        check_lineage=True,
        require_lineage_signature=True,
    )
    assert result["ok"] is False
    assert any("不一致" in err for err in result["bundle_errors"])
    assert result["lineage"]["verified"] == 0
    assert any("产物校验失败" in err for err in result["lineage"]["errors"])

    # Basic verification without --check-lineage also rejects the snapshot mismatch.
    basic = verify_bundle(tampered)
    assert basic["ok"] is False
    assert basic["lineage_snapshot"]["used"] is False
    assert any("不一致" in err for err in basic["bundle_errors"])

    # 2) Extra unlisted entry under the reserved lineage prefix.
    extra = tmp_path / "extra.zip"
    shutil.copyfile(embedded, extra)
    _rewrite_zip(
        extra,
        lambda data: data.__setitem__("lineage/sources/0001/extra.txt", b"extra"),
    )
    result = verify_bundle(extra, check_lineage=True)
    assert result["ok"] is False
    assert any("未声明的条目" in err for err in result["bundle_errors"])

    # 3) Drop the snapshot index but keep lineage files -> unlisted archive entries.
    dropped = tmp_path / "dropped.zip"
    shutil.copyfile(embedded, dropped)
    _rewrite_zip(dropped, lambda data: data.pop(BUNDLE_LINEAGE_INDEX_NAME))
    result = verify_bundle(dropped, check_lineage=True)
    assert result["ok"] is False
    assert "lineage_snapshot" not in result
    assert any("额外条目" in err for err in result["bundle_errors"])

    # 4) Malformed snapshot index metadata is rejected without crashing.
    bad_index = tmp_path / "bad-index.zip"
    shutil.copyfile(embedded, bad_index)

    def _corrupt_index(data):
        obj = json.loads(data[BUNDLE_LINEAGE_INDEX_NAME].decode("utf-8"))
        obj["sources"][0]["role"] = "bogus"
        data[BUNDLE_LINEAGE_INDEX_NAME] = (
            json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")

    _rewrite_zip(bad_index, _corrupt_index)
    result = verify_bundle(bad_index)
    assert result["ok"] is False
    assert any("role 非法" in err for err in result["bundle_errors"])

    # 5) Rewriting the snapshot index to bless a modified source manifest still cannot
    # bypass the root manifest provenance SHA-256 pin (fails closed).
    forged = tmp_path / "forged-index.zip"
    shutil.copyfile(embedded, forged)

    def _forge(data):
        changed = data["lineage/sources/0001/manifest.json"] + b"\n"
        data["lineage/sources/0001/manifest.json"] = changed
        new_sha = _sha(changed)
        obj = json.loads(data[BUNDLE_LINEAGE_INDEX_NAME].decode("utf-8"))
        src = obj["sources"][0]
        src["manifest_sha256"] = new_sha
        for item in src["files"]:
            if item["path"] == src["manifest_path"]:
                item["size"] = len(changed)
                item["sha256"] = new_sha
        data[BUNDLE_LINEAGE_INDEX_NAME] = (
            json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8")

    _rewrite_zip(forged, _forge)
    result = verify_bundle(forged, check_lineage=True)
    assert result["ok"] is False
    assert result["lineage"]["verified"] == 0
    assert result["lineage"]["errors"]


def test_embed_lineage_empty_provenance_and_option_limits(tmp_path, capsys):
    manifest, _ = _make_ci_manifest(tmp_path / "plain", run_id="no-lineage")
    out = tmp_path / "empty-snapshot.zip"
    report = create_bundle(
        manifest, out, check_lineage=True, embed_lineage=True, max_entries=20
    )
    assert report["ok"] is True
    assert report["lineage"]["checked"] == 0
    assert report["lineage_snapshot"] == {
        "embedded": True,
        "schema_version": "aisec-lineage-snapshot/1",
        "source_count": 0,
        "file_count": 0,
    }
    assert report["entry_count"] == 3
    verified = verify_bundle(out, check_lineage=True)
    assert verified["ok"] is True
    assert verified["lineage_snapshot"] == {
        "present": True,
        "used": True,
        "source_count": 0,
        "file_count": 0,
    }
    assert verified["lineage"]["checked"] == 0
    assert verified["lineage"]["verified"] == 0

    # Limit accounting includes snapshot entries and bytes.
    with pytest.raises(BundleError, match="条目数超过上限"):
        create_bundle(
            manifest,
            tmp_path / "too-many.zip",
            check_lineage=True,
            embed_lineage=True,
            max_entries=2,
        )
    with pytest.raises(BundleError, match="解压后大小超过上限"):
        create_bundle(
            manifest,
            tmp_path / "too-large.zip",
            check_lineage=True,
            embed_lineage=True,
            max_uncompressed_bytes=10,
        )
    assert not (tmp_path / "too-many.zip").exists()
    assert not (tmp_path / "too-large.zip").exists()
    exact_verify = verify_bundle(out, check_lineage=True, max_entries=3)
    assert exact_verify["ok"] is True
    limited_verify = verify_bundle(out, check_lineage=True, max_entries=2)
    assert limited_verify["ok"] is False
    assert any("条目数超过上限" in err for err in limited_verify["bundle_errors"])

    # Library and CLI option validation.
    with pytest.raises(BundleError, match="embed_lineage 需要同时启用 check_lineage"):
        create_bundle(manifest, tmp_path / "bad.zip", embed_lineage=True)
    assert main(["bundle", str(manifest), "--embed-lineage"]) == 2
    err = capsys.readouterr().err
    assert "--embed-lineage 需要同时指定 --check-lineage" in err
    assert main([
        "bundle",
        str(manifest),
        "--embed-lineage",
        "--lineage-root",
        str(tmp_path),
    ]) == 2
    assert not (tmp_path / "bad.zip").exists()

    with pytest.raises(SystemExit) as excinfo:
        main(["bundle", "--help"])
    assert excinfo.value.code == 0
    assert "--embed-lineage" in capsys.readouterr().out
    with pytest.raises(SystemExit) as excinfo:
        main(["verify-bundle", "--help"])
    assert excinfo.value.code == 0
    assert "内嵌" in capsys.readouterr().out


def test_embed_lineage_reserved_root_artifact_conflict(tmp_path):
    base, root, root_scan = _chain(tmp_path, "conflict")
    obj = json.loads(root.read_text(encoding="utf-8"))
    legacy_dir = root.parent
    new_path = legacy_dir / "lineage" / f"scan-{obj['run_id']}.json"
    new_path.parent.mkdir(parents=True, exist_ok=True)
    raw = root_scan.read_bytes()
    new_path.write_bytes(raw)
    record = {
        "path": str(new_path),
        "size": len(raw),
        "sha256": _sha(raw),
        "relative_path": f"lineage/scan-{obj['run_id']}.json",
    }
    obj["artifacts"]["merged"] = [record]
    obj["artifacts"]["shards"] = [record]
    obj["shards"] = [{"scan_id": obj["run_id"], "artifacts": [record]}]
    obj["merged"]["report"] = str(new_path)
    # Keep the baseline provenance pointing at the original base manifest.
    base_prov = obj["baseline_manifest"]
    assert verify_manifest(root)["ok"] is True
    # Root is unsigned; update its signature only if present (it is unsigned here).
    assert "signature" not in obj
    root.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")

    with pytest.raises(BundleError, match="保留名冲突"):
        create_bundle(
            root,
            tmp_path / "conflict.zip",
            check_lineage=True,
            embed_lineage=True,
        )
    assert not (tmp_path / "conflict.zip").exists()
    # Default non-embedded bundling still accepts that artifact path.
    default_bundle = tmp_path / "default.zip"
    plain = create_bundle(root, default_bundle)
    assert plain["ok"] is True
    assert verify_bundle(default_bundle)["ok"] is True
    # Sanity: the provenance was not accidentally invalidated.
    assert Path(base_prov["manifest"]).exists()