import hashlib
import io
import json
import warnings
import zipfile
from pathlib import Path

import pytest

from aisec_eval.bundling import (
    BUNDLE_MANIFEST_NAME,
    BundleError,
    create_bundle,
    verify_bundle,
)
from aisec_eval.cli import main
from aisec_eval.verification import sign_manifest, verify_manifest


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_for(path: Path, base: Path | None) -> dict:
    data = path.read_bytes()
    rec = {"path": str(path), "size": len(data), "sha256": _sha(data)}
    if base is not None:
        rec["relative_path"] = path.relative_to(base).as_posix()
    return rec


def _make_manifest(
    tmp_path: Path,
    *,
    run_id: str = "demo",
    relative: bool = True,
    nested: bool = False,
    status: str = "passed",
    exit_code: int | None = 0,
    signing_key: str | None = None,
    with_diff: bool = False,
):
    out = tmp_path / "out"
    out.mkdir(parents=True, exist_ok=True)
    artifact_dir = out / "artifacts" if nested else out
    artifact_dir.mkdir(parents=True, exist_ok=True)
    shard_id = f"{run_id}-s0"
    shard_file = artifact_dir / f"scan-{shard_id}.json"
    merged_file = artifact_dir / f"scan-{run_id}.json"
    diff_file = artifact_dir / f"diff-{run_id}.json"
    shard_file.write_text(json.dumps({"shard": shard_id}), encoding="utf-8")
    merged_file.write_text(json.dumps({"merged": run_id}), encoding="utf-8")
    diff_file.write_text(json.dumps({"diff": True}), encoding="utf-8")
    base = out if relative else None
    shard_rec = _record_for(shard_file, base)
    merged_rec = _record_for(merged_file, base)
    diff_rec = _record_for(diff_file, base) if with_diff else None
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": "0.21.0",
        "started_at": "2026-12-28T00:00:00+08:00",
        "finished_at": None if status == "running" else "2026-12-28T00:01:00+08:00",
        "status": status,
        "exit_code": exit_code,
        "formats": "json",
        "baseline": "reports/baseline.json" if with_diff else None,
        "steps": [{"name": "preflight", "ok": True, "skipped": True}],
        "shards": [{"scan_id": shard_id, "artifacts": [shard_rec]}],
        "artifacts": {
            "preflight": [],
            "shards": [shard_rec],
            "merged": [merged_rec],
            "diff": diff_rec,
        },
    }
    if signing_key is not None:
        manifest["signature"] = sign_manifest(manifest, signing_key)
    manifest_path = out / f"ci-{run_id}-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest_path, manifest, out


def _rewrite_zip(src: Path, dst: Path, entries: list[tuple[zipfile.ZipInfo, bytes]]) -> None:
    with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info, data in entries:
            zout.writestr(info, data)


def _read_zip_entries(src: Path) -> list[tuple[zipfile.ZipInfo, bytes]]:
    with zipfile.ZipFile(src) as zin:
        return [(info, zin.read(info)) for info in zin.infolist()]


def _csv_entries(entries: list[tuple[zipfile.ZipInfo, bytes]], data_by_name: dict[str, bytes]):
    return [(info, data_by_name.get(info.filename, data)) for info, data in entries]


def test_bundle_roundtrip_deterministic_and_extractable(tmp_path, capsys):
    manifest_path, manifest, out = _make_manifest(tmp_path)
    bundle1 = out / "ci-bundle-1.zip"
    bundle2 = out / "ci-bundle-2.zip"

    rc = main(["bundle", str(manifest_path), "--output", str(bundle1), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["run_id"] == "demo" and payload["status"] == "passed"
    assert payload["entry_count"] == 3
    assert [e["name"] for e in payload["entries"]] == [
        BUNDLE_MANIFEST_NAME,
        "scan-demo-s0.json",
        "scan-demo.json",
    ]
    assert payload["bundle_sha256"] == _sha(bundle1.read_bytes())
    assert payload["bundle_size"] == bundle1.stat().st_size

    rc = main(["bundle", str(manifest_path), "--output", str(bundle2), "--json"])
    assert rc == 0
    capsys.readouterr()
    assert bundle1.read_bytes() == bundle2.read_bytes()

    rc = main([
        "verify-bundle", str(bundle1),
        "--expected-sha256", "sha256:" + payload["bundle_sha256"],
        "--require-status", "passed", "--json",
    ])
    assert rc == 0
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_payload["ok"] is True
    assert verify_payload["expected_sha256_match"] is True
    assert verify_payload["checked"] == verify_payload["passed"] == 2
    assert verify_payload["signature"]["present"] is False
    assert verify_payload["manifest"]["ok"] is True

    # Extract with the standard library and verify with verify-manifest.
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    with zipfile.ZipFile(bundle1) as zf:
        zf.extractall(extracted)
    assert (extracted / BUNDLE_MANIFEST_NAME).read_bytes() == manifest_path.read_bytes()
    extracted_report = verify_manifest(extracted / BUNDLE_MANIFEST_NAME, require_status="passed")
    assert extracted_report["ok"] is True
    assert extracted_report["manifest_sha256"] == payload["manifest_sha256"]


def test_bundle_default_output_and_text_output(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path)
    rc = main(["bundle", str(manifest_path)])
    assert rc == 0
    text = capsys.readouterr().out
    default_bundle = out / "ci-demo-manifest-bundle.zip"
    assert default_bundle.is_file()
    assert "bundle 已生成" in text and "sha256=" in text and "status=passed" in text

    rc = main(["verify-bundle", str(default_bundle), "--require-status", "passed"])
    assert rc == 0
    assert "bundle 校验通过" in capsys.readouterr().out


def test_bundle_signed_manifest_roundtrip_wrong_key_and_warnings(tmp_path, capsys, monkeypatch):
    manifest_path, _, out = _make_manifest(tmp_path, signing_key="bundle-secret")
    monkeypatch.setenv("AISEC_BUNDLE_KEY", "bundle-secret")
    bundle_path = out / "signed.zip"

    rc = main([
        "bundle", str(manifest_path), "--output", str(bundle_path),
        "--signing-key-env", "AISEC_BUNDLE_KEY", "--require-signature", "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["signature"]["verified"] is True
    with zipfile.ZipFile(bundle_path) as zf:
        embedded = json.loads(zf.read(BUNDLE_MANIFEST_NAME))
    assert embedded["signature"]["algorithm"] == "hmac-sha256"

    rc = main([
        "verify-bundle", str(bundle_path), "--require-status", "passed",
        "--signing-key-env", "AISEC_BUNDLE_KEY", "--require-signature", "--json",
    ])
    assert rc == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["ok"] is True
    assert verified["signature"]["verified"] is True

    monkeypatch.setenv("AISEC_BUNDLE_KEY", "wrong-secret")
    rc = main([
        "verify-bundle", str(bundle_path), "--signing-key-env", "AISEC_BUNDLE_KEY",
        "--require-signature", "--json",
    ])
    assert rc == 1
    bad = json.loads(capsys.readouterr().out)
    assert bad["ok"] is False
    assert bad["signature"]["present"] is True and bad["signature"]["verified"] is False
    assert any("签名校验失败" in err for err in bad["manifest"]["manifest_errors"])

    # Building without a key is allowed with a warning; signature stays embedded.
    rc = main(["bundle", str(manifest_path), "--output", str(out / "unsigned-key.zip"), "--json"])
    assert rc == 0
    warned = json.loads(capsys.readouterr().out)
    assert warned["ok"] is True
    assert warned["signature"]["present"] is True and warned["signature"]["verified"] is None
    assert warned["warnings"]

    # Missing signing key env is a usage error (exit 2) and writes no output.
    missing_output = out / "missing-key.zip"
    rc = main([
        "bundle", str(manifest_path), "--output", str(missing_output),
        "--signing-key-env", "AISEC_MISSING_BUNDLE_KEY",
    ])
    assert rc == 2
    assert not missing_output.exists()
    rc = main([
        "verify-bundle", str(bundle_path),
        "--signing-key-env", "AISEC_MISSING_BUNDLE_KEY",
    ])
    assert rc == 2
    rc = main(["verify-bundle", str(bundle_path), "--require-signature"])
    assert rc == 2

    # Unsigned manifest cannot satisfy --require-signature.
    unsigned_manifest, _, _ = _make_manifest(tmp_path / "unsigned", run_id="unsigned")
    unsigned_bundle = out / "plain.zip"
    assert create_bundle(unsigned_manifest, unsigned_bundle)["ok"] is True
    report = verify_bundle(unsigned_bundle, signing_key="bundle-secret", require_signature=True)
    assert report["ok"] is False
    assert any("缺少 HMAC 签名" in err for err in report["manifest"]["manifest_errors"])


def test_bundle_rejects_running_manifest_and_preserves_existing_output(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(
        tmp_path, status="running", exit_code=None
    )
    bundle_path = out / "existing.zip"
    bundle_path.write_bytes(b"OLD-BUNDLE")
    rc = main(["bundle", str(manifest_path), "--output", str(bundle_path)])
    assert rc == 1
    stderr = capsys.readouterr().err
    assert "bundle 创建失败" in stderr and "running" in stderr
    assert bundle_path.read_bytes() == b"OLD-BUNDLE"
    assert not list(out.glob(".*.tmp"))


def test_bundle_failed_manifest_and_require_status(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path, status="failed", exit_code=1)
    bundle_path = out / "failed.zip"
    rc = main(["bundle", str(manifest_path), "--output", str(bundle_path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "failed"

    rc = main(["verify-bundle", str(bundle_path), "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["status"] == "failed"

    rc = main(["verify-bundle", str(bundle_path), "--require-status", "passed", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert any("status='failed'" in err for err in report["manifest"]["manifest_errors"])


def test_bundle_nested_relative_paths_and_baseline_diff(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path, nested=True, with_diff=True)
    bundle_path = out / "nested.zip"
    rc = main(["bundle", str(manifest_path), "--output", str(bundle_path), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entry_count"] == 4
    names = {e["name"] for e in payload["entries"]}
    assert "artifacts/scan-demo-s0.json" in names
    assert "artifacts/scan-demo.json" in names
    assert "artifacts/diff-demo.json" in names

    rc = main(["verify-bundle", str(bundle_path), "--require-status", "passed", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True and report["checked"] == report["passed"] == 3


def test_bundle_legacy_manifest_with_artifact_root(tmp_path):
    manifest_dir = tmp_path / "manifest"
    store = tmp_path / "store"
    manifest_dir.mkdir()
    store.mkdir()
    shard = store / "scan-legacy-s0.json"
    merged = store / "scan-legacy.json"
    shard.write_text('{"shard": true}', encoding="utf-8")
    merged.write_text('{"merged": true}', encoding="utf-8")

    def legacy_record(name: str) -> dict:
        path = store / name
        data = path.read_bytes()
        return {
            "path": f"C:/old/machine/does-not-exist/{name}",
            "size": len(data),
            "sha256": _sha(data),
        }

    manifest = {
        "schema_version": "1.0",
        "run_id": "legacy",
        "tool_version": "0.20.0",
        "started_at": "2026-12-28T00:00:00+08:00",
        "finished_at": "2026-12-28T00:01:00+08:00",
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "baseline": None,
        "steps": [{"name": "preflight", "ok": True, "skipped": True}],
        "shards": [{"scan_id": "legacy-s0", "artifacts": [legacy_record("scan-legacy-s0.json")]}],
        "artifacts": {
            "preflight": [],
            "shards": [legacy_record("scan-legacy-s0.json")],
            "merged": [legacy_record("scan-legacy.json")],
            "diff": None,
        },
    }
    manifest_path = manifest_dir / "ci-legacy-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    bundle_path = tmp_path / "legacy.zip"
    report = create_bundle(manifest_path, bundle_path, artifact_root=store)
    assert report["ok"] is True
    assert [e["name"] for e in report["entries"]] == [
        BUNDLE_MANIFEST_NAME,
        "scan-legacy-s0.json",
        "scan-legacy.json",
    ]
    # The bundle is self-contained even if the original manifest directory and
    # legacy absolute paths are gone; extraction uses artifact_root=tempdir.
    verified = verify_bundle(bundle_path, require_status="passed")
    assert verified["ok"] is True and verified["checked"] == verified["passed"] == 2

    missing_root = tmp_path / "missing-root.zip"
    failed = create_bundle(manifest_path, missing_root)
    assert failed["ok"] is False and not missing_root.exists()


def test_bundle_legacy_basename_collision_rejected(tmp_path):
    first_dir = tmp_path / "first"
    second_dir = tmp_path / "second"
    first_dir.mkdir()
    second_dir.mkdir()
    first = first_dir / "dup.json"
    second = second_dir / "dup.json"
    first.write_text('{"first": true}', encoding="utf-8")
    second.write_text('{"second": true}', encoding="utf-8")

    def record(path: Path) -> dict:
        data = path.read_bytes()
        return {"path": str(path), "size": len(data), "sha256": _sha(data)}

    manifest = {
        "schema_version": "1.0",
        "run_id": "collision",
        "tool_version": "0.21.0",
        "started_at": "2026-12-28T00:00:00+08:00",
        "finished_at": "2026-12-28T00:01:00+08:00",
        "status": "failed",
        "exit_code": 1,
        "formats": "json",
        "baseline": None,
        "steps": [{"name": "preflight", "ok": True, "skipped": True}],
        "shards": [],
        "artifacts": {
            "preflight": [record(first)],
            "shards": [],
            "merged": [record(second)],
            "diff": None,
        },
    }
    manifest_path = tmp_path / "ci-collision-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BundleError, match="同一 bundle 路径"):
        create_bundle(manifest_path, tmp_path / "collision.zip")
    assert main(["bundle", str(manifest_path), "--output", str(tmp_path / "c2.zip")]) == 2
    assert not (tmp_path / "collision.zip").exists()


def test_bundle_output_conflicts_and_argument_limits(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path)
    manifest_before = manifest_path.read_bytes()
    artifact = out / "scan-demo.json"
    artifact_before = artifact.read_bytes()

    assert main(["bundle", str(manifest_path), "--output", str(manifest_path)]) == 2
    assert manifest_path.read_bytes() == manifest_before
    assert main(["bundle", str(manifest_path), "--output", str(artifact)]) == 2
    assert artifact.read_bytes() == artifact_before
    target_dir = out / "a-directory"
    target_dir.mkdir()
    assert main(["bundle", str(manifest_path), "--output", str(target_dir)]) == 2
    assert main(["bundle", str(manifest_path), "--output", str(out / "x.zip"), "--max-bundle-bytes", "0"]) == 2
    assert main(["bundle", str(manifest_path), "--output", str(out / "x.zip"), "--max-bundle-bytes", "-5"]) == 2
    assert not (out / "x.zip").exists()
    assert not list(out.glob(".*.tmp"))

    bundle_path = out / "ok.zip"
    assert main(["bundle", str(manifest_path), "--output", str(bundle_path)]) == 0
    capsys.readouterr()
    assert main(["verify-bundle", str(bundle_path), "--max-bundle-bytes", "0"]) == 2
    assert main(["verify-bundle", str(bundle_path), "--max-bundle-bytes", "-1"]) == 2


def test_bundle_verify_tampered_artifact_and_manifest(tmp_path):
    manifest_path, _, out = _make_manifest(tmp_path)
    bundle_path = out / "original.zip"
    assert create_bundle(manifest_path, bundle_path)["ok"] is True
    entries = _read_zip_entries(bundle_path)

    tampered_artifact = out / "tampered-artifact.zip"
    _rewrite_zip(
        bundle_path,
        tampered_artifact,
        _csv_entries(entries, {"scan-demo.json": b'{"tampered": true}'}),
    )
    report = verify_bundle(tampered_artifact, require_status="passed")
    assert report["ok"] is False
    assert report["bundle_errors"] == []
    assert report["failed"] == 1 and report["passed"] == 1
    assert report["manifest"]["artifact_errors"][0]["kind"] == "mismatch"

    tampered_manifest = out / "tampered-manifest.zip"
    bad_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bad_manifest["run_id"] = "tampered"
    _rewrite_zip(
        bundle_path,
        tampered_manifest,
        _csv_entries(entries, {BUNDLE_MANIFEST_NAME: json.dumps(bad_manifest).encode("utf-8")}),
    )
    report = verify_bundle(tampered_manifest)
    assert report["ok"] is False
    assert report["manifest"]["manifest_errors"]
    assert any("scan-tampered.json" in err for err in report["manifest"]["manifest_errors"])


def test_bundle_verify_extra_missing_and_unsafe_entries(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path)
    bundle_path = out / "original.zip"
    assert create_bundle(manifest_path, bundle_path)["ok"] is True
    entries = _read_zip_entries(bundle_path)

    extra_zip = out / "extra.zip"
    extra = zipfile.ZipInfo("unreferenced.txt", date_time=(1980, 1, 1, 0, 0, 0))
    _rewrite_zip(bundle_path, extra_zip, entries + [(extra, b"extra")])
    report = verify_bundle(extra_zip)
    assert report["ok"] is False
    assert any("额外条目" in err for err in report["bundle_errors"])
    assert report["manifest"]["ok"] is True

    missing_zip = out / "missing.zip"
    _rewrite_zip(
        bundle_path,
        missing_zip,
        [(info, data) for info, data in entries if info.filename != "scan-demo.json"],
    )
    report = verify_bundle(missing_zip)
    assert report["ok"] is False
    assert any("缺少 manifest 引用的产物" in err for err in report["bundle_errors"])

    bad_names = ["../evil.txt", "/abs.txt", "C:/drive.txt", "a\\b.txt", "a/../b.txt", "./a.txt", "dir/"]
    for bad_name in bad_names:
        unsafe_zip = out / f"unsafe-{abs(hash(bad_name))}.zip"
        info = zipfile.ZipInfo(bad_name, date_time=(1980, 1, 1, 0, 0, 0))
        _rewrite_zip(bundle_path, unsafe_zip, entries + [(info, b"bad")])
        report = verify_bundle(unsafe_zip)
        assert report["ok"] is False, bad_name
        assert report["bundle_errors"], bad_name

    symlink_zip = out / "symlink.zip"
    link_info = zipfile.ZipInfo("link.txt", date_time=(1980, 1, 1, 0, 0, 0))
    link_info.create_system = 3
    link_info.external_attr = (0o120777 << 16)
    _rewrite_zip(bundle_path, symlink_zip, entries + [(link_info, b"target")])
    report = verify_bundle(symlink_zip)
    assert report["ok"] is False
    assert any("符号链接" in err for err in report["bundle_errors"])

    duplicate_zip = out / "duplicate.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        duplicate_info = zipfile.ZipInfo(BUNDLE_MANIFEST_NAME, date_time=(1980, 1, 1, 0, 0, 0))
        _rewrite_zip(bundle_path, duplicate_zip, entries + [(duplicate_info, b"{}")])
    report = verify_bundle(duplicate_zip)
    assert report["ok"] is False
    assert any("重复条目" in err for err in report["bundle_errors"])

    bzip_zip = out / "bzip.zip"
    bzip_info = zipfile.ZipInfo("unused.bin", date_time=(1980, 1, 1, 0, 0, 0))
    bzip_info.compress_type = zipfile.ZIP_BZIP2
    _rewrite_zip(bundle_path, bzip_zip, entries + [(bzip_info, b"compressed")])
    report = verify_bundle(bzip_zip)
    assert report["ok"] is False
    assert any("不支持的压缩方式" in err for err in report["bundle_errors"])

    encrypted_zip = out / "encrypted.zip"
    encrypted_zip.write_bytes(bundle_path.read_bytes())
    raw = bytearray(encrypted_zip.read_bytes())
    pos = 0
    while True:
        idx = raw.find(b"PK\x03\x04", pos)
        if idx < 0:
            break
        raw[idx + 6] |= 0x1
        pos = idx + 4
    idx = 0
    while True:
        idx2 = raw.find(b"PK\x01\x02", idx)
        if idx2 < 0:
            break
        raw[idx2 + 8] |= 0x1
        idx = idx2 + 4
    encrypted_zip.write_bytes(bytes(raw))
    report = verify_bundle(encrypted_zip)
    assert report["ok"] is False
    assert any("加密条目" in err for err in report["bundle_errors"])

    # Limits enforced before/without extracting oversized content.
    assert verify_bundle(bundle_path, max_entries=2)["ok"] is False
    limited = verify_bundle(bundle_path, max_uncompressed_bytes=10)
    assert limited["ok"] is False
    assert any("总大小超过上限" in err for err in limited["bundle_errors"])


def test_bundle_verify_corrupt_zip_and_crc_failure(tmp_path):
    manifest_path, _, out = _make_manifest(tmp_path)
    bundle_path = out / "original.zip"
    assert create_bundle(manifest_path, bundle_path)["ok"] is True

    not_zip = out / "not-a-zip.zip"
    not_zip.write_bytes(b"not a zip archive")
    report = verify_bundle(not_zip)
    assert report["ok"] is False
    assert any("不是有效的 ZIP" in err for err in report["bundle_errors"])

    # Flip a byte inside an artifact's compressed data to trigger a CRC /
    # decompression failure during safe extraction.
    corrupted = out / "corrupted.zip"
    raw = bytearray(bundle_path.read_bytes())
    with zipfile.ZipFile(bundle_path) as zf:
        info = zf.getinfo("scan-demo.json")
        name_len = int.from_bytes(raw[info.header_offset + 26:info.header_offset + 28], "little")
        extra_len = int.from_bytes(raw[info.header_offset + 28:info.header_offset + 30], "little")
        data_start = info.header_offset + 30 + name_len + extra_len
        raw[data_start] ^= 0xFF
    corrupted.write_bytes(bytes(raw))
    report = verify_bundle(corrupted)
    assert report["ok"] is False
    assert any("解压失败" in err for err in report["bundle_errors"])


def test_bundle_expected_sha256_mismatch_and_cli_errors(tmp_path, capsys):
    manifest_path, _, out = _make_manifest(tmp_path)
    bundle_path = out / "bundle.zip"
    bundle_result = create_bundle(manifest_path, bundle_path)
    assert bundle_result["ok"] is True
    good = bundle_result["bundle_sha256"]

    report = verify_bundle(bundle_path, expected_sha256=good)
    assert report["ok"] is True and report["expected_sha256_match"] is True

    wrong = "0" * 64
    report = verify_bundle(bundle_path, expected_sha256=wrong)
    assert report["ok"] is False
    assert report["expected_sha256_match"] is False
    assert report["manifest"] is None
    assert any("bundle SHA-256 不匹配" in err for err in report["bundle_errors"])

    rc = main(["verify-bundle", str(bundle_path), "--expected-sha256", wrong, "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False and payload["expected_sha256_match"] is False

    rc = main(["verify-bundle", str(bundle_path), "--expected-sha256", "not-a-hash"])
    assert rc == 2

    assert main(["verify-bundle", str(out / "missing.zip")]) == 2
    assert main(["bundle", str(out / "missing-manifest.json")]) == 2

    bad_manifest = out / "bad-manifest.json"
    bad_manifest.write_text("{not json", encoding="utf-8")
    bad_output = out / "bad.zip"
    rc = main(["bundle", str(bad_manifest), "--output", str(bad_output)])
    assert rc == 1
    assert not bad_output.exists()


def test_bundle_source_changed_during_packaging_preserves_output(tmp_path, monkeypatch):
    manifest_path, _, out = _make_manifest(tmp_path)
    merged_file = (out / "scan-demo.json").resolve()
    bundle_path = out / "existing.zip"
    bundle_path.write_bytes(b"OLD")

    original_open = Path.open
    counts = {"merged": 0}

    def fake_open(self, mode="r", *args, **kwargs):
        if mode == "rb" and self.resolve() == merged_file:
            counts["merged"] += 1
            if counts["merged"] == 2:
                return io.BytesIO(b'{"changed": true}')
        return original_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fake_open)
    report = create_bundle(manifest_path, bundle_path)
    assert report["ok"] is False
    assert any("打包期间产物发生变化" in err for err in report["bundle_errors"])
    assert bundle_path.read_bytes() == b"OLD"
    assert not list(out.glob(".*.tmp"))


def test_bundle_plan_rejects_manifest_self_reference(tmp_path):
    manifest_path, manifest, out = _make_manifest(tmp_path)
    manifest_report = verify_manifest(manifest_path)
    assert manifest_report["ok"] is True
    from aisec_eval.bundling import _plan_bundle_entries

    fake = dict(manifest_report)
    fake["artifacts"] = [
        {
            "status": "ok",
            "resolved_path": str(manifest_path.resolve()),
            "path": str(manifest_path),
            "relative_path": BUNDLE_MANIFEST_NAME,
            "expected_size": 1,
            "expected_sha256": "0" * 64,
        }
    ]
    with pytest.raises(BundleError, match="保留条目|自身"):
        _plan_bundle_entries(manifest_path, fake)