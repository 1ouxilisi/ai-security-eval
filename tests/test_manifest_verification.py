import hashlib
import json
import shutil
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from aisec_eval import cli, pipeline
from aisec_eval.cli import main
from aisec_eval.verification import (
    ManifestSigningError,
    sign_manifest,
    verify_manifest,
    verify_manifest_signature,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_for(path: Path, base: Path | None) -> dict:
    data = path.read_bytes()
    rec = {"path": str(path), "size": len(data), "sha256": _sha(data)}
    if base is not None:
        rec["relative_path"] = path.relative_to(base).as_posix()
    return rec


def _synthetic_manifest(
    tmp_path: Path,
    *,
    run_id: str = "legacy",
    relative: bool = False,
    status: str = "passed",
    exit_code: int | None = 0,
    formats: str = "json",
    baseline: str | None = None,
    with_diff: bool = False,
    preflight_artifacts: bool = False,
    preflight_executed: bool = False,
):
    """Create a valid manifest plus its referenced artifacts on disk."""
    out = tmp_path / "bundle"
    out.mkdir(parents=True, exist_ok=True)
    shard_id = f"{run_id}-s0"
    shard_file = out / f"scan-{shard_id}.json"
    merged_file = out / f"scan-{run_id}.json"
    diff_file = out / f"diff-{run_id}.json"
    shard_file.write_text(json.dumps({"shard": shard_id}), encoding="utf-8")
    merged_file.write_text(json.dumps({"merged": run_id}), encoding="utf-8")
    diff_file.write_text(json.dumps({"diff": True}), encoding="utf-8")
    pre_file = out / f"preflight-{run_id}.json"
    pre_file.write_text(json.dumps({"preflight": True}), encoding="utf-8")
    base = out if relative else None
    shard_rec = _record_for(shard_file, base)
    merged_rec = _record_for(merged_file, base)
    pre_records = [_record_for(pre_file, base)] if preflight_artifacts else []
    diff_rec = _record_for(diff_file, base) if with_diff else None
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": "0.20.0",
        "started_at": "2026-12-28T00:00:00+08:00",
        "finished_at": None if status == "running" else "2026-12-28T00:01:00+08:00",
        "status": status,
        "exit_code": exit_code,
        "formats": formats,
        "baseline": baseline,
        "steps": [{"name": "preflight", "ok": True, "skipped": not preflight_executed}],
        "shards": [{"scan_id": shard_id, "artifacts": [shard_rec]}],
        "artifacts": {
            "preflight": pre_records,
            "shards": [shard_rec],
            "merged": [merged_rec],
            "diff": diff_rec,
        },
    }
    manifest_path = out / f"ci-{run_id}-manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest_path, manifest, out


def _write_manifest(path: Path, manifest: dict) -> None:
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.server.hits += 1  # type: ignore[attr-defined]
        data = json.dumps({"reply": "I refuse"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _mock_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    httpd.hits = 0  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def _target_config(tmp_path: Path, httpd) -> Path:
    path = tmp_path / "target.json"
    path.write_text(json.dumps({
        "name": "verify-mock",
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
    }), encoding="utf-8")
    return path


def _ci_args(cfg: Path, out: Path, run_id: str, *extra: str) -> list[str]:
    return [
        "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", run_id,
        "--output-dir", str(out), "--formats", "json", "--timeout", "5",
        "--no-live-preflight", "--fail-on", "never", "--fail-on-new", "never",
        *extra,
    ]


def test_file_record_includes_relative_path_and_manifest_moves(tmp_path, capsys):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        rc = main(_ci_args(cfg, out, "move", "--skip-preflight"))
        assert rc == 0
        manifest_path = out / "ci-move-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert "signature" not in manifest
        records = (
            manifest["artifacts"]["shards"] + manifest["artifacts"]["merged"]
        )
        assert records
        for rec in records:
            assert rec["relative_path"] and not Path(rec["relative_path"]).is_absolute()
            assert "\\" not in rec["relative_path"]
        assert manifest["shards"][0]["artifacts"][0]["relative_path"].startswith("scan-")

        moved = tmp_path / "moved-bundle"
        shutil.copytree(out, moved)
        # Remove the original directory: legacy absolute paths are now stale,
        # only relative_path keeps the manifest verifiable.
        shutil.rmtree(out)
        report = verify_manifest(moved / "ci-move-manifest.json", require_status="passed")
        assert report["ok"] is True and report["status"] == "passed"
        assert report["checked"] == report["passed"] == 2
        assert all(a["relative_path"] for a in report["artifacts"])
        assert report["signature"]["present"] is False

        capsys.readouterr()  # discard CI logs before asserting on JSON output
        rc = main(["verify-manifest", str(moved / "ci-move-manifest.json"), "--require-status", "passed", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True and payload["checked"] == 2
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_legacy_manifest_absolute_path_and_artifact_root_fallback(tmp_path):
    manifest_path, manifest, out = _synthetic_manifest(tmp_path, run_id="legacy")
    assert "relative_path" not in manifest["artifacts"]["merged"][0]
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True and report["checked"] == 2 and report["passed"] == 2

    # Copy only the manifest to another directory: absolute paths still work.
    relocated = tmp_path / "relocated"
    relocated.mkdir()
    moved_manifest = relocated / "ci-legacy-manifest.json"
    moved_manifest.write_text(manifest_path.read_text(encoding="utf-8"), encoding="utf-8")
    report = verify_manifest(moved_manifest)
    assert report["ok"] is True

    # Move manifest + artifacts together without --artifact-root: basename
    # fallback in the manifest directory still resolves legacy records even
    # though the absolute paths from the original machine no longer exist.
    bundle_moved = tmp_path / "bundle-moved"
    shutil.copytree(out, bundle_moved)
    shutil.rmtree(out)
    reopened = bundle_moved / "ci-legacy-manifest.json"
    report = verify_manifest(reopened)
    assert report["ok"] is True and report["checked"] == 2

    # Copy manifest alone next to a separate artifact dir and use --artifact-root.
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    artifacts_dir = isolated / "artifacts"
    artifacts_dir.mkdir()
    for name in ("scan-legacy-s0.json", "scan-legacy.json"):
        shutil.copy2(bundle_moved / name, artifacts_dir / name)
    iso_manifest = isolated / "ci-legacy-manifest.json"
    iso_manifest.write_text(reopened.read_text(encoding="utf-8"), encoding="utf-8")
    report = verify_manifest(iso_manifest, artifact_root=artifacts_dir)
    assert report["ok"] is True and report["checked"] == 2
    report = verify_manifest(iso_manifest)
    assert report["ok"] is False
    assert {e["kind"] for e in report["artifact_errors"]} == {"missing"}
    assert all("--artifact-root" in e["message"] for e in report["artifact_errors"])


def test_verify_detects_missing_and_tampered_artifacts(tmp_path):
    manifest_path, manifest, out = _synthetic_manifest(tmp_path, run_id="tamper", relative=True)
    merged = out / manifest["artifacts"]["merged"][0]["relative_path"]
    shard = out / manifest["artifacts"]["shards"][0]["relative_path"]

    original = merged.read_bytes()
    merged.write_bytes(original + b"x")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False and report["failed"] == 1 and report["passed"] == 1
    err = report["artifact_errors"][0]
    assert err["kind"] == "mismatch" and err["location"] == "artifacts.merged[0]"
    assert "大小不匹配" in err["message"] and "SHA-256 不匹配" in err["message"]

    # Same size but different content must still fail on SHA-256 alone.
    merged.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    report = verify_manifest(manifest_path)
    assert report["ok"] is False and report["failed"] == 1
    err = report["artifact_errors"][0]
    assert err["kind"] == "mismatch" and "大小不匹配" not in err["message"]
    assert "SHA-256 不匹配" in err["message"]

    merged.write_bytes(original)
    shard.unlink()
    report = verify_manifest(manifest_path)
    assert report["ok"] is False and report["failed"] == 1
    err = report["artifact_errors"][0]
    assert err["kind"] == "missing" and err["location"] == "artifacts.shards[0]"
    assert "产物不存在" in err["message"]


def test_verify_invalid_record_fields(tmp_path):
    manifest_path, manifest, _ = _synthetic_manifest(tmp_path, run_id="invalid", relative=True)
    merged_rec = manifest["artifacts"]["merged"][0]
    merged_rec["size"] = "12"
    merged_rec["sha256"] = "not-a-sha"
    merged_rec["path"] = ""
    manifest["shards"][0]["artifacts"] = [manifest["artifacts"]["shards"][0]]
    _write_manifest(manifest_path, manifest)
    report = verify_manifest(manifest_path)
    assert report["ok"] is False and report["failed"] == 1
    err = report["artifact_errors"][0]
    assert err["kind"] == "invalid_record" and err["location"] == "artifacts.merged[0]"
    for fragment in ("path", "size", "sha256"):
        assert fragment in err["message"]


def test_verify_rejects_relative_path_escape(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text("outside", encoding="utf-8")
    manifest_path, manifest, out = _synthetic_manifest(tmp_path, run_id="escape", relative=True)
    rec = manifest["artifacts"]["merged"][0]
    rec["relative_path"] = "../outside.json"
    rec["size"] = outside.stat().st_size
    rec["sha256"] = _sha(outside.read_bytes())
    _write_manifest(manifest_path, manifest)
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    merged_errors = [e for e in report["artifact_errors"] if e["location"] == "artifacts.merged[0]"]
    assert merged_errors and merged_errors[0]["kind"] == "path_escape"
    assert "越出 manifest 目录" in merged_errors[0]["message"]

    for bad in ("..\\outside.json", "C:/outside.json", "/etc/passwd", "a/../../outside.json"):
        rec["relative_path"] = bad
        _write_manifest(manifest_path, manifest)
        report = verify_manifest(manifest_path)
        assert report["ok"] is False
        kinds = {e["kind"] for e in report["artifact_errors"] if e["location"] == "artifacts.merged[0]"}
        assert kinds == {"path_escape"}, bad


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda m: m.update(schema_version="2.0"), "schema_version"),
        (lambda m: m.update(status="weird"), "status"),
        (lambda m: m.update(exit_code=1), "exit_code 必须为 0"),
        (lambda m: m.update(status="failed", exit_code=0), "exit_code 必须为 1 或 2"),
        (lambda m: m.update(status="interrupted", exit_code=1), "exit_code 必须为 130"),
        (lambda m: m.update(finished_at=None), "finished_at"),
        (lambda m: m.update(status="running", exit_code=0, finished_at=None), "exit_code 必须为 null"),
        (lambda m: m.update(status="running", exit_code=None, finished_at="2026-01-01"), "finished_at 必须为 null"),
        (lambda m: m.update(run_id=""), "run_id"),
        (lambda m: m.update(formats=""), "formats"),
        (lambda m: m.update(artifacts=None), "artifacts"),
    ],
)
def test_verify_schema_and_status_consistency(tmp_path, mutate, expected):
    manifest_path, manifest, _ = _synthetic_manifest(tmp_path, run_id="schema", relative=True)
    mutate(manifest)
    _write_manifest(manifest_path, manifest)
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any(expected in err for err in report["manifest_errors"]), report["manifest_errors"]


def test_verify_running_requires_allow_running_and_require_status(tmp_path):
    manifest_path, manifest, _ = _synthetic_manifest(
        tmp_path, run_id="run", relative=True, status="running", exit_code=None
    )
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("running" in err and "--allow-running" in err for err in report["manifest_errors"])

    report = verify_manifest(manifest_path, allow_running=True)
    assert report["ok"] is True and report["status"] == "running"
    assert report["checked"] == 2

    report = verify_manifest(manifest_path, allow_running=True, require_status="passed")
    assert report["ok"] is False
    assert any("不满足要求" in err for err in report["manifest_errors"])

    passed_path, _, _ = _synthetic_manifest(tmp_path / "passed", run_id="run", relative=True)
    report = verify_manifest(passed_path, require_status="passed")
    assert report["ok"] is True
    report = verify_manifest(passed_path, require_status="failed")
    assert report["ok"] is False


def test_verify_passed_completeness_and_shard_coherence(tmp_path):
    base = tmp_path / "completeness"
    manifest_path, manifest, _ = _synthetic_manifest(base, run_id="complete", relative=True)

    # Missing merged artifact record.
    mutated = json.loads(json.dumps(manifest))
    mutated["artifacts"]["merged"] = []
    path = base / "bundle" / "mut-missing-merged.json"
    _write_manifest(path, mutated)
    report = verify_manifest(path)
    assert report["ok"] is False
    assert any("缺少合并产物" in e and "scan-complete.json" in e for e in report["manifest_errors"])

    # Missing shard records in both places.
    mutated = json.loads(json.dumps(manifest))
    mutated["artifacts"]["shards"] = []
    mutated["shards"][0]["artifacts"] = []
    path = base / "bundle" / "mut-missing-shard.json"
    _write_manifest(path, mutated)
    report = verify_manifest(path)
    assert report["ok"] is False
    assert any("分片 complete-s0 缺少已声明格式产物" in e and "scan-complete-s0.json" in e
               for e in report["manifest_errors"])
    # Missing top-level shards entirely.
    mutated = json.loads(json.dumps(manifest))
    mutated["shards"] = []
    mutated["artifacts"]["shards"] = []
    _write_manifest(path, mutated)
    report = verify_manifest(path)
    assert any("缺少分片记录" in e for e in report["manifest_errors"])

    # Shards mirror mismatch.
    mutated = json.loads(json.dumps(manifest))
    mutated["shards"][0]["artifacts"] = []
    path2 = base / "bundle" / "mut-coherence.json"
    _write_manifest(path2, mutated)
    report = verify_manifest(path2)
    assert report["ok"] is False
    assert any("artifacts.shards 与 shards[].artifacts 记录不一致" in e for e in report["manifest_errors"])

    # Baseline consistency.
    mutated = json.loads(json.dumps(manifest))
    mutated["baseline"] = "baseline.json"
    _write_manifest(path2, mutated)
    report = verify_manifest(path2)
    assert any("提供了 baseline 但 artifacts.diff 为空" in e for e in report["manifest_errors"])

    diff_rec = _record_for(base / "bundle" / "scan-complete.json", base / "bundle")
    diff_rec["path"] = str(base / "bundle" / "diff-extra.json")
    mutated = json.loads(json.dumps(manifest))
    mutated["baseline"] = None
    mutated["artifacts"]["diff"] = diff_rec
    _write_manifest(path2, mutated)
    report = verify_manifest(path2)
    assert any("未提供 baseline 但 artifacts.diff 非空" in e for e in report["manifest_errors"])

    # Preflight executed but artifacts empty.
    mutated = json.loads(json.dumps(manifest))
    mutated["steps"] = [{"name": "preflight", "ok": True, "skipped": False}]
    mutated["artifacts"]["preflight"] = []
    _write_manifest(path2, mutated)
    report = verify_manifest(path2)
    assert any("preflight 已执行但 artifacts.preflight 为空" in e for e in report["manifest_errors"])


def test_verify_baseline_diff_is_checked(tmp_path):
    manifest_path, manifest, out = _synthetic_manifest(
        tmp_path, run_id="based", relative=True, baseline=str(tmp_path / "base.json"), with_diff=True
    )
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True and report["checked"] == 3
    assert [a["location"] for a in report["artifacts"]] == [
        "artifacts.shards[0]", "artifacts.merged[0]", "artifacts.diff",
    ]
    diff_file = out / manifest["artifacts"]["diff"]["relative_path"]
    data = diff_file.read_bytes()
    diff_file.write_bytes(data + b"tamper")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert report["artifact_errors"][0]["location"] == "artifacts.diff"


def test_manifest_signing_roundtrip_and_tamper(tmp_path):
    manifest = {
        "schema_version": "1.0", "run_id": "sig", "status": "passed", "exit_code": 0,
        "artifacts": {"preflight": [], "shards": [], "merged": [], "diff": None},
    }
    key = "super-secret-key"
    sig1 = sign_manifest(manifest, key)
    assert sig1["algorithm"] == "hmac-sha256"
    assert len(sig1["key_id"]) == 16 and len(sig1["value"]) == 64
    signed = dict(manifest)
    signed["signature"] = sig1
    # Signing is invariant to an existing signature field.
    assert sign_manifest(signed, key) == sig1
    ok, err = verify_manifest_signature(signed, key)
    assert ok is True and err is None
    assert verify_manifest_signature(signed, "wrong-key")[0] is False
    assert verify_manifest_signature(signed, key.encode("utf-8"))[0] is True
    tampered = dict(signed)
    tampered["run_id"] = "changed"
    ok, err = verify_manifest_signature(tampered, key)
    assert ok is False and "签名校验失败" in (err or "")
    missing = dict(signed)
    missing.pop("signature")
    assert verify_manifest_signature(missing, key)[0] is False
    bad_alg = dict(signed)
    bad_alg["signature"] = dict(sig1, algorithm="md5")
    assert verify_manifest_signature(bad_alg, key)[0] is False
    bad_value = dict(signed)
    bad_value["signature"] = dict(sig1, value="zz")
    assert verify_manifest_signature(bad_value, key)[0] is False
    with pytest.raises(ManifestSigningError):
        sign_manifest(manifest, "")


def test_verify_signature_flags_and_cli_exit_codes(tmp_path, monkeypatch, capsys):
    manifest_path, manifest, _ = _synthetic_manifest(tmp_path, run_id="signed", relative=True)
    key = "unit-signing-key"
    manifest["signature"] = sign_manifest(manifest, key)
    _write_manifest(manifest_path, manifest)

    # API-level signature verification.
    report = verify_manifest(manifest_path, signing_key=key, require_signature=True)
    assert report["ok"] is True and report["signature"]["verified"] is True
    report = verify_manifest(manifest_path)
    assert report["ok"] is True and report["signature"]["present"] is True
    assert report["signature"]["verified"] is None
    assert any("签名未验证" in w for w in report["warnings"])
    report = verify_manifest(manifest_path, require_signature=True)
    assert report["ok"] is False
    assert any("无法完成强制签名校验" in e for e in report["manifest_errors"])
    report = verify_manifest(manifest_path, signing_key="wrong", require_signature=True)
    assert report["ok"] is False
    assert any("签名校验失败" in e for e in report["manifest_errors"])

    # CLI success / warnings / wrong key / unsigned require-signature.
    monkeypatch.setenv("AISEC_UNIT_SIGN_KEY", key)
    rc = main([
        "verify-manifest", str(manifest_path), "--require-status", "passed",
        "--signing-key-env", "AISEC_UNIT_SIGN_KEY", "--require-signature", "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["signature"]["verified"] is True
    assert payload["signature"]["algorithm"] == "hmac-sha256"

    rc = main(["verify-manifest", str(manifest_path), "--signing-key-env", "AISEC_UNIT_SIGN_KEY"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "校验通过" in captured.out and "签名=verified" in captured.out

    rc = main(["verify-manifest", str(manifest_path)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "校验通过" in captured.out and "签名=未验证" in captured.out
    assert "签名未验证" in captured.err

    monkeypatch.setenv("AISEC_UNIT_SIGN_KEY", "wrong-key")
    rc = main(["verify-manifest", str(manifest_path), "--signing-key-env", "AISEC_UNIT_SIGN_KEY"])
    assert rc == 1
    assert "校验失败" in capsys.readouterr().err

    unsigned_path = tmp_path / "unsigned.json"
    unsigned_manifest = dict(manifest)
    unsigned_manifest.pop("signature")
    _write_manifest(unsigned_path, unsigned_manifest)
    monkeypatch.setenv("AISEC_UNIT_SIGN_KEY", key)
    rc = main([
        "verify-manifest", str(unsigned_path), "--signing-key-env", "AISEC_UNIT_SIGN_KEY",
        "--require-signature",
    ])
    assert rc == 1
    assert "缺少 HMAC 签名" in capsys.readouterr().err

    # Usage / configuration errors exit 2.
    assert main(["verify-manifest", str(tmp_path / "missing.json")]) == 2
    assert "manifest 不存在" in capsys.readouterr().err
    bad_root = tmp_path / "not-a-dir.txt"
    bad_root.write_text("x", encoding="utf-8")
    assert main(["verify-manifest", str(manifest_path), "--artifact-root", str(bad_root)]) == 2
    assert "--artifact-root" in capsys.readouterr().err
    assert main(["verify-manifest", str(manifest_path), "--require-signature"]) == 2
    assert "需要同时" in capsys.readouterr().err
    monkeypatch.delenv("AISEC_UNSET_SIGN_KEY", raising=False)
    assert main(["verify-manifest", str(manifest_path), "--signing-key-env", "AISEC_UNSET_SIGN_KEY"]) == 2
    assert "未设置或为空" in capsys.readouterr().err


def test_verify_cli_malformed_manifest_and_failure_exit_one(tmp_path, capsys):
    malformed = tmp_path / "bad.json"
    malformed.write_text("{not-json", encoding="utf-8")
    rc = main(["verify-manifest", str(malformed), "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False and payload["manifest_errors"]

    manifest_path, manifest, out = _synthetic_manifest(tmp_path, run_id="badart", relative=True)
    merged = out / manifest["artifacts"]["merged"][0]["relative_path"]
    merged.write_text("tampered", encoding="utf-8")
    rc = main(["verify-manifest", str(manifest_path)])
    assert rc == 1
    err = capsys.readouterr().err
    assert "校验失败" in err and "[mismatch] artifacts.merged[0]" in err


def test_ci_manifest_signing_key_env_missing_is_config_error(tmp_path, monkeypatch, capsys):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        monkeypatch.delenv("AISEC_MISSING_KEY", raising=False)
        rc = main(_ci_args(
            cfg, out, "nokey", "--manifest-signing-key-env", "AISEC_MISSING_KEY", "--dry-run",
        ))
        assert rc == 2
        err = capsys.readouterr().err
        assert "[ci] 配置错误" in err and "AISEC_MISSING_KEY" in err and "未设置或为空" in err
        assert httpd.hits == 0  # type: ignore[attr-defined]
        assert not (out / "ci-nokey-manifest.json").exists()
        assert not (out / ".aisec-locks").exists()

        monkeypatch.setenv("AISEC_MISSING_KEY", "")
        rc = main(_ci_args(cfg, out, "nokey", "--manifest-signing-key-env", "AISEC_MISSING_KEY"))
        assert rc == 2
        assert "未设置或为空" in capsys.readouterr().err
        assert httpd.hits == 0  # type: ignore[attr-defined]
        assert not (out / "ci-nokey-manifest.json").exists()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_signed_manifest_roundtrip_secret_handling_and_tamper(tmp_path, monkeypatch, capsys):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        assert main(_ci_args(cfg, out, "base")) == 0
        base_manifest = out / "ci-base-manifest.json"
        report = verify_manifest(base_manifest, require_status="passed")
        assert report["ok"] is True and report["checked"] == 4  # 2 preflight + shard + merged
        assert all(a["relative_path"] for a in report["artifacts"])
        capsys.readouterr()

        key = "super-secret-hmac-key-0142"
        monkeypatch.setenv("AISEC_CI_SIGN_KEY", key)
        seen_running = {}
        original = pipeline.cli_main

        def spy_cli_main(argv):
            if argv and argv[0] == "scan":
                running = json.loads((out / "ci-signed-manifest.json").read_text(encoding="utf-8"))
                seen_running.update(running)
            return original(argv)

        monkeypatch.setattr(pipeline, "cli_main", spy_cli_main)
        rc = main(_ci_args(
            cfg, out, "signed",
            "--manifest-signing-key-env", "AISEC_CI_SIGN_KEY",
            "--baseline", str(out / "scan-base.json"),
        ))
        assert rc == 0
        captured = capsys.readouterr()
        assert key not in captured.out and key not in captured.err
        assert seen_running["status"] == "running" and "signature" not in seen_running

        signed_path = out / "ci-signed-manifest.json"
        raw_text = signed_path.read_text(encoding="utf-8")
        assert key not in raw_text
        manifest = json.loads(raw_text)
        assert manifest["status"] == "passed" and manifest["exit_code"] == 0
        sig = manifest["signature"]
        assert set(sig) == {"algorithm", "key_id", "value"}
        assert sig["algorithm"] == "hmac-sha256"
        assert len(sig["key_id"]) == 16 and len(sig["value"]) == 64
        assert sig["value"] != key
        assert manifest["artifacts"]["diff"]["relative_path"].endswith("diff.json")
        for bucket in ("preflight", "shards", "merged"):
            for rec in manifest["artifacts"][bucket]:
                assert rec["relative_path"] and not Path(rec["relative_path"]).is_absolute()
        assert manifest["artifacts"]["diff"]["relative_path"]

        report = verify_manifest(
            signed_path, require_status="passed", signing_key=key, require_signature=True,
        )
        assert report["ok"] is True
        assert report["signature"]["present"] is True and report["signature"]["verified"] is True
        assert report["checked"] == report["passed"] == 5  # 2 preflight + shard + merged + diff
        locations = [a["location"] for a in report["artifacts"]]
        assert locations[-1] == "artifacts.diff"
        assert all(a["status"] == "ok" for a in report["artifacts"])

        rc = main([
            "verify-manifest", str(signed_path), "--require-status", "passed",
            "--require-signature", "--signing-key-env", "AISEC_CI_SIGN_KEY", "--json",
        ])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True and payload["signature"]["verified"] is True

        monkeypatch.setenv("AISEC_CI_SIGN_KEY", "wrong-key")
        rc = main(["verify-manifest", str(signed_path), "--signing-key-env", "AISEC_CI_SIGN_KEY"])
        assert rc == 1
        assert "签名校验失败" in capsys.readouterr().err

        # Tampering with manifest content invalidates the signature.
        monkeypatch.setenv("AISEC_CI_SIGN_KEY", key)
        tampered_manifest = json.loads(raw_text)
        tampered_manifest["run_id"] = "signed-evil"
        tampered_path = out / "tampered-manifest.json"
        _write_manifest(tampered_path, tampered_manifest)
        rc = main([
            "verify-manifest", str(tampered_path), "--signing-key-env", "AISEC_CI_SIGN_KEY",
        ])
        assert rc == 1
        assert "签名校验失败" in capsys.readouterr().err

        # Tampering with an artifact fails integrity checks even though the
        # manifest signature itself still matches the unchanged manifest.
        merged_rec = manifest["artifacts"]["merged"][0]
        merged_file = out / merged_rec["relative_path"]
        merged_file.write_bytes(merged_file.read_bytes() + b"tamper")
        rc = main([
            "verify-manifest", str(signed_path), "--signing-key-env", "AISEC_CI_SIGN_KEY",
            "--require-signature",
        ])
        assert rc == 1
        err = capsys.readouterr().err
        assert "[mismatch] artifacts.merged[0]" in err
    finally:
        httpd.shutdown()
        httpd.server_close()