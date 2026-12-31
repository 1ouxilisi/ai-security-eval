"""Tests for 0.53.0 Ed25519 asymmetric signatures and key rotation."""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from aisec_eval import __version__, pipeline
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.keys import (
    ED25519_KEY_SCHEMA,
    ED25519_PRIVATE_PREFIX,
    ED25519_PUBLIC_PREFIX,
    KeyMaterialError,
    ed25519_key_id,
    ed25519_public_from_seed,
    ed25519_sign,
    ed25519_verify,
    make_private_key_document,
    parse_ed25519_signing_key,
    verify_ed25519_bytes,
    write_ed25519_keypair,
)
from aisec_eval.lineage import (
    LINEAGE_ROOT_SNAPSHOT_SIGNATURE,
    LineageSnapshotSigningError,
    sign_lineage_snapshot,
    verify_lineage_snapshot,
)
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import (
    ManifestSigningError,
    sign_manifest,
    verify_manifest,
    verify_manifest_signature,
)

SIGN_ENV = "AISEC_TEST_053_ED_SIGN"
VERIFY_ENV = "AISEC_TEST_053_ED_VERIFY"
OTHER_ENV = "AISEC_TEST_053_ED_OTHER"


def _keys(tmp_path: Path, name: str = "k") -> tuple[Path, Path, str]:
    out = write_ed25519_keypair(tmp_path / name)
    return Path(out["private_key_file"]), Path(out["public_key_file"]), out["key_id"]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
        "name": "ed-mock",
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
        "--skip-preflight", "--fail-on", "never", *extra,
    ]


def test_ed25519_rfc8032_vectors_keygen_and_key_files(tmp_path, capsys):
    # RFC 8032 §7.1 TEST 1 and TEST 2.
    seed1 = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    assert ed25519_public_from_seed(seed1).hex() == (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    assert ed25519_sign(seed1, b"").hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    seed2 = bytes.fromhex(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
    )
    pub2 = ed25519_public_from_seed(seed2)
    assert pub2.hex() == (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    )
    sig2 = ed25519_sign(seed2, bytes.fromhex("72"))
    assert sig2.hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da0"
        "85ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_verify(pub2, bytes.fromhex("72"), sig2) is True
    assert ed25519_verify(pub2, b"tampered", sig2) is False
    assert ed25519_verify(pub2, bytes.fromhex("72"), sig2[:-1] + bytes([sig2[-1] ^ 1])) is False

    key_dir = tmp_path / "keys"
    rc = main(["keygen", "--out-dir", str(key_dir), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["algorithm"] == "ed25519"
    assert out["schema_version"] == ED25519_KEY_SCHEMA
    first_key_id = out["key_id"]
    private_doc = json.loads(Path(out["private_key_file"]).read_text(encoding="utf-8"))
    public_doc = json.loads(Path(out["public_key_file"]).read_text(encoding="utf-8"))
    assert set(private_doc) == {
        "schema_version", "algorithm", "key_id", "private_key", "public_key"
    }
    assert set(public_doc) == {
        "schema_version", "algorithm", "key_id", "public_key"
    }
    assert private_doc["key_id"] == public_doc["key_id"] == first_key_id
    assert private_doc["public_key"] == public_doc["public_key"]

    # Refuses to overwrite without --force, and --force rotates the pair.
    rc = main(["keygen", "--out-dir", str(key_dir)])
    assert rc == 2
    assert "已存在" in capsys.readouterr().err
    rc = main(["keygen", "--out-dir", str(key_dir), "--force", "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["key_id"] != first_key_id

    # Tampered key file metadata is rejected.
    bad_doc = dict(public_doc)
    bad_doc["key_id"] = "0" * 16
    bad_path = tmp_path / "bad-public.json"
    bad_path.write_text(json.dumps(bad_doc), encoding="utf-8")
    bad_result = verify_ed25519_bytes("@" + str(bad_path), "0" * 16, "0" * 128, b"x")
    assert bad_result[0] is False and "验证密钥无效" in (bad_result[1] or "")
    assert parse_ed25519_signing_key("@" + str(Path(out["private_key_file"]))) is not None
    with pytest.raises(KeyMaterialError, match="私钥种子"):
        parse_ed25519_signing_key(ED25519_PRIVATE_PREFIX + "not-base64")


def test_manifest_ed25519_sign_verify_pinning_and_rotation(tmp_path):
    private_a, public_a, key_id_a = _keys(tmp_path, "a")
    private_b, public_b, key_id_b = _keys(tmp_path, "b")
    priv_a = "@" + str(private_a)
    pub_a = "@" + str(public_a)
    priv_b = "@" + str(private_b)
    pub_b = "@" + str(public_b)
    manifest = {"schema_version": "1.0", "run_id": "ed-1", "payload": [1, 2, 3]}

    sig = sign_manifest(manifest, priv_a)
    assert sig["algorithm"] == "ed25519"
    assert sig["key_id"] == key_id_a
    assert len(sig["value"]) == 128
    assert sign_manifest(manifest, priv_a) == sig  # deterministic

    signed = {**manifest, "signature": sig}
    assert verify_manifest_signature(signed, pub_a) == (True, None)
    assert verify_manifest_signature(signed, priv_a) == (True, None)
    ok, err = verify_manifest_signature(signed, pub_b)
    assert ok is False and "不匹配" in (err or "")
    ok, err = verify_manifest_signature(
        {**manifest, "signature": {**sig, "value": "0" * 128}}, pub_a
    )
    assert ok is False and "签名校验失败" in (err or "")
    ok, err = verify_manifest_signature(
        {**manifest, "signature": {**sig, "key_id": key_id_b}}, pub_a
    )
    assert ok is False and "不匹配" in (err or "")
    assert verify_manifest_signature(
        {**manifest, "signature": {**sig, "algorithm": "sha256"}}, pub_a
    )[0] is False
    assert verify_manifest_signature(
        {**manifest, "signature": {**sig, "value": "abc"}}, pub_a
    )[0] is False

    # Rotation: both old and new public keys accepted together.
    assert verify_manifest_signature(signed, pub_a + "," + pub_b) == (True, None)
    assert verify_manifest_signature(signed, pub_b + "," + pub_a) == (True, None)
    signed_b = {**manifest, "signature": sign_manifest(manifest, priv_b)}
    assert verify_manifest_signature(signed_b, pub_a + "," + pub_b) == (True, None)
    assert verify_manifest_signature(signed_b, pub_a)[0] is False

    # Public-only key cannot sign; HMAC remains the default for raw secrets.
    with pytest.raises(ManifestSigningError, match="私钥"):
        sign_manifest(manifest, pub_a)
    hmac_sig = sign_manifest(manifest, "shared-hmac-secret")
    assert hmac_sig["algorithm"] == "hmac-sha256"
    assert verify_manifest_signature(
        {**manifest, "signature": hmac_sig}, "shared-hmac-secret"
    ) == (True, None)

    # Inline key specs work without files.
    seed = base64.b64decode(json.loads(private_a.read_text(encoding="utf-8"))["private_key"])
    inline_priv = ED25519_PRIVATE_PREFIX + base64.b64encode(seed).decode("ascii")
    inline_pub = ED25519_PUBLIC_PREFIX + json.loads(
        public_a.read_text(encoding="utf-8")
    )["public_key"]
    inline_sig = sign_manifest(manifest, inline_priv)
    assert inline_sig["key_id"] == key_id_a
    assert verify_manifest_signature(
        {**manifest, "signature": inline_sig}, inline_pub
    ) == (True, None)


def test_ci_cli_ed25519_sign_public_verify_and_pin(tmp_path, monkeypatch, capsys):
    private_path, public_path, key_id = _keys(tmp_path)
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        priv_spec = "@" + str(private_path)
        monkeypatch.setenv(SIGN_ENV, priv_spec)
        monkeypatch.setenv(VERIFY_ENV, "@" + str(public_path))

        rc = main(_ci_args(cfg, out, "ed-signed", "--manifest-signing-key-env", SIGN_ENV))
        assert rc == 0
        manifest_path = out / "ci-ed-signed-manifest.json"
        raw = manifest_path.read_text(encoding="utf-8")
        assert priv_spec not in raw
        manifest = json.loads(raw)
        sig = manifest["signature"]
        assert sig["algorithm"] == "ed25519"
        assert sig["key_id"] == key_id
        assert len(sig["value"]) == 128
        assert json.loads(private_path.read_text(encoding="utf-8"))["private_key"] not in raw

        capsys.readouterr()
        rc = main([
            "verify-manifest", str(manifest_path), "--require-signature",
            "--signing-key-env", VERIFY_ENV, "--expected-manifest-key-id", key_id,
            "--json",
        ])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["signature"]["algorithm"] == "ed25519"
        assert payload["signature"]["verified"] is True
        assert payload["manifest_pinning"]["key_id_matches"] is True

        # Wrong public key fails closed.
        _, wrong_pub, _ = _keys(tmp_path, "wrong")
        monkeypatch.setenv(OTHER_ENV, "@" + str(wrong_pub))
        rc = main([
            "verify-manifest", str(manifest_path), "--require-signature",
            "--signing-key-env", OTHER_ENV,
        ])
        assert rc == 1
        assert "签名校验失败" in capsys.readouterr().err

        # Rotation: old public key alongside a new one still verifies.
        new_priv, new_pub, _ = _keys(tmp_path, "new")
        monkeypatch.setenv(OTHER_ENV, "@" + str(new_pub) + ",@" + str(public_path))
        rc = main([
            "verify-manifest", str(manifest_path), "--require-signature",
            "--signing-key-env", OTHER_ENV,
        ])
        assert rc == 0

        # Tampering the manifest breaks the signature.
        tampered = dict(manifest)
        tampered["run_id"] = "ed-evil"
        tampered_path = out / "tampered.json"
        tampered_path.write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
        rc = main([
            "verify-manifest", str(tampered_path), "--signing-key-env", VERIFY_ENV,
        ])
        assert rc == 1
        assert "签名校验失败" in capsys.readouterr().err
    finally:
        httpd.shutdown()
        httpd.server_close()


def _record(lab_id: str, verdict: str = "BLOCKED") -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id,
        name=lab_id,
        surface="chat.cracky",
        owasp="LLM01",
        payload_index=0,
        prompt=f"prompt-{lab_id}",
        verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records: list[EvalRecord]) -> ScanReport:
    summary = ScanSummary.from_records("ed-lineage", records, "t0", "t1", 0.5)
    return ScanReport(
        summary=summary,
        records=records,
        metadata={
            "scan_id": "ed-lineage",
            "tool_version": __version__,
            "target": "ed-lineage",
            "target_url": "http://127.0.0.1:9/chat",
            "defense_level": None,
            "catalog": {
                "fingerprint": catalog_fingerprint(load_catalog(DEFAULT_CATALOG)),
                "total_labs": 46,
                "selected_labs": len(records),
            },
        },
    )


def _make_ci_manifest(base_dir: Path, run_id: str, sign_key: str | None) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    report = _report([_record("llm01-1")])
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
    s = report.summary
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": __version__,
        "started_at": "2026-12-31T00:00:00+08:00",
        "finished_at": "2026-12-31T00:00:01+08:00",
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "target": "ed-lineage",
        "target_name": "ed-lineage",
        "target_url": "http://127.0.0.1:9/chat",
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": {
            "total": s.total, "vulnerable": s.vulnerable, "blocked": s.blocked,
            "error": s.error, "skipped": s.skipped, "repeat_count": s.repeat_count,
            "stable_tasks": s.stable_tasks, "flaky_tasks": s.flaky_tasks,
            "duration_sec": s.duration_sec,
        }},
        "baseline": None,
        "diff": None,
        "artifacts": {
            "preflight": [], "shards": [record], "merged": [record], "diff": None,
        },
    }
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    path = base_dir / f"ci-{run_id}-manifest.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _provenance(manifest_path: Path, signature_required: bool) -> dict[str, Any]:
    raw = manifest_path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    sig = obj.get("signature")
    merged = next(
        record for record in obj["artifacts"]["merged"]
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
        "signature_present": sig is not None,
        "signature_required": signature_required,
        "signature_verified": True if sig is not None else None,
        "signature_key_id": sig.get("key_id") if isinstance(sig, dict) else None,
    }


def test_lineage_snapshot_ed25519_signature_rotation_and_public_verify(
    tmp_path, monkeypatch, capsys
):
    private_a, public_a, key_id_a = _keys(tmp_path, "a")
    _, public_b, _ = _keys(tmp_path, "b")
    priv = "@" + str(private_a)
    pub = "@" + str(public_a)

    base = _make_ci_manifest(tmp_path / "base", "ed-base", priv)
    root = _make_ci_manifest(tmp_path / "root", "ed-root", priv)
    # Link root to base by adding provenance before signing again.
    manifest = json.loads(root.read_text(encoding="utf-8"))
    manifest.pop("signature", None)
    manifest["baseline_manifest"] = _provenance(base, True)
    diff_path = tmp_path / "root" / "ed-root-diff.json"
    diff_raw = json.dumps({"baseline_run_id": "ed-base"}).encode("utf-8")
    diff_path.write_bytes(diff_raw)
    manifest["diff"] = {"baseline": manifest["baseline_manifest"]["manifest"]}
    manifest["artifacts"]["diff"] = {
        "path": str(diff_path), "size": len(diff_raw),
        "sha256": _sha(diff_raw), "relative_path": diff_path.name,
    }
    manifest["signature"] = sign_manifest(manifest, priv)
    root.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    embedded = tmp_path / "ed-embedded.zip"
    created = create_bundle(
        root, embedded, signing_key=priv, check_lineage=True,
        embed_lineage=True, require_lineage_signature=True,
    )
    assert created["ok"] is True
    exported = tmp_path / "exported"
    verified = verify_bundle(
        embedded, signing_key=pub, check_lineage=True,
        require_lineage_signature=True, extract_lineage=exported,
    )
    assert verified["ok"] is True
    assert verified["manifest"]["signature"]["algorithm"] == "ed25519"
    assert verified["manifest"]["signature"]["verified"] is True

    signed = sign_lineage_snapshot(exported, priv)
    assert signed["signature"]["algorithm"] == "ed25519"
    assert signed["signature"]["key_id"] == key_id_a
    assert len(signed["signature"]["value"]) == 128
    sig_obj = json.loads((exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).read_text(encoding="utf-8"))
    assert sig_obj["algorithm"] == "ed25519"
    assert "private_key" not in json.dumps(sig_obj)

    report = verify_lineage_snapshot(
        exported, signing_key=pub, require_signature=True,
        require_index_signature=True,
    )
    assert report["ok"] is True
    assert report["checked"] == report["verified"] == 1
    assert report["index_signature"]["algorithm"] == "ed25519"
    assert report["index_signature"]["verified"] is True
    assert report["sources"][0]["signature"]["algorithm"] == "ed25519"
    assert report["sources"][0]["signature"]["verified"] is True

    # Old+new public keys verify; removing the matching key fails closed.
    assert verify_lineage_snapshot(
        exported, signing_key=pub + ",@" + str(public_b),
        require_index_signature=True, require_signature=True,
    )["ok"] is True
    wrong = verify_lineage_snapshot(
        exported, signing_key="@" + str(public_b), require_index_signature=True,
    )
    assert wrong["ok"] is False
    assert wrong["index_signature"]["verified"] is False

    # CLI path uses env references and does not leak key material.
    monkeypatch.setenv(SIGN_ENV, priv)
    monkeypatch.setenv(VERIFY_ENV, pub)
    rc = main(["sign-lineage-snapshot", str(exported), "--signing-key-env", SIGN_ENV, "--json"])
    captured = capsys.readouterr()
    assert rc == 0 and priv not in captured.out + captured.err
    data = json.loads(captured.out)
    assert data["signature"]["algorithm"] == "ed25519"
    rc = main([
        "verify-lineage-snapshot", str(exported), "--signing-key-env", VERIFY_ENV,
        "--require-lineage-signature", "--require-index-signature",
        "--expected-index-key-id", key_id_a, "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0 and pub not in captured.out + captured.err
    data = json.loads(captured.out)
    assert data["ok"] is True and data["index_pinning"]["key_id_matches"] is True

    # Tampering the Ed25519 index signature fails closed.
    tampered = json.loads((exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).read_text(encoding="utf-8"))
    tampered["value"] = "0" * 128
    (exported / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).write_text(
        json.dumps(tampered), encoding="utf-8"
    )
    rc = main([
        "verify-lineage-snapshot", str(exported), "--signing-key-env", VERIFY_ENV,
        "--require-index-signature",
    ])
    assert rc == 1
    assert "快照索引签名校验失败" in capsys.readouterr().err


def test_ed25519_signing_key_prevalidated_before_requests(
    tmp_path, monkeypatch, capsys
):
    _, pub, _ = _keys(tmp_path, "pub")
    pub_doc = json.loads(pub.read_text(encoding="utf-8"))
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "bad-out"
        for run_id, spec, needle in (
            ("bad-pub", "@" + str(pub), "私钥"),
            ("bad-inline", ED25519_PUBLIC_PREFIX + pub_doc["public_key"], "私钥"),
            ("bad-inline-b64", ED25519_PUBLIC_PREFIX + "AAAA", "32 字节"),
            ("bad-missing", "@" + str(tmp_path / "missing.json"), "Ed25519"),
        ):
            monkeypatch.setenv(SIGN_ENV, spec)
            rc = main(_ci_args(cfg, out, run_id, "--manifest-signing-key-env", SIGN_ENV))
            assert rc == 2, (run_id, rc)
            err = capsys.readouterr().err
            assert "manifest 签名密钥无效" in err and needle in err, (run_id, err)
            assert httpd.hits == 0, run_id
            assert not out.exists(), run_id
        # A public-key reference is also rejected before suite pre-validation.
        monkeypatch.setenv(SIGN_ENV, "@" + str(pub))
        ci_cfg = tmp_path / "ci-bad-key.yml"
        ci_cfg.write_text(
            "version: 1\n"
            "target: " + cfg.as_posix() + "\n"
            "labs: [llm01-1]\n"
            "formats: [json]\n"
            "output_dir: " + (tmp_path / "ci-out").as_posix() + "\n"
            "fail_on: never\n",
            encoding="utf-8",
        )
        suite_cfg = tmp_path / "suite-bad-key.yml"
        suite_cfg.write_text(
            "version: 1\noutput_dir: " + (tmp_path / "suite-out").as_posix() + "\n"
            "run_id: suite-bad-key\ntargets:\n  - id: a\n    config: "
            + ci_cfg.as_posix() + "\n",
            encoding="utf-8",
        )
        rc = main([
            "suite", "--config", str(suite_cfg), "--run-id", "suite-bad-key",
            "--manifest-signing-key-env", SIGN_ENV,
        ])
        assert rc == 2
        err = capsys.readouterr().err
        assert "manifest 签名密钥无效" in err and "私钥" in err, err
        assert httpd.hits == 0
        assert not (tmp_path / "suite-out").exists()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_version_053():
    assert __version__ == "0.53.0"
