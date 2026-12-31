"""Tests for 0.57.0 append-only tamper-evident audit log."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aisec_eval import __version__
from aisec_eval.audit_log import (
    AUDIT_ENTRY_SCHEMA,
    GENESIS_HASH,
    _canonical_bytes,
    _sign_entry,
)
from aisec_eval.cli import main
from aisec_eval.keys import write_ed25519_keypair

HMAC_ENV = "AISEC_TEST_057_AUDIT_HMAC_KEY"
OTHER_HMAC_ENV = "AISEC_TEST_057_AUDIT_OTHER_HMAC_KEY"
PRIV1_ENV = "AISEC_TEST_057_AUDIT_ED_PRIV1"
PRIV2_ENV = "AISEC_TEST_057_AUDIT_ED_PRIV2"
PUB1_ENV = "AISEC_TEST_057_AUDIT_ED_PUB1"
PUB2_ENV = "AISEC_TEST_057_AUDIT_ED_PUB2"
BAD_ENV = "AISEC_TEST_057_AUDIT_ED_BAD"
HMAC_KEY = "unit-057-audit-hmac-secret"
OTHER_HMAC_KEY = "unit-057-audit-other-hmac-secret"
MISSING_ENV = "AISEC_TEST_057_AUDIT_MISSING"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_id(key: str | bytes) -> str:
    raw = key.encode("utf-8") if isinstance(key, str) else key
    return hashlib.sha256(raw).hexdigest()[:16]


def _run(main_args: list[str], capsys) -> tuple[int, str, str]:
    code = main(main_args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _json_output(out: str) -> dict:
    return json.loads(out)


def _append(log: Path, *extra: str, capsys) -> tuple[int, dict | None, str]:
    code, out, err = _run(
        ["audit-append", str(log), "--signing-key-env", HMAC_ENV, "--json", *extra],
        capsys,
    )
    return code, (_json_output(out) if code == 0 and out.strip() else None), err


def _verify(log: Path, *extra: str, capsys) -> tuple[int, dict | None, str]:
    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", HMAC_ENV, "--json", *extra],
        capsys,
    )
    return code, (_json_output(out) if out.strip() else None), err


def _rewrite_entries(log: Path, entries: list[dict]) -> None:
    raw = "".join(
        json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
        for entry in entries
    )
    log.write_bytes(raw.encode("utf-8"))


def _resign_entry(entry: dict, key: str) -> dict:
    core = {
        k: v
        for k, v in entry.items()
        if k not in {"entry_hash", "signature"}
    }
    entry_hash = hashlib.sha256(_canonical_bytes(core)).hexdigest()
    unsigned = {**core, "entry_hash": entry_hash}
    signature = _sign_entry(unsigned, key)
    return {**unsigned, "signature": signature}


def test_audit_append_verify_hmac_chain_pins_and_report(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit" / "audit-log.jsonl"
    artifact = tmp_path / "bundle.zip"
    artifact.write_bytes(b"unit-057-artifact-bytes")
    key_id = _key_id(HMAC_KEY)

    code, report1, err = _append(
        log,
        "--event",
        "verify-manifest",
        "--artifact",
        str(artifact),
        "--note",
        "first audit entry",
        "--timestamp",
        "2026-12-31T10:00:00Z",
        capsys=capsys,
    )
    assert code == 0 and err == ""
    assert report1 is not None
    assert report1["ok"] is True
    assert report1["schema_version"] == AUDIT_ENTRY_SCHEMA
    assert report1["entries"] == 1 and report1["seq"] == 1
    assert report1["event"] == "verify-manifest"
    assert report1["note"] == "first audit entry"
    assert report1["timestamp"] == "2026-12-31T10:00:00Z"
    assert report1["prev_hash"] == GENESIS_HASH
    assert len(report1["entry_hash"]) == 64
    assert report1["head_hash"] == report1["entry_hash"]
    assert report1["signature_algorithm"] == "hmac-sha256"
    assert report1["signature_key_id"] == key_id
    assert report1["signature_verified"] is True
    assert report1["artifact"] == {
        "name": "bundle.zip",
        "size": len(b"unit-057-artifact-bytes"),
        "sha256": _sha(b"unit-057-artifact-bytes"),
    }
    assert report1["log"] == str(log)
    first_bytes = log.read_bytes()
    assert first_bytes.count(b"\n") == 1
    assert first_bytes.endswith(b"\n") and b"\r" not in first_bytes
    assert HMAC_KEY.encode() not in first_bytes

    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "bundle-verified",
            "--timestamp",
            "2026-12-31T10:05:00Z",
            "--signing-key-env",
            HMAC_ENV,
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert "已追加审计日志：条目=2" in out and "事件=bundle-verified" in out
    assert f"key_id={key_id}" in out
    first_line, second_line = log.read_text(encoding="utf-8").splitlines()
    first_entry = json.loads(first_line)
    second_entry = json.loads(second_line)
    assert log.read_bytes().startswith(first_bytes)
    assert first_entry["signature"]["value"] == json.loads(first_bytes)["signature"]["value"]
    assert second_entry["seq"] == 2
    assert second_entry["prev_hash"] == first_entry["entry_hash"]
    assert second_entry["signature"]["key_id"] == key_id
    assert "artifact" not in second_entry and "note" not in second_entry
    second_hash = second_entry["entry_hash"]

    code, report, err = _run(
        ["audit-verify", str(log), "--json"], capsys
    )
    assert code == 0 and err == ""
    payload = _json_output(report)
    assert payload["ok"] is True
    assert payload["entries"] == 2
    assert payload["head_hash"] == second_hash
    assert payload["first_timestamp"] == "2026-12-31T10:00:00Z"
    assert payload["last_timestamp"] == "2026-12-31T10:05:00Z"
    assert payload["signature"] == {
        "present": True,
        "required": False,
        "verified": None,
        "algorithms": ["hmac-sha256"],
        "key_ids": [key_id],
    }
    assert payload["errors"] == []
    assert "pinning" not in payload

    code, report, err = _verify(
        log, "--require-signature", capsys=capsys
    )
    assert code == 0 and err == ""
    assert report["signature"]["required"] is True
    assert report["signature"]["verified"] is True
    assert report["signature"]["key_ids"] == [key_id]

    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", HMAC_ENV],
        capsys,
    )
    assert code == 0 and err == ""
    assert out.startswith("审计日志校验通过：条目=2")
    assert f"head_hash={second_hash}" in out
    assert f"签名=verified(key_ids={key_id})" in out

    code, report, err = _verify(
        log,
        "--expected-head-sha256",
        f"sha256:{second_hash.upper()}",
        "--expected-entries",
        "2",
        "--expected-head-key-id",
        key_id.upper(),
        capsys=capsys,
    )
    assert code == 0 and err == ""
    pinning = report["pinning"]
    assert pinning["enabled"] is True
    assert pinning["head_sha256_matches"] is True
    assert pinning["entries_matches"] is True
    assert pinning["head_key_id_matches"] is True
    assert pinning["errors"] == []
    assert report["ok"] is True

    code, report, err = _verify(
        log,
        "--expected-head-sha256",
        "f" * 64,
        capsys=capsys,
    )
    assert code == 1 and err == ""
    assert report["ok"] is False
    assert report["pinning"]["head_sha256_matches"] is False
    assert any("head_hash 与 expected_head_sha256 不匹配" in e for e in report["errors"])

    code, report, err = _verify(
        log, "--expected-entries", "3", capsys=capsys
    )
    assert code == 1
    assert report["pinning"]["entries_matches"] is False
    assert any("条目数与 expected_entries 不匹配" in e for e in report["errors"])

    code, report, err = _verify(
        log, "--expected-head-key-id", "0" * 16, capsys=capsys
    )
    assert code == 1
    assert report["pinning"]["head_key_id_matches"] is False
    assert any("expected_head_key_id 不匹配" in e for e in report["errors"])

    for bad_args, expected in [
        (["--expected-head-sha256", "not-a-hash"], "expected_head_sha256"),
        (["--expected-entries", "0"], "expected_entries"),
        (["--expected-head-key-id", "xyz"], "expected_head_key_id"),
    ]:
        code, out, err = _run(
            ["audit-verify", str(log), "--json", *bad_args], capsys
        )
        assert code == 2 and out == ""
        assert expected in err

    code, out, err = _run(
        ["audit-verify", str(log), "--require-signature", "--json"], capsys
    )
    assert code == 2 and "需要同时提供 --signing-key-env" in err
    code, out, err = _run(
        ["audit-verify", str(log), "--expected-head-key-id", key_id], capsys
    )
    assert code == 2 and "需要同时提供 --signing-key-env" in err


def test_audit_append_ed25519_rotation_and_key_errors(tmp_path, capsys, monkeypatch):
    key_dir1 = tmp_path / "keys1"
    key_dir2 = tmp_path / "keys2"
    info1 = write_ed25519_keypair(key_dir1)
    info2 = write_ed25519_keypair(key_dir2)
    priv1 = f"@{key_dir1 / 'ed25519-private.json'}"
    priv2 = f"@{key_dir2 / 'ed25519-private.json'}"
    pub1 = f"@{key_dir1 / 'ed25519-public.json'}"
    pub2 = f"@{key_dir2 / 'ed25519-public.json'}"
    monkeypatch.setenv(PRIV1_ENV, priv1)
    monkeypatch.setenv(PRIV2_ENV, priv2)
    monkeypatch.setenv(PUB1_ENV, pub1)
    monkeypatch.setenv(PUB2_ENV, pub2)
    monkeypatch.setenv(BAD_ENV, "ed25519-public:not-base64")
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit-ed25519.jsonl"

    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "ed25519-entry-1",
            "--timestamp",
            "2026-12-31T11:00:00Z",
            "--signing-key-env",
            PRIV1_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    first = _json_output(out)
    assert first["signature_algorithm"] == "ed25519"
    assert first["signature_key_id"] == info1["key_id"]
    assert first["signature_verified"] is True
    assert info1["key_id"] != info2["key_id"]
    first_entry = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert len(first_entry["signature"]["value"]) == 128
    private_doc = json.loads(Path(info1["private_key_file"]).read_text(encoding="utf-8"))
    assert private_doc["private_key"] not in log.read_text(encoding="utf-8")

    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "ed25519-entry-2-rotated",
            "--timestamp",
            "2026-12-31T11:01:00Z",
            "--signing-key-env",
            PRIV2_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    second = _json_output(out)
    assert second["signature_algorithm"] == "ed25519"
    assert second["signature_key_id"] == info2["key_id"]
    assert second["prev_hash"] == first["entry_hash"]
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 2 and entries[1]["signature"]["key_id"] == info2["key_id"]

    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", PUB1_ENV, "--require-signature", "--json"],
        capsys,
    )
    assert code == 1
    report = _json_output(out)
    assert report["ok"] is False
    assert report["signature"]["verified"] is False
    assert any("第 2 条审计日志签名校验失败" in e for e in report["errors"])

    monkeypatch.setenv("AISEC_TEST_057_AUDIT_ED_ROTATED", f"{pub1},{pub2}")
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            "AISEC_TEST_057_AUDIT_ED_ROTATED",
            "--require-signature",
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    rotated = _json_output(out)
    assert rotated["ok"] is True
    assert rotated["signature"]["verified"] is True
    assert rotated["signature"]["algorithms"] == ["ed25519"]
    assert rotated["signature"]["key_ids"] == sorted([info1["key_id"], info2["key_id"]])

    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            "AISEC_TEST_057_AUDIT_ED_ROTATED",
            "--expected-head-key-id",
            info2["key_id"],
            "--json",
        ],
        capsys,
    )
    assert code == 0
    assert _json_output(out)["pinning"]["head_key_id_matches"] is True
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            "AISEC_TEST_057_AUDIT_ED_ROTATED",
            "--expected-head-key-id",
            info1["key_id"],
            "--json",
        ],
        capsys,
    )
    assert code == 1
    assert _json_output(out)["pinning"]["head_key_id_matches"] is False

    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", PRIV2_ENV, "--require-signature"],
        capsys,
    )
    assert code == 1 and "第 1 条审计日志签名校验失败" in err

    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", HMAC_ENV, "--json"], capsys
    )
    assert code == 1
    report = _json_output(out)
    assert report["ok"] is False
    assert any("签名算法为 ed25519，但提供的验证密钥为 hmac-sha256" in e for e in report["errors"])

    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", BAD_ENV, "--json"], capsys
    )
    assert code == 2 and "验证密钥无效" in err
    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", MISSING_ENV], capsys
    )
    assert code == 2 and "未设置或为空" in err

    before = log.read_bytes()
    code, out, err = _run(
        ["audit-append", str(log), "--event", "no-key", "--timestamp", "2026-12-31T11:02:00Z"],
        capsys,
    )
    assert code == 2 and "必须通过 --signing-key-env" in err
    assert log.read_bytes() == before

    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "public-cannot-sign",
            "--timestamp",
            "2026-12-31T11:02:00Z",
            "--signing-key-env",
            PUB1_ENV,
        ],
        capsys,
    )
    assert code == 2 and "Ed25519 签名需要私钥" in err
    assert log.read_bytes() == before

    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "bad-key",
            "--timestamp",
            "2026-12-31T11:02:00Z",
            "--signing-key-env",
            BAD_ENV,
        ],
        capsys,
    )
    assert code == 2 and "签名密钥无效" in err
    assert log.read_bytes() == before


def test_audit_log_tamper_matrix_truncation_and_anchors(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit.jsonl"
    for seq, event in enumerate(["entry-one", "entry-two", "entry-three"], start=1):
        code, _, err = _append(
            log,
            "--event",
            event,
            "--timestamp",
            f"2026-12-31T12:0{seq}:00Z",
            capsys=capsys,
        )
        assert code == 0 and err == ""
    original_bytes = log.read_bytes()
    entries = [json.loads(line) for line in original_bytes.decode("utf-8").splitlines()]
    assert len(entries) == 3
    original_head = entries[-1]["entry_hash"]

    # 1) modify a field without recomputing entry_hash
    tampered = json.loads(json.dumps(entries))
    tampered[0]["event"] = "tampered-event"
    case = tmp_path / "case-hash.jsonl"
    _rewrite_entries(case, tampered)
    code, report, err = _verify(case, capsys=capsys)
    assert code == 1
    assert any("entry_hash 不匹配" in e for e in report["errors"])

    # 2) recompute entry_hash but keep old signature (single-entry prefix)
    tampered = json.loads(json.dumps(entries[0]))
    tampered["event"] = "tampered-event"
    core = {k: v for k, v in tampered.items() if k not in {"entry_hash", "signature"}}
    tampered["entry_hash"] = hashlib.sha256(_canonical_bytes(core)).hexdigest()
    _rewrite_entries(case, [tampered])
    code, report, err = _verify(case, capsys=capsys)
    assert code == 1
    assert any("第 1 条审计日志签名校验失败" in e for e in report["errors"])

    # 2b) same rehashed multi-entry log: chain breaks at entry 2 because prev_hash is stale
    tampered_multi = json.loads(json.dumps(entries))
    tampered_multi[0]["event"] = "tampered-event"
    core = {
        k: v for k, v in tampered_multi[0].items() if k not in {"entry_hash", "signature"}
    }
    tampered_multi[0]["entry_hash"] = hashlib.sha256(_canonical_bytes(core)).hexdigest()
    _rewrite_entries(case, tampered_multi)
    code, out, err = _run(["audit-verify", str(case), "--json"], capsys)
    assert code == 1  # chain broken at entry 2 because prev_hash still points to old hash
    assert any(
        "prev_hash 与前一条 entry_hash 不匹配" in e
        for e in _json_output(out)["errors"]
    )

    # 3) rehash + re-sign entry 1 with the real key; chain must still break at entry 2
    tampered = json.loads(json.dumps(entries))
    tampered[0]["event"] = "tampered-event"
    tampered[0] = _resign_entry(tampered[0], HMAC_KEY)
    _rewrite_entries(case, tampered)
    code, report, err = _verify(case, capsys=capsys)
    assert code == 1
    assert any("prev_hash 与前一条 entry_hash 不匹配" in e for e in report["errors"])

    # 4) delete the middle entry -> seq discontinuity
    _rewrite_entries(case, [entries[0], entries[2]])
    code, report, err = _verify(case, capsys=capsys)
    assert code == 1
    assert any("seq 不连续" in e for e in report["errors"])

    # 5) reorder entries -> seq or prev_hash error
    _rewrite_entries(case, [entries[0], entries[2], entries[1]])
    code, report, err = _verify(case, capsys=capsys)
    assert code == 1
    assert any("seq 不连续" in e or "prev_hash" in e for e in report["errors"])

    # 6) valid prefix truncation: passes chain-only, caught by external anchors
    prefix = tmp_path / "case-prefix.jsonl"
    prefix.write_bytes(b"\n".join(original_bytes.splitlines()[:2]) + b"\n")
    code, report, err = _verify(prefix, capsys=capsys)
    assert code == 0
    assert report["entries"] == 2
    code, report, err = _verify(
        prefix, "--expected-entries", "3", capsys=capsys
    )
    assert code == 1
    assert report["pinning"]["entries_matches"] is False
    code, report, err = _verify(
        prefix, "--expected-head-sha256", original_head, capsys=capsys
    )
    assert code == 1
    assert report["pinning"]["head_sha256_matches"] is False

    # 7) truncated mid-line (no trailing newline)
    partial = tmp_path / "case-partial.jsonl"
    partial.write_bytes(original_bytes[:-10])
    code, report, err = _verify(partial, capsys=capsys)
    assert code == 1
    assert any("换行符" in e or "不是合法 JSON" in e for e in report["errors"])

    # 8) duplicate JSON field
    duplicate = tmp_path / "case-duplicate.jsonl"
    first_line = original_bytes.splitlines()[0].decode("utf-8")
    duplicate.write_text(
        "\n".join(
            [
                first_line[:-1] + ',"event":"duplicate-event"}',
                *original_bytes.decode("utf-8").splitlines()[1:],
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    code, report, err = _verify(duplicate, capsys=capsys)
    assert code == 1
    assert any("重复 JSON 字段" in e for e in report["errors"])

    # 9) unknown field, missing field, bad schema, bad seq, empty line, empty file
    case = tmp_path / "case-shape.jsonl"
    modified = [json.loads(json.dumps(e)) for e in entries]
    modified[0]["extra"] = 1
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("未知字段：extra" in e for e in report["errors"])

    modified = [json.loads(json.dumps(e)) for e in entries]
    del modified[0]["prev_hash"]
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("缺少字段：prev_hash" in e for e in report["errors"])

    modified = [json.loads(json.dumps(e)) for e in entries]
    modified[0]["schema_version"] = "aisec-audit-log-entry/2"
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("schema_version 非法" in e for e in report["errors"])

    modified = [json.loads(json.dumps(entries[0]))]
    modified[0]["seq"] = 2
    modified[0] = _resign_entry(modified[0], HMAC_KEY)
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("seq 不连续" in e for e in report["errors"])

    case.write_bytes(original_bytes.replace(b"\n", b"\n\n", 1))
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("为空行" in e for e in report["errors"])

    case.write_bytes(b"")
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("审计日志为空" in e for e in report["errors"])

    case.write_bytes(b"\xff\xfe\x00not-utf8\n")
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("不是合法 UTF-8" in e for e in report["errors"])

    # 10) timestamp regression in a fully re-signed chain
    modified = [json.loads(json.dumps(e)) for e in entries]
    modified[1]["timestamp"] = "2026-12-31T11:59:00Z"
    modified[1] = _resign_entry(modified[1], HMAC_KEY)
    modified[2]["prev_hash"] = modified[1]["entry_hash"]
    modified[2] = _resign_entry(modified[2], HMAC_KEY)
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1
    assert any("timestamp 早于上一条" in e for e in report["errors"])

    # 11) wrong signature value (tamper after signing) and wrong key
    modified = [json.loads(json.dumps(e)) for e in entries]
    modified[0]["signature"]["value"] = "0" * 64
    _rewrite_entries(case, modified)
    code, report, _ = _verify(case, capsys=capsys)
    assert code == 1 and any("签名校验失败" in e for e in report["errors"])
    monkeypatch.setenv(OTHER_HMAC_ENV, OTHER_HMAC_KEY)
    code, out, err = _run(
        ["audit-verify", str(log), "--signing-key-env", OTHER_HMAC_ENV, "--json"],
        capsys,
    )
    assert code == 1
    assert _json_output(out)["signature"]["verified"] is False

    # 12) original untouched log still verifies with anchors
    code, report, err = _verify(
        log,
        "--expected-head-sha256",
        original_head,
        "--expected-entries",
        "3",
        "--require-signature",
        capsys=capsys,
    )
    assert code == 0 and report["ok"] is True


def test_audit_append_validation_errors_preserve_existing_log(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit.jsonl"
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"abc")
    code, first, err = _append(
        log,
        "--event",
        "first",
        "--timestamp",
        "2026-12-31T13:00:00Z",
        capsys=capsys,
    )
    assert code == 0 and err == ""
    before = log.read_bytes()

    bad_cases = [
        (["--event", "  "], "event 不能为空"),
        (["--event", "x" * 201], "event 不能超过 200 字符"),
        (["--event", "ok", "--note", "   "], "note 不能为空"),
        (["--event", "ok", "--note", "x" * 2001], "note 不能超过 2000 字符"),
        (["--event", "ok", "--timestamp", "2026-12-31 13:00:00"], "UTC 秒级时间戳"),
        (["--event", "ok", "--timestamp", "2026-12-31T12:59:59Z"], "不能早于上一条条目"),
    ]
    for args, expected in bad_cases:
        code, out, err = _run(
            ["audit-append", str(log), "--signing-key-env", HMAC_ENV, *args],
            capsys,
        )
        assert code == 2 and expected in err
        assert log.read_bytes() == before

    code, out, err = _run(
        ["audit-append", str(log), "--event", "missing-artifact", "--artifact", str(tmp_path / "none.bin"), "--signing-key-env", HMAC_ENV],
        capsys,
    )
    assert code == 2 and "审计对象文件不存在" in err
    assert log.read_bytes() == before
    code, out, err = _run(
        ["audit-append", str(log), "--event", "dir-artifact", "--artifact", str(tmp_path), "--signing-key-env", HMAC_ENV],
        capsys,
    )
    assert code == 2 and "不存在或不是普通文件" in err
    assert log.read_bytes() == before

    # corrupted existing log: append must refuse and preserve bytes
    corrupted = tmp_path / "corrupted.jsonl"
    corrupted.write_bytes(before.replace(b"first", b"f1rst"))
    corrupted_before = corrupted.read_bytes()
    code, out, err = _run(
        ["audit-append", str(corrupted), "--event", "after-corrupt", "--signing-key-env", HMAC_ENV],
        capsys,
    )
    assert code == 2 and "已有审计日志无效，拒绝追加" in err
    assert corrupted.read_bytes() == corrupted_before

    # directory instead of file and missing log for verify
    code, out, err = _run(
        ["audit-append", str(tmp_path), "--event", "dir-log", "--signing-key-env", HMAC_ENV],
        capsys,
    )
    assert code == 2 and "不是普通文件" in err
    code, out, err = _run(
        ["audit-verify", str(tmp_path / "missing.jsonl")], capsys
    )
    assert code == 2 and "不存在" in err

    # missing env variable on append
    code, out, err = _run(
        ["audit-append", str(log), "--event", "ok", "--signing-key-env", MISSING_ENV],
        capsys,
    )
    assert code == 2 and "未设置或为空" in err
    assert log.read_bytes() == before

    # third append with a later timestamp still works and preserves prefix
    code, third, err = _append(
        log,
        "--event",
        "second",
        "--timestamp",
        "2026-12-31T13:05:00Z",
        "--artifact",
        str(artifact),
        capsys=capsys,
    )
    assert code == 0 and err == ""
    assert third["seq"] == 2 and third["prev_hash"] == first["entry_hash"]
    assert third["artifact"] == {
        "name": "artifact.bin",
        "size": 3,
        "sha256": _sha(b"abc"),
    }
    assert log.read_bytes().startswith(before)


def test_audit_log_limits_and_version(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit.jsonl"
    code, first, err = _append(
        log,
        "--event",
        "limit-entry",
        "--timestamp",
        "2026-12-31T14:00:00Z",
        capsys=capsys,
    )
    assert code == 0

    import aisec_eval.audit_log as audit_log

    monkeypatch.setattr(audit_log, "AUDIT_LOG_MAX_ENTRIES", 1)
    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            "over-limit",
            "--timestamp",
            "2026-12-31T14:01:00Z",
            "--signing-key-env",
            HMAC_ENV,
        ],
        capsys,
    )
    assert code == 2 and "条目数将超过上限" in err
    monkeypatch.setattr(audit_log, "AUDIT_LOG_MAX_ENTRIES", 100000)

    monkeypatch.setattr(audit_log, "AUDIT_LOG_MAX_BYTES", 10)
    code, out, err = _run(
        ["audit-verify", str(log), "--json"], capsys
    )
    assert code == 2 and "超过大小上限" in err
    monkeypatch.setattr(audit_log, "AUDIT_LOG_MAX_BYTES", 64 * 1024 * 1024)

    assert __version__ == "0.58.0"
    assert first["schema_version"] == "aisec-audit-log-entry/1"
