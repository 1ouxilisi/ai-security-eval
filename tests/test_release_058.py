"""Tests for 0.59.0 signed external anchors for the audit log."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aisec_eval import __version__
from aisec_eval.audit_log import (
    AUDIT_ANCHOR_SCHEMA,
    AuditLogError,
    create_audit_anchor,
    load_audit_anchor_file,
)
from aisec_eval.cli import main
from aisec_eval.keys import write_ed25519_keypair

HMAC_ENV = "AISEC_TEST_058_ANCHOR_HMAC"
OTHER_HMAC_ENV = "AISEC_TEST_058_ANCHOR_OTHER_HMAC"
BAD_HMAC_ENV = "AISEC_TEST_058_ANCHOR_BAD_HMAC"
PRIV1_ENV = "AISEC_TEST_058_ANCHOR_ED_PRIV1"
PRIV2_ENV = "AISEC_TEST_058_ANCHOR_ED_PRIV2"
PUB1_ENV = "AISEC_TEST_058_ANCHOR_ED_PUB1"
PUB2_ENV = "AISEC_TEST_058_ANCHOR_ED_PUB2"
HMAC_KEY = "unit-058-audit-anchor-hmac-secret"
OTHER_HMAC_KEY = "unit-058-audit-anchor-other-secret"
MISSING_ENV = "AISEC_TEST_058_ANCHOR_MISSING"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _key_id(key: str | bytes) -> str:
    raw = key.encode("utf-8") if isinstance(key, str) else key
    return hashlib.sha256(raw).hexdigest()[:16]


def _run(args: list[str], capsys) -> tuple[int, str, str]:
    code = main(args)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _append(log: Path, event: str, timestamp: str, capsys) -> dict:
    code, out, err = _run(
        [
            "audit-append",
            str(log),
            "--event",
            event,
            "--timestamp",
            timestamp,
            "--signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == "", (code, out, err)
    return json.loads(out)


def _anchor(
    log: Path,
    output: Path,
    *,
    capsys,
    anchored_at: str | None = None,
    key_env: str = HMAC_ENV,
) -> tuple[int, dict | None, str]:
    args = [
        "audit-anchor",
        str(log),
        "--output",
        str(output),
        "--signing-key-env",
        key_env,
        "--json",
    ]
    if anchored_at is not None:
        args.extend(["--anchored-at", anchored_at])
    code, out, err = _run(args, capsys)
    return code, (json.loads(out) if out.strip() else None), err


def _verify_anchor(
    log: Path,
    anchor: Path,
    *,
    capsys,
    log_key_env: str | None = HMAC_ENV,
    anchor_key_env: str | None = HMAC_ENV,
) -> tuple[int, dict, str]:
    args = ["audit-verify", str(log), "--anchor-file", str(anchor), "--json"]
    if log_key_env is not None:
        args.extend(["--signing-key-env", log_key_env])
    if anchor_key_env is not None:
        args.extend(["--anchor-signing-key-env", anchor_key_env])
    code, out, err = _run(args, capsys)
    payload = json.loads(out) if out.strip() else {}
    return code, payload, err


def test_audit_anchor_create_verify_growth_and_text(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    monkeypatch.setenv(OTHER_HMAC_ENV, OTHER_HMAC_KEY)
    log = tmp_path / "logs" / "audit.jsonl"
    first = _append(log, "first", "2026-12-31T09:00:00Z", capsys)
    second = _append(log, "second", "2026-12-31T09:05:00Z", capsys)
    raw = log.read_bytes()
    anchor = tmp_path / "anchors" / "anchor-1.json"
    key_id = _key_id(HMAC_KEY)

    code, report, err = _anchor(
        log,
        anchor,
        anchored_at="2026-12-31T09:10:00Z",
        capsys=capsys,
    )
    assert code == 0 and err == ""
    assert report is not None
    assert report["ok"] is True
    assert report["schema_version"] == AUDIT_ANCHOR_SCHEMA
    assert report["entries"] == 2
    assert report["log_size"] == len(raw)
    assert report["prefix_sha256"] == _sha(raw)
    assert report["head_hash"] == second["head_hash"]
    assert report["first_timestamp"] == "2026-12-31T09:00:00Z"
    assert report["last_timestamp"] == "2026-12-31T09:05:00Z"
    assert report["anchored_at"] == "2026-12-31T09:10:00Z"
    assert report["signature_algorithm"] == "hmac-sha256"
    assert report["signature_key_id"] == key_id
    assert report["signature_verified"] is True
    assert report["log"] == str(log) and report["anchor"] == str(anchor)
    assert report["anchor_file_sha256"] == _sha(anchor.read_bytes())
    assert report["anchor_file_size"] == anchor.stat().st_size
    assert HMAC_KEY.encode() not in anchor.read_bytes()
    stored = json.loads(anchor.read_text(encoding="utf-8"))
    assert set(stored) == {
        "schema_version",
        "anchored_at",
        "entries",
        "log_size",
        "prefix_sha256",
        "head_hash",
        "first_timestamp",
        "last_timestamp",
        "signature",
    }
    assert stored["head_hash"] == second["head_hash"]
    assert anchor.read_bytes().count(b"\n") == 1
    assert b"\r" not in anchor.read_bytes()

    code, payload, err = _verify_anchor(log, anchor, capsys=capsys)
    assert code == 0 and err == ""
    assert payload["ok"] is True and payload["errors"] == []
    block = payload["anchor"]
    assert block["enabled"] is True
    assert block["source"] == str(anchor)
    assert block["file_sha256"] == report["anchor_file_sha256"]
    assert block["anchored_at"] == "2026-12-31T09:10:00Z"
    assert block["anchor_entries"] == 2 and block["current_entries"] == 2
    assert block["anchor_head_hash"] == second["head_hash"]
    assert block["current_head_hash"] == second["head_hash"]
    assert block["anchor_log_size"] == len(raw)
    assert block["current_file_size"] == len(raw)
    assert block["anchor_prefix_sha256"] == _sha(raw)
    assert block["prefix_matches"] is True
    assert block["entries_matches"] is True
    assert block["head_matches"] is True
    assert block["log_grew"] is False
    assert block["signature"] == {
        "algorithm": "hmac-sha256",
        "key_id": key_id,
        "verified": True,
    }
    assert block["errors"] == []

    # Text output with anchor mentions verified anchor and growth state.
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            HMAC_ENV,
            "--anchor-file",
            str(anchor),
            "--anchor-signing-key-env",
            HMAC_ENV,
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert out.startswith("审计日志校验通过：条目=2")
    assert "锚点=verified(entries=2,current=2,grew=false)" in out

    # Text output for audit-anchor.
    anchor_text = tmp_path / "anchors" / "anchor-text.json"
    code, out, err = _run(
        [
            "audit-anchor",
            str(log),
            "--output",
            str(anchor_text),
            "--anchored-at",
            "2026-12-31T09:10:00Z",
            "--signing-key-env",
            HMAC_ENV,
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert out.startswith("已生成审计锚点：条目=2")
    assert f"head_hash={second['head_hash']}" in out
    assert f"key_id={key_id}" in out
    assert f"锚点={anchor_text}" in out

    # Log growth after anchoring remains valid and is reported as grew=true.
    third = _append(log, "third", "2026-12-31T09:20:00Z", capsys)
    assert third["seq"] == 3
    code, payload, err = _verify_anchor(log, anchor, capsys=capsys)
    assert code == 0 and err == ""
    assert payload["ok"] is True and payload["errors"] == []
    block = payload["anchor"]
    assert block["anchor_entries"] == 2 and block["current_entries"] == 3
    assert block["anchor_head_hash"] == second["head_hash"]
    assert block["current_head_hash"] == third["head_hash"]
    assert block["prefix_matches"] is True
    assert block["entries_matches"] is True
    assert block["head_matches"] is True
    assert block["log_grew"] is True
    assert block["current_file_size"] == log.stat().st_size
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            HMAC_ENV,
            "--anchor-file",
            str(anchor),
            "--anchor-signing-key-env",
            HMAC_ENV,
        ],
        capsys,
    )
    assert code == 0 and "锚点=verified(entries=2,current=3,grew=true)" in out

    # Combined pins + anchor + signature all work together.
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            HMAC_ENV,
            "--require-signature",
            "--expected-entries",
            "3",
            "--expected-head-sha256",
            third["head_hash"],
            "--anchor-file",
            str(anchor),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["pinning"]["entries_matches"] is True
    assert payload["anchor"]["log_grew"] is True

    # Anchors are never overwritten; missing/bad keys exit 2 without output.
    anchor_bytes = anchor.read_bytes()
    code, report, err = _anchor(
        log,
        anchor,
        anchored_at="2026-12-31T09:30:00Z",
        capsys=capsys,
    )
    assert code == 2 and report is None and "已存在" in err
    assert anchor.read_bytes() == anchor_bytes
    fresh = tmp_path / "anchors" / "fresh.json"
    code, _, err = _run(
        ["audit-anchor", str(log), "--output", str(fresh), "--json"],
        capsys,
    )
    assert code == 2 and "必须通过 --signing-key-env" in err and not fresh.exists()
    code, _, err = _run(
        [
            "audit-anchor",
            str(log),
            "--output",
            str(fresh),
            "--signing-key-env",
            MISSING_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "未设置或为空" in err and not fresh.exists()
    monkeypatch.setenv(BAD_HMAC_ENV, "not-the-anchor-key")
    code, payload, err = _verify_anchor(
        log, anchor, capsys=capsys, anchor_key_env=BAD_HMAC_ENV
    )
    assert code == 2 and "审计锚点签名校验失败" in err
    assert payload == {}
    # Missing key env or key option mismatch -> exit 2, never silently unsigned.
    monkeypatch.delenv(MISSING_ENV, raising=False)
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(anchor),
            "--anchor-signing-key-env",
            MISSING_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "未设置或为空" in err
    code, _, err = _run(
        ["audit-verify", str(log), "--anchor-file", str(anchor), "--json"],
        capsys,
    )
    assert code == 2 and "--anchor-signing-key-env" in err
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            HMAC_ENV,
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "--anchor-file" in err


def test_audit_anchor_detects_truncation_rewrite_and_tamper(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit.jsonl"
    _append(log, "one", "2026-12-31T10:00:00Z", capsys)
    _append(log, "two", "2026-12-31T10:01:00Z", capsys)
    anchor = tmp_path / "anchor.json"
    code, report, err = _anchor(
        log, anchor, anchored_at="2026-12-31T10:02:00Z", capsys=capsys
    )
    assert code == 0 and report is not None
    lines = log.read_bytes().splitlines(keepends=True)

    # Prefix truncation to one entry: parseable but anchor detects truncation.
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_bytes(lines[0])
    code, payload, err = _verify_anchor(truncated, anchor, capsys=capsys)
    assert code == 1 and err == ""
    assert payload["ok"] is False
    block = payload["anchor"]
    assert block["prefix_matches"] is False
    assert block["entries_matches"] is False
    assert block["head_matches"] is False
    assert block["current_entries"] == 1
    assert any("前缀与锚点不匹配" in e for e in payload["errors"])
    assert any("条目数少于锚点记录" in e for e in payload["errors"])

    # Whole-file replacement by a different valid log with same entry count.
    replaced = tmp_path / "replaced.jsonl"
    _append(replaced, "one", "2026-12-31T10:00:00Z", capsys)
    _append(replaced, "evil", "2026-12-31T10:01:00Z", capsys)
    code, payload, err = _verify_anchor(replaced, anchor, capsys=capsys)
    assert code == 1
    assert payload["ok"] is False
    block = payload["anchor"]
    assert block["prefix_matches"] is False
    assert block["entries_matches"] is True
    assert block["head_matches"] is False
    assert any("与锚点 head_hash 不匹配" in e for e in payload["errors"])
    # Base log itself is valid without anchor.
    code, out, _ = _run(["audit-verify", str(replaced), "--json"], capsys)
    assert code == 0 and json.loads(out)["ok"] is True

    # Change one entry byte inside the anchored prefix.
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_bytes(log.read_bytes().replace(b'"event":"one"', b'"event":"ONE"', 1))
    code, payload, err = _verify_anchor(tampered, anchor, capsys=capsys)
    assert code == 1
    assert payload["ok"] is False and payload["anchor"]["prefix_matches"] is False
    assert any("entry_hash 不匹配" in e for e in payload["errors"])

    # Tampered anchor content invalidates its signature (exit 2, not 1).
    anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
    anchor_doc["head_hash"] = "f" * 64
    tampered_anchor = tmp_path / "anchor-head-tampered.json"
    tampered_anchor.write_text(
        json.dumps(anchor_doc, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    code, payload, err = _verify_anchor(
        log, tampered_anchor, capsys=capsys
    )
    assert code == 2 and "审计锚点签名校验失败" in err and payload == {}
    anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
    anchor_doc["entries"] = 1
    tampered_entries = tmp_path / "anchor-entries-tampered.json"
    tampered_entries.write_text(
        json.dumps(anchor_doc, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )
    code, _, err = _verify_anchor(log, tampered_entries, capsys=capsys)
    assert code == 2 and "审计锚点签名校验失败" in err

    # Existing/future rewrite cannot pass the anchored prefix even if re-signed
    # by someone who also knows the log signing key.
    rewritten = tmp_path / "rewritten.jsonl"
    _append(rewritten, "one", "2026-12-31T10:00:00Z", capsys)
    _append(rewritten, "two", "2026-12-31T10:01:00Z", capsys)
    assert rewritten.read_bytes() == log.read_bytes()
    rewritten.write_bytes(b"".join(rewritten.read_bytes().splitlines(keepends=True)[::-1]))
    code, payload, err = _verify_anchor(rewritten, anchor, capsys=capsys)
    assert code == 1 and payload["ok"] is False
    assert payload["anchor"]["prefix_matches"] is False


def test_audit_anchor_ed25519_rotation_and_wrong_keys(tmp_path, capsys, monkeypatch):
    key_dir1 = tmp_path / "keys1"
    key_dir2 = tmp_path / "keys2"
    write_ed25519_keypair(key_dir1)
    write_ed25519_keypair(key_dir2)
    monkeypatch.setenv(PRIV1_ENV, "@" + str(key_dir1 / "ed25519-private.json"))
    monkeypatch.setenv(PUB1_ENV, "@" + str(key_dir1 / "ed25519-public.json"))
    monkeypatch.setenv(PRIV2_ENV, "@" + str(key_dir2 / "ed25519-private.json"))
    monkeypatch.setenv(PUB2_ENV, "@" + str(key_dir2 / "ed25519-public.json"))
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)

    log = tmp_path / "audit.jsonl"
    _append(log, "one", "2026-12-31T11:00:00Z", capsys)
    _append(log, "two", "2026-12-31T11:01:00Z", capsys)

    anchor1 = tmp_path / "anchor-ed1.json"
    code, report, err = _run_and_json(
        [
            "audit-anchor",
            str(log),
            "--output",
            str(anchor1),
            "--anchored-at",
            "2026-12-31T11:02:00Z",
            "--signing-key-env",
            PRIV1_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and err == ""
    assert report["signature_algorithm"] == "ed25519"
    assert len(report["signature_key_id"]) == 16
    stored = json.loads(anchor1.read_text(encoding="utf-8"))
    assert stored["signature"]["algorithm"] == "ed25519"
    assert len(stored["signature"]["value"]) == 128

    # Verify anchor with matching Ed25519 public key (and log with HMAC key).
    code, payload, err = _verify_anchor(
        log, anchor1, capsys=capsys, anchor_key_env=PUB1_ENV
    )
    assert code == 0 and err == ""
    assert payload["ok"] is True
    assert payload["anchor"]["signature"]["algorithm"] == "ed25519"
    assert payload["anchor"]["signature"]["verified"] is True

    # Wrong single public key -> exit 2.
    code, _, err = _verify_anchor(
        log, anchor1, capsys=capsys, anchor_key_env=PUB2_ENV
    )
    assert code == 2 and "审计锚点签名校验失败" in err

    # Comma-separated rotated public keys verify the older anchor too.
    monkeypatch.setenv("AISEC_TEST_058_ANCHOR_ED_BOTH", f"@{key_dir1 / 'ed25519-public.json'},@{key_dir2 / 'ed25519-public.json'}")
    code, payload, err = _verify_anchor(
        log, anchor1, capsys=capsys, anchor_key_env="AISEC_TEST_058_ANCHOR_ED_BOTH"
    )
    assert code == 0 and payload["ok"] is True
    assert payload["anchor"]["signature"]["verified"] is True

    # Rotate: append and anchor with the second Ed25519 key.
    _append(log, "three", "2026-12-31T11:03:00Z", capsys)
    anchor2 = tmp_path / "anchor-ed2.json"
    code, report2, err = _run_and_json(
        [
            "audit-anchor",
            str(log),
            "--output",
            str(anchor2),
            "--anchored-at",
            "2026-12-31T11:04:00Z",
            "--signing-key-env",
            PRIV2_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 0 and report2["signature_algorithm"] == "ed25519"
    assert report2["signature_key_id"] != report["signature_key_id"]
    code, payload, err = _verify_anchor(
        log, anchor2, capsys=capsys, anchor_key_env=PUB2_ENV
    )
    assert code == 0 and payload["anchor"]["anchor_entries"] == 3
    assert payload["anchor"]["log_grew"] is False
    # Old anchor still verifies the grown log with both rotation publics.
    code, payload, err = _verify_anchor(
        log,
        anchor1,
        capsys=capsys,
        anchor_key_env="AISEC_TEST_058_ANCHOR_ED_BOTH",
    )
    assert code == 0 and payload["ok"] is True
    assert payload["anchor"]["log_grew"] is True
    # Wrong algorithm key (HMAC) -> exit 2.
    code, _, err = _verify_anchor(
        log, anchor1, capsys=capsys, anchor_key_env=HMAC_ENV
    )
    assert code == 2 and "审计锚点签名校验失败" in err

    # Anchor creation with an invalid/missing private key -> exit 2.
    missing = tmp_path / "missing.json"
    code, _, err = _run(
        [
            "audit-anchor",
            str(log),
            "--output",
            str(missing),
            "--signing-key-env",
            PUB1_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and not missing.exists()


def _run_and_json(args: list[str], capsys) -> tuple[int, dict | None, str]:
    code, out, err = _run(args, capsys)
    return code, (json.loads(out) if out.strip() else None), err


def test_audit_anchor_strict_schema_paths_and_limits(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log = tmp_path / "audit.jsonl"
    _append(log, "one", "2026-12-31T12:00:00Z", capsys)
    _append(log, "two", "2026-12-31T12:01:00Z", capsys)
    anchor = tmp_path / "anchor.json"
    code, report, err = _anchor(
        log, anchor, anchored_at="2026-12-31T12:02:00Z", capsys=capsys
    )
    assert code == 0 and report is not None
    original = json.loads(anchor.read_text(encoding="utf-8"))

    # Loader rejects a set of malformed/mutated documents; CLI maps to exit 2.
    def write_and_expect(name: str, mutate, fragment: str) -> None:
        doc = json.loads(json.dumps(original))
        mutate(doc)
        path = tmp_path / name
        path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        code, out, err = _run(
            [
                "audit-verify",
                str(log),
                "--anchor-file",
                str(path),
                "--anchor-signing-key-env",
                HMAC_ENV,
                "--json",
            ],
            capsys,
        )
        assert code == 2, (name, code, out, err)
        assert fragment in err, (name, err)
        assert out == ""

    write_and_expect("bad-schema.json", lambda d: d.update(schema_version="x"), "schema_version")
    write_and_expect("bad-entries.json", lambda d: d.update(entries=0), "entries")
    write_and_expect("bad-log-size.json", lambda d: d.update(log_size=-1), "log_size")
    write_and_expect("bad-prefix.json", lambda d: d.update(prefix_sha256="A" * 64), "prefix_sha256")
    write_and_expect("bad-head.json", lambda d: d.update(head_hash="0" * 63), "head_hash")
    write_and_expect("bad-anchored-at.json", lambda d: d.update(anchored_at="2026-12-31 12:02"), "anchored_at")
    write_and_expect(
        "early-anchored-at.json",
        lambda d: d.update(anchored_at="2026-12-31T11:59:59Z"),
        "anchored_at 不能早于 last_timestamp",
    )
    write_and_expect("bad-first.json", lambda d: d.update(first_timestamp="bad"), "first_timestamp")
    write_and_expect("bad-last.json", lambda d: d.update(last_timestamp="bad"), "last_timestamp")
    write_and_expect(
        "reversed.json",
        lambda d: d.update(first_timestamp="2026-12-31T12:05:00Z", last_timestamp="2026-12-31T12:04:00Z"),
        "last_timestamp 不能早于 first_timestamp",
    )
    write_and_expect("unknown.json", lambda d: d.update(extra=1), "未知字段")
    write_and_expect("missing.json", lambda d: d.pop("signature"), "缺少字段")
    write_and_expect(
        "bad-sig-shape.json",
        lambda d: d["signature"].update(key_id="zz"),
        "key_id",
    )

    # Signed but invalid mutation: signature error is exit 2.
    mutated = json.loads(json.dumps(original))
    mutated["anchored_at"] = "2026-12-31T12:03:00Z"
    path = tmp_path / "resigned-bad.json"
    path.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(path),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "审计锚点签名校验失败" in err

    # Malformed file content, duplicate JSON keys, wrong UTF-8 and symlink.
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{", encoding="utf-8")
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(bad_json),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "不是合法 JSON" in err
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text(
        anchor.read_text(encoding="utf-8").replace(
            '"entries":2', '"entries":2,"entries":2', 1
        ),
        encoding="utf-8",
    )
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(duplicate),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "重复 JSON 字段" in err
    bad_utf8 = tmp_path / "bad-utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(bad_utf8),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "不是合法 UTF-8" in err
    symlink = tmp_path / "anchor-link.json"
    try:
        symlink.symlink_to(anchor)
    except OSError:
        symlink = None
    if symlink is not None:
        code, _, err = _run(
            [
                "audit-verify",
                str(log),
                "--anchor-file",
                str(symlink),
                "--anchor-signing-key-env",
                HMAC_ENV,
                "--json",
            ],
            capsys,
        )
        assert code == 2 and "符号链接" in err

    # Missing anchor file and oversized anchor file -> exit 2.
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(tmp_path / "nope.json"),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "不存在" in err
    big = tmp_path / "big.json"
    big.write_bytes(b"{" + b" " * (1024 * 1024 + 1) + b"}")
    code, _, err = _run(
        [
            "audit-verify",
            str(log),
            "--anchor-file",
            str(big),
            "--anchor-signing-key-env",
            HMAC_ENV,
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "超过大小上限" in err

    # Anchor creation errors: missing log, invalid log, too-early timestamp,
    # output parent is a file, and output symlink -> exit 2, no output created.
    missing_log = tmp_path / "missing.jsonl"
    out = tmp_path / "out.json"
    code, _, err = _anchor(missing_log, out, capsys=capsys)
    assert code == 2 and "审计日志文件不存在" in err and not out.exists()
    bad_log = tmp_path / "bad-log.jsonl"
    bad_log.write_bytes(b"not-json\n")
    code, _, err = _anchor(bad_log, out, capsys=capsys)
    assert code == 2 and "审计日志无效" in err and not out.exists()
    code, _, err = _anchor(
        log, out, anchored_at="2026-12-31T11:59:59Z", capsys=capsys
    )
    assert code == 2 and "anchored_at 不能早于" in err and not out.exists()
    parent_file = tmp_path / "parent-file"
    parent_file.write_text("x", encoding="utf-8")
    code, _, err = _anchor(
        log,
        parent_file / "nested.json",
        anchored_at="2026-12-31T12:02:00Z",
        capsys=capsys,
    )
    assert code == 2 and "父路径不是目录" in err
    link_out = tmp_path / "out-link.json"
    if symlink is not None:
        link_out.symlink_to(out)
        code, _, err = _anchor(
            log,
            link_out,
            anchored_at="2026-12-31T12:02:00Z",
            capsys=capsys,
        )
        assert code == 2 and "符号链接" in err and not out.exists()

    # Signed anchor file on disk is strict on first field error / tampering.
    loaded = load_audit_anchor_file(anchor, signing_key=HMAC_KEY.encode())
    assert loaded["anchor_file_sha256"] == _sha(anchor.read_bytes())
    try:
        load_audit_anchor_file(anchor, signing_key=b"wrong-key")
    except AuditLogError as exc:
        assert "签名校验失败" in str(exc)
    else:
        raise AssertionError("wrong key accepted")


def test_audit_anchor_help_and_version(capsys):
    def run_exit(args: list[str]) -> tuple[int, str, str]:
        try:
            code = main(args)
        except SystemExit as exc:
            code = int(exc.code or 0)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    assert __version__ == "0.59.0"
    code, out, err = run_exit(["--version"])
    assert code == 0 and out.strip() == "aisec-eval 0.59.0"
    code, out, err = run_exit(["audit-anchor", "--help"])
    assert code == 0 and err == ""
    for flag in ("--output", "--anchored-at", "--signing-key-env", "--json"):
        assert flag in out, flag
    code, out, err = run_exit(["audit-verify", "--help"])
    assert code == 0 and err == ""
    for flag in (
        "--anchor-file",
        "--anchor-signing-key-env",
        "--expected-head-sha256",
        "--expected-entries",
        "--expected-head-key-id",
    ):
        assert flag in out, flag
