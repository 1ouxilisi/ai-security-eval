"""Tests for 0.59.0 scheduled automatic audit anchors."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aisec_eval import __version__
from aisec_eval.audit_log import AUDIT_ANCHOR_SCHEMA, AuditLogError
from aisec_eval.cli import main
from aisec_eval.keys import write_ed25519_keypair
from aisec_eval.locking import RunLock

HMAC_ENV = "AISEC_TEST_059_AUTO_HMAC"
OTHER_HMAC_ENV = "AISEC_TEST_059_AUTO_OTHER_HMAC"
ED_PRIV_ENV = "AISEC_TEST_059_AUTO_ED_PRIV"
ED_OTHER_PRIV_ENV = "AISEC_TEST_059_AUTO_ED_OTHER_PRIV"
ED_PUB_ENV = "AISEC_TEST_059_AUTO_ED_PUB"
ED_OTHER_PUB_ENV = "AISEC_TEST_059_AUTO_ED_OTHER_PUB"
HMAC_KEY = "unit-059-auto-anchor-hmac-secret"
OTHER_HMAC_KEY = "unit-059-auto-anchor-other-secret"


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


def _auto(
    log: Path,
    anchor_dir: Path,
    *,
    capsys,
    now: str,
    interval: int = 3600,
    retention: int | None = None,
    key_env: str = HMAC_ENV,
    json_mode: bool = True,
) -> tuple[int, dict | None, str, str]:
    args = [
        "audit-anchor-auto",
        str(log),
        "--anchor-dir",
        str(anchor_dir),
        "--interval-seconds",
        str(interval),
        "--now",
        now,
        "--signing-key-env",
        key_env,
    ]
    if retention is not None:
        args.extend(["--retention", str(retention)])
    if json_mode:
        args.append("--json")
    code, out, err = _run(args, capsys)
    payload = json.loads(out) if json_mode and out.strip() else None
    return code, payload, out, err


def _verify(
    log: Path, anchor: Path, *, capsys, anchor_env: str = HMAC_ENV
) -> tuple[int, dict, str]:
    code, out, err = _run(
        [
            "audit-verify",
            str(log),
            "--signing-key-env",
            HMAC_ENV,
            "--anchor-file",
            str(anchor),
            "--anchor-signing-key-env",
            anchor_env,
            "--json",
        ],
        capsys,
    )
    return code, (json.loads(out) if out.strip() else {}), err


def _setup_log(tmp_path: Path, capsys) -> tuple[Path, Path]:
    logs = tmp_path / "logs"
    logs.mkdir()
    anchor_dir = tmp_path / "anchors"
    log = logs / "audit.jsonl"
    _append(log, "one", "2026-12-31T10:00:00Z", capsys)
    _append(log, "two", "2026-12-31T10:05:00Z", capsys)
    return log, anchor_dir


def test_auto_anchor_due_not_due_growth_and_text(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log, anchor_dir = _setup_log(tmp_path, capsys)

    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T10:10:00Z"
    )
    assert code == 0 and err == "", (code, out, err)
    assert report["ok"] is True and report["due"] is True
    assert report["anchored"] is True and report["reason"] == "anchored"
    assert report["latest_anchor"] is None and report["pruned"] == []
    assert report["now"] == "2026-12-31T10:10:00Z"
    assert report["next_due_at"] == "2026-12-31T11:10:00Z"
    assert report["interval_seconds"] == 3600 and report["retention"] is None
    anchor1 = anchor_dir / "auto-anchor-20261231T101000Z.json"
    assert report["anchor"]["anchor"] == str(anchor1)
    assert report["anchor"]["entries"] == 2
    assert report["anchor"]["anchored_at"] == "2026-12-31T10:10:00Z"
    assert report["anchor"]["signature_algorithm"] == "hmac-sha256"
    assert report["anchor"]["signature_verified"] is True
    assert anchor1.is_file()
    raw1 = anchor1.read_bytes()
    document = json.loads(raw1.decode("utf-8"))
    assert document["schema_version"] == AUDIT_ANCHOR_SCHEMA
    assert HMAC_KEY.encode() not in raw1
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]

    code, verified, err = _verify(log, anchor1, capsys=capsys)
    assert code == 0 and err == "" and verified["ok"] is True
    assert verified["anchor"]["log_grew"] is False
    assert verified["anchor"]["entries_matches"] is True

    # Log growth before the next interval: still not due, no new anchor bytes.
    _append(log, "three", "2026-12-31T10:15:00Z", capsys)
    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T10:30:00Z"
    )
    assert code == 0 and err == "", (code, out, err)
    assert report["ok"] is True and report["due"] is False
    assert report["anchored"] is False and report["reason"] == "not_due"
    assert report["anchor"] is None
    assert report["next_due_at"] == "2026-12-31T11:10:00Z"
    assert report["latest_anchor"] == {
        "anchor": str(anchor1),
        "file_sha256": hashlib.sha256(raw1).hexdigest(),
        "anchored_at": "2026-12-31T10:10:00Z",
        "entries": 2,
        "log_size": json.loads(raw1)["log_size"],
        "prefix_sha256": json.loads(raw1)["prefix_sha256"],
        "head_hash": json.loads(raw1)["head_hash"],
    }
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]
    assert anchor1.read_bytes() == raw1

    # Exact interval boundary is due and captures all three entries.
    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T11:10:00Z"
    )
    assert code == 0 and err == "", (code, out, err)
    assert report["ok"] is True and report["anchored"] is True
    anchor2 = anchor_dir / "auto-anchor-20261231T111000Z.json"
    assert report["anchor"]["anchor"] == str(anchor2)
    assert report["anchor"]["entries"] == 3
    assert report["anchor"]["head_hash"] != json.loads(raw1)["head_hash"]
    assert report["next_due_at"] == "2026-12-31T12:10:00Z"
    assert report["pruned"] == []
    code, verified, err = _verify(log, anchor2, capsys=capsys)
    assert code == 0 and verified["anchor"]["log_grew"] is False

    # Text mode: not due then anchored, including the prune count.
    code, _, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T11:30:00Z",
        json_mode=False,
    )
    assert code == 0 and err == ""
    assert "未到自动锚定周期" in out
    assert "下一次" not in out and "下次=2026-12-31T12:10:00Z" in out
    assert f"最新锚点={anchor2}" in out

    code, _, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T12:10:00Z",
        retention=1,
        json_mode=False,
    )
    assert code == 0 and err == ""
    assert "已自动生成审计锚点：条目=3" in out
    assert "锚定时间=2026-12-31T12:10:00Z" in out
    assert "下次=2026-12-31T13:10:00Z" in out
    assert "清理=2" in out
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [
        "auto-anchor-20261231T121000Z.json"
    ]


def test_auto_anchor_retention_only_touches_auto_anchors(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log, anchor_dir = _setup_log(tmp_path, capsys)
    anchor_dir.mkdir()
    keep = anchor_dir / "manual-anchor.json"
    keep.write_text("manual", encoding="utf-8")
    other = anchor_dir / "auto-anchor-notes.txt"
    other.write_text("notes", encoding="utf-8")

    code, report, _, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T10:10:00Z", retention=2
    )
    assert code == 0 and err == "" and report["pruned"] == []
    code, report, _, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T11:10:00Z", retention=2
    )
    assert code == 0 and err == "" and report["pruned"] == []
    code, report, _, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T12:10:00Z", retention=2
    )
    assert code == 0 and err == ""
    assert [Path(p).name for p in report["pruned"]] == [
        "auto-anchor-20261231T101000Z.json"
    ]
    assert report["ok"] is True and report["anchored"] is True
    assert sorted(p.name for p in anchor_dir.glob("auto-anchor-*.json")) == [
        "auto-anchor-20261231T111000Z.json",
        "auto-anchor-20261231T121000Z.json",
    ]
    assert keep.read_text(encoding="utf-8") == "manual"
    assert other.read_text(encoding="utf-8") == "notes"


def test_auto_anchor_failures_never_create_or_overwrite(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    monkeypatch.setenv(OTHER_HMAC_ENV, OTHER_HMAC_KEY)
    log, anchor_dir = _setup_log(tmp_path, capsys)
    code, _, _, err = _auto(log, anchor_dir, capsys=capsys, now="2026-12-31T10:10:00Z")
    assert code == 0 and err == ""
    anchor1 = anchor_dir / "auto-anchor-20261231T101000Z.json"
    raw_anchor = anchor1.read_bytes()
    raw_log = log.read_bytes()

    # Wrong anchor key -> verification failure exit 1, no new anchor.
    code, report, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T11:10:00Z",
        key_env=OTHER_HMAC_ENV,
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["anchored"] is False
    assert report["reason"] == "anchor_verification_failed"
    assert any("签名校验失败" in e for e in report["errors"]), report["errors"]
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]
    assert anchor1.read_bytes() == raw_anchor

    # Clock rollback relative to the latest anchor.
    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T10:09:59Z"
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["reason"] == "clock_skew"
    assert "早于最新锚点" in report["errors"][0]
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]

    # Corrupt latest anchor -> fail closed.
    anchor1.write_text("not-json", encoding="utf-8")
    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T11:10:00Z"
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["reason"] == "anchor_verification_failed"
    assert any("不是合法 JSON" in e for e in report["errors"]), report["errors"]
    anchor1.write_bytes(raw_anchor)

    # Truncated log -> prefix mismatch, and the scheduler refuses a new anchor.
    log.write_bytes(raw_log[: len(raw_log) // 2])
    code, report, out, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31T11:10:00Z"
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["reason"] == "anchor_verification_failed"
    assert any("前缀与锚点不匹配" in e for e in report["errors"]), report["errors"]
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]
    assert anchor1.read_bytes() == raw_anchor

    # Plain-text failure path reports each error to stderr.
    code, _, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T11:10:00Z",
        json_mode=False,
    )
    assert code == 1 and out == ""
    assert "自动锚定失败：错误" in err and "- [anchor-auto]" in err

    # Invalid log with no anchors also fails closed without creating one.
    fresh_root = tmp_path / "fresh"
    fresh_root.mkdir()
    fresh_log = fresh_root / "audit.jsonl"
    fresh_log.write_bytes(b"not-json\n")
    fresh_anchors = tmp_path / "fresh-anchors"
    code, report, out, err = _auto(
        fresh_log, fresh_anchors, capsys=capsys, now="2026-12-31T11:10:00Z"
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["anchored"] is False
    assert report["errors"]
    assert list(fresh_anchors.glob("auto-anchor-*.json")) == []


def test_auto_anchor_validation_paths_symlinks_and_lock(
    tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    log, anchor_dir = _setup_log(tmp_path, capsys)

    # Missing --signing-key-env / empty environment variable -> exit 2.
    code, out, err = _run(
        [
            "audit-anchor-auto",
            str(log),
            "--anchor-dir",
            str(anchor_dir),
            "--interval-seconds",
            "3600",
            "--json",
        ],
        capsys,
    )
    assert code == 2 and "必须通过 --signing-key-env" in err
    monkeypatch.setenv("AISEC_TEST_059_EMPTY", "")
    code, _, _, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T10:10:00Z",
        key_env="AISEC_TEST_059_EMPTY",
    )
    assert code == 2 and "未设置或为空" in err
    assert not anchor_dir.exists()

    # Anchor directory must live outside the log directory.
    for candidate in (log.parent, log.parent / "anchors"):
        code, _, _, err = _auto(
            log, candidate, capsys=capsys, now="2026-12-31T10:10:00Z"
        )
        assert code == 2 and "位于审计日志目录之外" in err
        assert not (log.parent / "anchors").exists()

    # Invalid interval / retention / timestamp.
    for interval in (59, 0, 366 * 24 * 3600 + 1):
        code, _, _, err = _auto(
            log, anchor_dir, capsys=capsys, now="2026-12-31T10:10:00Z", interval=interval
        )
        assert code == 2 and "interval_seconds 必须是" in err
    for retention in (0, 10001):
        code, _, _, err = _auto(
            log,
            anchor_dir,
            capsys=capsys,
            now="2026-12-31T10:10:00Z",
            retention=retention,
        )
        assert code == 2 and "retention 必须是" in err
    code, _, _, err = _auto(
        log, anchor_dir, capsys=capsys, now="2026-12-31 10:10:00"
    )
    assert code == 2 and "UTC 秒级时间戳" in err
    assert not anchor_dir.exists()

    # Anchor path is a regular file, or symlink to a directory.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    code, _, _, err = _auto(
        log, blocker, capsys=capsys, now="2026-12-31T10:10:00Z"
    )
    assert code == 2 and "不是目录" in err
    symlink = None
    try:
        (tmp_path / "link-anchors").symlink_to(tmp_path, target_is_directory=True)
        symlink = tmp_path / "link-anchors"
    except (OSError, NotImplementedError):
        symlink = None
    if symlink is not None:
        code, _, _, err = _auto(
            log, symlink, capsys=capsys, now="2026-12-31T10:10:00Z"
        )
        assert code == 2 and "不能是符号链接" in err

    # Concurrent scheduler tick is rejected by the host-local run lock.
    anchor_dir.mkdir()
    holder = RunLock(anchor_dir, "audit-anchor-auto", str(log.resolve()))
    holder.acquire()
    try:
        code, out, err = _run(
            [
                "audit-anchor-auto",
                str(log),
                "--anchor-dir",
                str(anchor_dir),
                "--interval-seconds",
                "3600",
                "--now",
                "2026-12-31T10:10:00Z",
                "--signing-key-env",
                HMAC_ENV,
                "--json",
            ],
            capsys,
        )
        assert code == 2 and (out == "" or out.strip() == "") and "运行锁" in err
        assert "已有同名任务正在运行" in err
        assert list(anchor_dir.glob("auto-anchor-*.json")) == []
    finally:
        holder.release()

    # Symlinked auto-anchor file is rejected instead of followed or pruned.
    code, _, _, err = _auto(log, anchor_dir, capsys=capsys, now="2026-12-31T10:10:00Z")
    assert code == 0 and err == ""
    if symlink is not None:
        link_anchor = anchor_dir / "auto-anchor-20261231T111000Z.json"
        link_anchor.symlink_to(anchor_dir / "auto-anchor-20261231T101000Z.json")
        code, _, _, err = _auto(
            log, anchor_dir, capsys=capsys, now="2026-12-31T11:10:00Z"
        )
        assert code == 2 and "符号链接" in err


def test_auto_anchor_ed25519_help_and_version(tmp_path, capsys, monkeypatch):
    key1 = tmp_path / "keys1"
    key2 = tmp_path / "keys2"
    write_ed25519_keypair(key1)
    write_ed25519_keypair(key2)
    monkeypatch.setenv(HMAC_ENV, HMAC_KEY)
    monkeypatch.setenv(ED_PRIV_ENV, "@" + str(key1 / "ed25519-private.json"))
    monkeypatch.setenv(ED_OTHER_PRIV_ENV, "@" + str(key2 / "ed25519-private.json"))
    monkeypatch.setenv(ED_PUB_ENV, "@" + str(key1 / "ed25519-public.json"))
    monkeypatch.setenv(ED_OTHER_PUB_ENV, "@" + str(key2 / "ed25519-public.json"))
    log, anchor_dir = _setup_log(tmp_path, capsys)

    code, report, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T10:10:00Z",
        key_env=ED_PRIV_ENV,
    )
    assert code == 0 and err == "", (code, out, err)
    assert report["ok"] is True and report["anchored"] is True
    assert report["anchor"]["signature_algorithm"] == "ed25519"
    assert len(report["anchor"]["signature_key_id"]) == 16
    anchor1 = anchor_dir / "auto-anchor-20261231T101000Z.json"
    assert anchor1.is_file()
    stored = json.loads(anchor1.read_text(encoding="utf-8"))
    assert stored["signature"]["algorithm"] == "ed25519"
    assert len(stored["signature"]["value"]) == 128
    assert "PRIVATE" not in anchor1.read_text(encoding="utf-8")

    code, verified, err = _verify(
        log, anchor1, capsys=capsys, anchor_env=ED_PUB_ENV
    )
    assert code == 0 and err == "" and verified["ok"] is True
    assert verified["anchor"]["signature"]["algorithm"] == "ed25519"

    # Wrong Ed25519 key fails closed and does not add a second anchor.
    code, report, out, err = _auto(
        log,
        anchor_dir,
        capsys=capsys,
        now="2026-12-31T11:10:00Z",
        key_env=ED_OTHER_PRIV_ENV,
    )
    assert code == 1 and err == ""
    assert report["ok"] is False and report["anchored"] is False
    assert report["reason"] == "anchor_verification_failed"
    assert [p.name for p in anchor_dir.glob("auto-anchor-*.json")] == [anchor1.name]

    # Direct library validation guards bools and wrong key material.
    for kwargs, needle in (
        ({"interval_seconds": True}, "interval_seconds 必须是"),
        ({"interval_seconds": 3600, "retention": True}, "retention 必须是"),
    ):
        try:
            from aisec_eval.audit_log import run_scheduled_audit_anchor

            run_scheduled_audit_anchor(
                log,
                anchor_dir,
                signing_key=HMAC_KEY.encode(),
                now="2026-12-31T10:10:00Z",
                **kwargs,
            )
        except AuditLogError as exc:
            assert needle in str(exc)
        else:
            raise AssertionError("invalid schedule parameters accepted")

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
    code, out, err = run_exit(["audit-anchor-auto", "--help"])
    assert code == 0 and err == ""
    for flag in (
        "--anchor-dir",
        "--interval-seconds",
        "--retention",
        "--now",
        "--signing-key-env",
        "--json",
    ):
        assert flag in out, flag
