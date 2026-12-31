"""Append-only tamper-evident audit log.

The audit log is a UTF-8 JSON Lines file where every line is one signed
``aisec-audit-log-entry/1`` record.  Records form a SHA-256 hash chain:
``seq`` starts at 1, ``prev_hash`` is the previous record's ``entry_hash``
(or 64 zeroes for the first record), and ``entry_hash`` covers the canonical
JSON of the record without ``entry_hash`` / ``signature``.  Every record also
carries an HMAC-SHA256 or Ed25519 signature over the canonical JSON without
``signature`` (which includes ``entry_hash``).

Appends never rewrite earlier bytes: the existing file is strictly validated
first, then one complete newline-terminated record is appended under a
host-local lock and fsynced.  Verification checks the schema, hash chain,
monotonic timestamps, signatures (when a verification key is supplied) and
optional out-of-band pins on the head hash, entry count and head signer.

This is a local append-only tamper-evident log, not WORM storage, a remote
immutable ledger or a trusted timestamping service.  Truncation or whole-file
replacement is detected only when callers pin the head hash / entry count,
keep a signed anchor file outside the log, or verify signatures with keys the
attacker does not hold.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .atomic import atomic_write_bytes
from .keys import (
    ED25519_SIGNING_ALGORITHM,
    KeyMaterialError,
    key_material_algorithm,
    parse_ed25519_signing_key,
    parse_ed25519_verification_keys,
    sign_ed25519_bytes,
    verify_ed25519_bytes,
)
from .key_policy import unwrap_key_material
from .locking import RunLock, RunLockError

AUDIT_ENTRY_SCHEMA = "aisec-audit-log-entry/1"
AUDIT_ANCHOR_SCHEMA = "aisec-audit-anchor/1"
AUDIT_ANCHOR_MAX_BYTES = 1024 * 1024
AUDIT_LOG_MAX_BYTES = 64 * 1024 * 1024
AUDIT_LOG_MAX_ENTRIES = 100000
AUDIT_LINE_MAX_BYTES = 64 * 1024
AUDIT_EVENT_MAX_CHARS = 200
AUDIT_NOTE_MAX_CHARS = 2000
AUDIT_ANCHOR_AUTO_MIN_INTERVAL_SECONDS = 60
AUDIT_ANCHOR_AUTO_MAX_INTERVAL_SECONDS = 366 * 24 * 60 * 60
AUDIT_ANCHOR_AUTO_MAX_RETENTION = 10000
AUDIT_ANCHOR_AUTO_PREFIX = "auto-anchor-"
GENESIS_HASH = "0" * 64

_HMAC_ALGORITHM = "hmac-sha256"
_SIGNATURE_ALGORITHMS = frozenset({_HMAC_ALGORITHM, ED25519_SIGNING_ALGORITHM})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_HMAC_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_ED25519_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
_TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_AUTO_ANCHOR_NAME_RE = re.compile(r"^auto-anchor-[0-9]{8}T[0-9]{6}Z\.json$")

_ENTRY_REQUIRED_KEYS = {
    "schema_version",
    "seq",
    "timestamp",
    "event",
    "prev_hash",
    "entry_hash",
    "signature",
}
_ENTRY_OPTIONAL_KEYS = {"artifact", "note"}
_SIGNATURE_KEYS = {"algorithm", "key_id", "value"}
_ARTIFACT_KEYS = {"name", "size", "sha256"}
_ANCHOR_KEYS = {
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


class AuditLogError(ValueError):
    """Raised for audit log usage, path, key or existing-log errors."""


def _reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"重复 JSON 字段：{key}")
        result[key] = value
    return result


def _parse_utc_timestamp(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP_RE.match(value):
        raise AuditLogError(
            f"{label} 必须是 UTC 秒级时间戳（YYYY-MM-DDTHH:MM:SSZ）：{value!r}"
        )
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise AuditLogError(f"{label} 不是有效时间：{value!r}") from exc
    return parsed.replace(tzinfo=timezone.utc)


def _format_utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_utc_timestamp() -> str:
    return _format_utc_timestamp(datetime.now(timezone.utc))


def _canonical_bytes(document: dict[str, Any], *, exclude: set[str] | None = None) -> bytes:
    excluded = exclude or set()
    core = {key: value for key, value in document.items() if key not in excluded}
    return json.dumps(
        core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def normalize_expected_head_sha256(value: str) -> str:
    """Validate and normalize an expected audit log head entry hash."""
    if not isinstance(value, str):
        raise AuditLogError("expected_head_sha256 必须是字符串")
    normalized = value.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[7:].strip()
    if not _SHA256_RE.match(normalized):
        raise AuditLogError("expected_head_sha256 必须是 64 位十六进制字符串")
    return normalized


def normalize_expected_entries(value: object) -> int:
    """Validate an expected positive audit log entry count."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AuditLogError("expected_entries 必须是 >=1 的整数")
    return value


def normalize_expected_head_key_id(value: str) -> str:
    """Validate and normalize an expected head signature key_id."""
    if not isinstance(value, str):
        raise AuditLogError("expected_head_key_id 必须是字符串")
    normalized = value.strip().lower()
    if not _KEY_ID_RE.match(normalized):
        raise AuditLogError("expected_head_key_id 必须是 16 位十六进制字符串")
    return normalized


def _normalize_text(value: object, label: str, max_chars: int) -> str:
    if not isinstance(value, str):
        raise AuditLogError(f"{label} 必须是字符串")
    normalized = value.strip()
    if not normalized:
        raise AuditLogError(f"{label} 不能为空")
    if len(normalized) > max_chars:
        raise AuditLogError(f"{label} 不能超过 {max_chars} 字符")
    if "\n" in normalized or "\r" in normalized or "\x00" in normalized:
        raise AuditLogError(f"{label} 不能包含换行符或 NUL")
    return normalized


def _normalize_optional_text(value: object, label: str, max_chars: int) -> str:
    normalized = _normalize_text(value, label, max_chars)
    if normalized != value:
        raise AuditLogError(f"{label} 不能包含首尾空白")
    return normalized


def _validate_artifact_name(value: object) -> str:
    if not isinstance(value, str) or not value or value in {".", ".."}:
        raise AuditLogError("审计对象 name 必须是非空文件名")
    if "/" in value or "\\" in value or "\x00" in value:
        raise AuditLogError("审计对象 name 只能是文件名，不能包含路径分隔符")
    if len(value) > 255:
        raise AuditLogError("审计对象 name 不能超过 255 字符")
    return value


def _artifact_record(artifact_path: str | os.PathLike[str]) -> dict[str, Any]:
    path = Path(artifact_path)
    if path.is_symlink() or not path.is_file():
        raise AuditLogError(f"审计对象文件不存在或不是普通文件：{artifact_path}")
    name = _validate_artifact_name(path.name)
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
    except OSError as exc:
        raise AuditLogError(f"读取审计对象失败 {artifact_path}：{exc}") from exc
    return {"name": name, "size": size, "sha256": digest.hexdigest()}


def validate_audit_verification_key(key: bytes | str) -> None:
    """Validate verification key material before reading the log."""
    try:
        algorithm = key_material_algorithm(key)
        if algorithm == ED25519_SIGNING_ALGORITHM:
            parse_ed25519_verification_keys(key)
            return
        raw = unwrap_key_material(key)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not raw:
            raise AuditLogError("审计日志验证密钥不能为空")
    except KeyMaterialError as exc:
        raise AuditLogError(f"审计日志验证密钥无效：{exc}") from exc


def validate_audit_signing_key(key: bytes | str) -> None:
    """Validate signing key material before touching the log file."""
    try:
        algorithm = key_material_algorithm(key)
        if algorithm == ED25519_SIGNING_ALGORITHM:
            parse_ed25519_signing_key(key)
            return
        raw = unwrap_key_material(key)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        if not raw:
            raise AuditLogError("审计日志签名密钥不能为空")
    except KeyMaterialError as exc:
        raise AuditLogError(f"审计日志签名密钥无效：{exc}") from exc


def _sign_entry(entry_without_signature: dict[str, Any], key: bytes | str) -> dict[str, str]:
    payload = _canonical_bytes(entry_without_signature)
    try:
        if key_material_algorithm(key) == ED25519_SIGNING_ALGORITHM:
            key_id, value = sign_ed25519_bytes(key, payload)
            return {
                "algorithm": ED25519_SIGNING_ALGORITHM,
                "key_id": key_id,
                "value": value,
            }
    except KeyMaterialError as exc:
        raise AuditLogError(str(exc)) from exc
    raw_key = unwrap_key_material(key)
    if isinstance(raw_key, str):
        raw_key = raw_key.encode("utf-8")
    if not raw_key:
        raise AuditLogError("审计日志签名密钥不能为空")
    value = hmac.new(raw_key, payload, hashlib.sha256).hexdigest()
    key_id = hashlib.sha256(raw_key).hexdigest()[:16]
    return {"algorithm": _HMAC_ALGORITHM, "key_id": key_id, "value": value}


def _verify_entry_signature(
    entry: dict[str, Any], key: bytes | str
) -> tuple[bool, str | None]:
    signature = entry.get("signature")
    if not isinstance(signature, dict):
        return False, "缺少签名字段"
    algorithm = signature.get("algorithm")
    provided_algorithm = key_material_algorithm(key)
    if algorithm != provided_algorithm:
        return False, (
            f"签名算法为 {algorithm}，但提供的验证密钥为 {provided_algorithm}"
        )
    payload = _canonical_bytes(entry, exclude={"signature"})
    if algorithm == ED25519_SIGNING_ALGORITHM:
        return verify_ed25519_bytes(
            key, signature.get("key_id"), signature.get("value"), payload
        )
    raw_key = unwrap_key_material(key)
    if isinstance(raw_key, str):
        raw_key = raw_key.encode("utf-8")
    if not raw_key:
        return False, "签名密钥不能为空"
    expected = hmac.new(raw_key, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(signature.get("value")), expected):
        return False, "签名校验失败（内容可能被篡改或密钥不匹配）"
    return True, None


def _validate_signature_shape(signature: object, index: int) -> list[str]:
    errors: list[str] = []
    if not isinstance(signature, dict):
        return [f"第 {index} 条审计日志 signature 必须是对象"]
    if set(signature) != _SIGNATURE_KEYS:
        errors.append(f"第 {index} 条审计日志 signature 字段集合非法")
        return errors
    algorithm = signature.get("algorithm")
    if algorithm not in _SIGNATURE_ALGORITHMS:
        errors.append(f"第 {index} 条审计日志签名算法非法：{algorithm!r}")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
        errors.append(f"第 {index} 条审计日志 signature.key_id 必须是 16 位小写十六进制字符串")
    value = signature.get("value")
    if algorithm == ED25519_SIGNING_ALGORITHM:
        if not isinstance(value, str) or not _ED25519_SIGNATURE_RE.match(value):
            errors.append(f"第 {index} 条审计日志 Ed25519 签名必须是 128 位小写十六进制字符串")
    elif algorithm == _HMAC_ALGORITHM:
        if not isinstance(value, str) or not _HMAC_SIGNATURE_RE.match(value):
            errors.append(f"第 {index} 条审计日志 HMAC 签名必须是 64 位小写十六进制字符串")
    return errors


def _validate_artifact_shape(artifact: object, index: int) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifact, dict) or set(artifact) != _ARTIFACT_KEYS:
        return [f"第 {index} 条审计日志 artifact 字段集合非法"]
    try:
        _validate_artifact_name(artifact.get("name"))
    except AuditLogError as exc:
        errors.append(f"第 {index} 条审计日志 {exc}")
    size = artifact.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        errors.append(f"第 {index} 条审计日志 artifact.size 必须是非负整数")
    sha256 = artifact.get("sha256")
    if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
        errors.append(f"第 {index} 条审计日志 artifact.sha256 必须是 64 位小写十六进制字符串")
    return errors


def _validate_entry_shape(entry: object, index: int) -> list[str]:
    errors: list[str] = []
    if not isinstance(entry, dict):
        return [f"第 {index} 条审计日志必须是 JSON 对象"]
    keys = set(entry)
    missing = sorted(_ENTRY_REQUIRED_KEYS - keys)
    if missing:
        errors.append(f"第 {index} 条审计日志缺少字段：{', '.join(missing)}")
    unknown = sorted(keys - _ENTRY_REQUIRED_KEYS - _ENTRY_OPTIONAL_KEYS)
    if unknown:
        errors.append(f"第 {index} 条审计日志包含未知字段：{', '.join(unknown)}")
    if entry.get("schema_version") != AUDIT_ENTRY_SCHEMA:
        errors.append(
            f"第 {index} 条审计日志 schema_version 非法：{entry.get('schema_version')!r}"
        )
    seq = entry.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        errors.append(f"第 {index} 条审计日志 seq 必须是 >=1 的整数")
    if not isinstance(entry.get("timestamp"), str) or not _TIMESTAMP_RE.match(
        str(entry.get("timestamp"))
    ):
        errors.append(f"第 {index} 条审计日志 timestamp 必须是 UTC 秒级时间戳")
    else:
        try:
            _parse_utc_timestamp(entry.get("timestamp"), "timestamp")
        except AuditLogError as exc:
            errors.append(f"第 {index} 条审计日志 {exc}")
    event = entry.get("event")
    if not isinstance(event, str) or not (1 <= len(event) <= AUDIT_EVENT_MAX_CHARS):
        errors.append(
            f"第 {index} 条审计日志 event 必须是 1..{AUDIT_EVENT_MAX_CHARS} 字符字符串"
        )
    elif event != event.strip() or "\n" in event or "\r" in event or "\x00" in event:
        errors.append(f"第 {index} 条审计日志 event 不能包含首尾空白、换行符或 NUL")
    if "note" in entry:
        note = entry.get("note")
        if not isinstance(note, str) or not (1 <= len(note) <= AUDIT_NOTE_MAX_CHARS):
            errors.append(
                f"第 {index} 条审计日志 note 必须是 1..{AUDIT_NOTE_MAX_CHARS} 字符字符串"
            )
        elif note != note.strip() or "\n" in note or "\r" in note or "\x00" in note:
            errors.append(f"第 {index} 条审计日志 note 不能包含首尾空白、换行符或 NUL")
    if "artifact" in entry:
        errors.extend(_validate_artifact_shape(entry.get("artifact"), index))
    prev_hash = entry.get("prev_hash")
    if not isinstance(prev_hash, str) or not _SHA256_RE.match(prev_hash):
        errors.append(f"第 {index} 条审计日志 prev_hash 必须是 64 位小写十六进制字符串")
    entry_hash = entry.get("entry_hash")
    if not isinstance(entry_hash, str) or not _SHA256_RE.match(entry_hash):
        errors.append(f"第 {index} 条审计日志 entry_hash 必须是 64 位小写十六进制字符串")
    errors.extend(_validate_signature_shape(entry.get("signature"), index))
    if errors:
        return errors
    recomputed = hashlib.sha256(
        _canonical_bytes(entry, exclude={"entry_hash", "signature"})
    ).hexdigest()
    if not hmac.compare_digest(str(entry_hash), recomputed):
        errors.append(
            f"第 {index} 条审计日志 entry_hash 不匹配（可能被篡改；声明 {entry_hash}，重算 {recomputed}）"
        )
    return errors


def _parse_audit_log_bytes(raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if len(raw) > AUDIT_LOG_MAX_BYTES:
        return [], [f"审计日志超过大小上限 {AUDIT_LOG_MAX_BYTES} 字节"]
    if not raw:
        return [], ["审计日志为空"]
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [], [f"审计日志不是合法 UTF-8：{exc}"]
    if not raw.endswith(b"\n"):
        errors.append("审计日志必须以换行符结尾（可能存在被截断的条目）")
    body = raw[:-1] if raw.endswith(b"\n") else raw
    lines = body.split(b"\n")
    if len(lines) > AUDIT_LOG_MAX_ENTRIES:
        return [], [f"审计日志条目数超过上限 {AUDIT_LOG_MAX_ENTRIES}"]
    entries: list[dict[str, Any]] = []
    previous_hash = GENESIS_HASH
    previous_timestamp: str | None = None
    for index, raw_line in enumerate(lines, start=1):
        if not raw_line:
            errors.append(f"第 {index} 条审计日志为空行")
            return [], errors
        if len(raw_line) > AUDIT_LINE_MAX_BYTES:
            errors.append(f"第 {index} 条审计日志超过单行大小上限 {AUDIT_LINE_MAX_BYTES} 字节")
            return [], errors
        try:
            text = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"第 {index} 条审计日志不是合法 UTF-8：{exc}")
            return [], errors
        try:
            entry = json.loads(text, object_pairs_hook=_reject_duplicate_fields)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(f"第 {index} 条审计日志不是合法 JSON：{exc}")
            return [], errors
        shape_errors = _validate_entry_shape(entry, index)
        if shape_errors:
            errors.extend(shape_errors)
            return [], errors
        assert isinstance(entry, dict)
        if entry["seq"] != index:
            errors.append(
                f"第 {index} 条审计日志 seq 不连续（期望 {index}，实际 {entry['seq']}）"
            )
            return [], errors
        if entry["prev_hash"] != previous_hash:
            errors.append(
                f"第 {index} 条审计日志 prev_hash 与前一条 entry_hash 不匹配"
                "（审计日志可能被删除、插入或重排）"
            )
            return [], errors
        if previous_timestamp is not None and entry["timestamp"] < previous_timestamp:
            errors.append(
                f"第 {index} 条审计日志 timestamp 早于上一条（{entry['timestamp']} < {previous_timestamp}）"
            )
            return [], errors
        entries.append(entry)
        previous_hash = entry["entry_hash"]
        previous_timestamp = entry["timestamp"]
    if not entries and not errors:
        errors.append("审计日志为空")
    return entries, errors


def _read_audit_log_file(path: Path) -> bytes:
    if path.is_symlink():
        raise AuditLogError(f"审计日志路径不能是符号链接：{path}")
    if not path.exists():
        raise AuditLogError(f"审计日志文件不存在：{path}")
    if not path.is_file():
        raise AuditLogError(f"审计日志路径不是普通文件：{path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise AuditLogError(f"无法读取审计日志文件 {path}：{exc}") from exc
    if size > AUDIT_LOG_MAX_BYTES:
        raise AuditLogError(
            f"审计日志超过大小上限 {AUDIT_LOG_MAX_BYTES} 字节（实际 {size} 字节）"
        )
    try:
        return path.read_bytes()
    except OSError as exc:
        raise AuditLogError(f"无法读取审计日志文件 {path}：{exc}") from exc


def append_audit_entry(
    log_path: str | os.PathLike[str],
    *,
    event: str,
    signing_key: bytes | str,
    artifact_path: str | os.PathLike[str] | None = None,
    note: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Append one signed record to *log_path* without rewriting earlier bytes."""
    normalized_event = _normalize_text(event, "event", AUDIT_EVENT_MAX_CHARS)
    normalized_note = (
        _normalize_optional_text(note, "note", AUDIT_NOTE_MAX_CHARS)
        if note is not None
        else None
    )
    validate_audit_signing_key(signing_key)
    timestamp_text = (
        _parse_utc_timestamp(timestamp, "timestamp") if timestamp is not None else None
    )
    timestamp_value = (
        _format_utc_timestamp(timestamp_text)
        if timestamp_text is not None
        else _now_utc_timestamp()
    )
    artifact = _artifact_record(artifact_path) if artifact_path is not None else None
    path = Path(log_path)
    if path.is_symlink():
        raise AuditLogError(f"审计日志路径不能是符号链接：{path}")
    if path.exists() and not path.is_file():
        raise AuditLogError(f"审计日志路径不是普通文件：{path}")
    if path.parent.exists() and not path.parent.is_dir():
        raise AuditLogError(f"审计日志父路径不是目录：{path.parent}")
    lock_key = hashlib.sha256(os.path.abspath(str(path)).encode("utf-8")).hexdigest()[:24]
    lock_root = Path(tempfile.gettempdir()) / "aisec-eval-locks"
    try:
        with RunLock(lock_root, "audit-log", lock_key):
            existing_entries: list[dict[str, Any]] = []
            existing_size = 0
            if path.exists():
                raw = _read_audit_log_file(path)
                existing_entries, parse_errors = _parse_audit_log_bytes(raw)
                if parse_errors:
                    raise AuditLogError(
                        "已有审计日志无效，拒绝追加：" + parse_errors[0]
                    )
                existing_size = len(raw)
                last = existing_entries[-1]
                seq = len(existing_entries) + 1
                prev_hash = last["entry_hash"]
                if timestamp_value < last["timestamp"]:
                    raise AuditLogError(
                        "审计日志 timestamp 不能早于上一条条目"
                        f"（{timestamp_value} < {last['timestamp']}）"
                    )
                if seq > AUDIT_LOG_MAX_ENTRIES:
                    raise AuditLogError(
                        f"审计日志条目数将超过上限 {AUDIT_LOG_MAX_ENTRIES}"
                    )
            else:
                if path.parent.exists() is False:
                    path.parent.mkdir(parents=True, exist_ok=True)
                seq = 1
                prev_hash = GENESIS_HASH
            core: dict[str, Any] = {
                "schema_version": AUDIT_ENTRY_SCHEMA,
                "seq": seq,
                "timestamp": timestamp_value,
                "event": normalized_event,
                "prev_hash": prev_hash,
            }
            if artifact is not None:
                core["artifact"] = artifact
            if normalized_note is not None:
                core["note"] = normalized_note
            entry_hash = hashlib.sha256(_canonical_bytes(core)).hexdigest()
            entry: dict[str, Any] = {**core, "entry_hash": entry_hash}
            entry["signature"] = _sign_entry(entry, signing_key)
            line = (
                json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                + "\n"
            ).encode("utf-8")
            if len(line) > AUDIT_LINE_MAX_BYTES:
                raise AuditLogError(
                    f"审计日志条目超过单行大小上限 {AUDIT_LINE_MAX_BYTES} 字节"
                )
            if existing_size + len(line) > AUDIT_LOG_MAX_BYTES:
                raise AuditLogError(
                    f"审计日志将超过大小上限 {AUDIT_LOG_MAX_BYTES} 字节"
                )
            if path.exists():
                _append_bytes(path, line)
            else:
                atomic_write_bytes(path, line)
            raw_after = _read_audit_log_file(path)
            log_sha256 = hashlib.sha256(raw_after).hexdigest()
    except RunLockError as exc:
        raise AuditLogError(f"审计日志正在被其他进程写入：{exc}") from exc
    except OSError as exc:
        raise AuditLogError(f"写入审计日志失败：{exc}") from exc
    report: dict[str, Any] = {
        "ok": True,
        "schema_version": AUDIT_ENTRY_SCHEMA,
        "log": str(path),
        "entries": seq,
        "seq": seq,
        "event": normalized_event,
        "timestamp": timestamp_value,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "head_hash": entry_hash,
        "log_file_sha256": log_sha256,
        "signature_algorithm": entry["signature"]["algorithm"],
        "signature_key_id": entry["signature"]["key_id"],
        "signature_verified": True,
    }
    if artifact is not None:
        report["artifact"] = artifact
    if normalized_note is not None:
        report["note"] = normalized_note
    return report


def _append_bytes(path: Path, data: bytes) -> None:
    original_size = path.stat().st_size
    try:
        with path.open("ab") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        try:
            with path.open("r+b") as handle:
                handle.truncate(original_size)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            pass
        raise


def _read_anchor_file(path: Path) -> bytes:
    if path.is_symlink():
        raise AuditLogError(f"审计锚点路径不能是符号链接：{path}")
    if not path.exists():
        raise AuditLogError(f"审计锚点文件不存在：{path}")
    if not path.is_file():
        raise AuditLogError(f"审计锚点路径不是普通文件：{path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise AuditLogError(f"无法读取审计锚点文件 {path}：{exc}") from exc
    if size > AUDIT_ANCHOR_MAX_BYTES:
        raise AuditLogError(
            f"审计锚点超过大小上限 {AUDIT_ANCHOR_MAX_BYTES} 字节（实际 {size} 字节）"
        )
    try:
        return path.read_bytes()
    except OSError as exc:
        raise AuditLogError(f"无法读取审计锚点文件 {path}：{exc}") from exc


def _validate_anchor_signature_shape(signature: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(signature, dict):
        return ["审计锚点 signature 必须是对象"]
    if set(signature) != _SIGNATURE_KEYS:
        return ["审计锚点 signature 字段集合非法"]
    algorithm = signature.get("algorithm")
    if algorithm not in _SIGNATURE_ALGORITHMS:
        errors.append(f"审计锚点签名算法非法：{algorithm!r}")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
        errors.append("审计锚点 signature.key_id 必须是 16 位小写十六进制字符串")
    value = signature.get("value")
    if algorithm == ED25519_SIGNING_ALGORITHM:
        if not isinstance(value, str) or not _ED25519_SIGNATURE_RE.match(value):
            errors.append("审计锚点 Ed25519 签名必须是 128 位小写十六进制字符串")
    elif algorithm == _HMAC_ALGORITHM:
        if not isinstance(value, str) or not _HMAC_SIGNATURE_RE.match(value):
            errors.append("审计锚点 HMAC 签名必须是 64 位小写十六进制字符串")
    return errors


def _validate_anchor_document(document: object) -> list[str]:
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["审计锚点必须是 JSON 对象"]
    keys = set(document)
    missing = sorted(_ANCHOR_KEYS - keys)
    if missing:
        errors.append(f"审计锚点缺少字段：{', '.join(missing)}")
    unknown = sorted(keys - _ANCHOR_KEYS)
    if unknown:
        errors.append(f"审计锚点包含未知字段：{', '.join(unknown)}")
    if document.get("schema_version") != AUDIT_ANCHOR_SCHEMA:
        errors.append(
            f"审计锚点 schema_version 非法：{document.get('schema_version')!r}"
        )
    anchored_at = document.get("anchored_at")
    if not isinstance(anchored_at, str) or not _TIMESTAMP_RE.match(anchored_at):
        errors.append("审计锚点 anchored_at 必须是 UTC 秒级时间戳")
    else:
        try:
            _parse_utc_timestamp(anchored_at, "anchored_at")
        except AuditLogError as exc:
            errors.append(str(exc))
    entries = document.get("entries")
    if (
        isinstance(entries, bool)
        or not isinstance(entries, int)
        or entries < 1
        or entries > AUDIT_LOG_MAX_ENTRIES
    ):
        errors.append(
            f"审计锚点 entries 必须是 1..{AUDIT_LOG_MAX_ENTRIES} 的整数"
        )
    log_size = document.get("log_size")
    if (
        isinstance(log_size, bool)
        or not isinstance(log_size, int)
        or log_size < 1
        or log_size > AUDIT_LOG_MAX_BYTES
    ):
        errors.append(
            f"审计锚点 log_size 必须是 1..{AUDIT_LOG_MAX_BYTES} 的整数"
        )
    for field in ("prefix_sha256", "head_hash"):
        value = document.get(field)
        if not isinstance(value, str) or not _SHA256_RE.match(value):
            errors.append(f"审计锚点 {field} 必须是 64 位小写十六进制字符串")
    first_timestamp = document.get("first_timestamp")
    last_timestamp = document.get("last_timestamp")
    first_ok = isinstance(first_timestamp, str) and bool(
        _TIMESTAMP_RE.match(first_timestamp)
    )
    last_ok = isinstance(last_timestamp, str) and bool(
        _TIMESTAMP_RE.match(last_timestamp)
    )
    if not first_ok:
        errors.append("审计锚点 first_timestamp 必须是 UTC 秒级时间戳")
    else:
        try:
            _parse_utc_timestamp(first_timestamp, "first_timestamp")
        except AuditLogError as exc:
            errors.append(str(exc))
    if not last_ok:
        errors.append("审计锚点 last_timestamp 必须是 UTC 秒级时间戳")
    else:
        try:
            _parse_utc_timestamp(last_timestamp, "last_timestamp")
        except AuditLogError as exc:
            errors.append(str(exc))
    if first_ok and last_ok and first_timestamp > last_timestamp:
        errors.append("审计锚点 last_timestamp 不能早于 first_timestamp")
    anchored_ok = isinstance(anchored_at, str) and bool(_TIMESTAMP_RE.match(anchored_at))
    if anchored_ok and last_ok and anchored_at < last_timestamp:
        errors.append("审计锚点 anchored_at 不能早于 last_timestamp")
    errors.extend(_validate_anchor_signature_shape(document.get("signature")))
    return errors


def load_audit_anchor_file(
    anchor_path: str | os.PathLike[str], *, signing_key: bytes | str
) -> dict[str, Any]:
    """Load, strictly validate and authenticate a signed audit anchor file."""
    path = Path(anchor_path)
    validate_audit_verification_key(signing_key)
    raw = _read_anchor_file(path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditLogError(f"审计锚点不是合法 UTF-8：{exc}") from exc
    try:
        document = json.loads(text, object_pairs_hook=_reject_duplicate_fields)
    except (json.JSONDecodeError, ValueError) as exc:
        raise AuditLogError(f"审计锚点不是合法 JSON：{exc}") from exc
    problems = _validate_anchor_document(document)
    if problems:
        raise AuditLogError("审计锚点无效：" + problems[0])
    assert isinstance(document, dict)
    ok, error = _verify_entry_signature(document, signing_key)
    if not ok:
        raise AuditLogError(f"审计锚点签名校验失败：{error or '签名不匹配'}")
    return {
        **document,
        "anchor_file_sha256": hashlib.sha256(raw).hexdigest(),
        "anchor_file_size": len(raw),
    }


def create_audit_anchor(
    log_path: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
    *,
    signing_key: bytes | str,
    anchored_at: str | None = None,
) -> dict[str, Any]:
    """Create a signed checkpoint anchor for *log_path* outside the log file."""
    validate_audit_signing_key(signing_key)
    anchored_text = (
        _format_utc_timestamp(_parse_utc_timestamp(anchored_at, "anchored_at"))
        if anchored_at is not None
        else _now_utc_timestamp()
    )
    log = Path(log_path)
    raw = _read_audit_log_file(log)
    entries, errors = _parse_audit_log_bytes(raw)
    if errors:
        raise AuditLogError("审计日志无效，拒绝生成锚点：" + errors[0])
    if anchored_text < entries[-1]["timestamp"]:
        raise AuditLogError(
            "anchored_at 不能早于审计日志末条 timestamp"
            f"（{anchored_text} < {entries[-1]['timestamp']}）"
        )
    out = Path(output_path)
    if out.is_symlink():
        raise AuditLogError(f"审计锚点路径不能是符号链接：{out}")
    if out.exists():
        raise AuditLogError(f"审计锚点文件已存在，拒绝覆盖：{out}")
    if out.parent.exists() and not out.parent.is_dir():
        raise AuditLogError(f"审计锚点父路径不是目录：{out.parent}")
    if out.parent.exists() is False:
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AuditLogError(f"无法创建审计锚点目录 {out.parent}：{exc}") from exc
    core: dict[str, Any] = {
        "schema_version": AUDIT_ANCHOR_SCHEMA,
        "anchored_at": anchored_text,
        "entries": len(entries),
        "log_size": len(raw),
        "prefix_sha256": hashlib.sha256(raw).hexdigest(),
        "head_hash": entries[-1]["entry_hash"],
        "first_timestamp": entries[0]["timestamp"],
        "last_timestamp": entries[-1]["timestamp"],
    }
    signature = _sign_entry(core, signing_key)
    document = {**core, "signature": signature}
    payload = (
        json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")
    if len(payload) > AUDIT_ANCHOR_MAX_BYTES:
        raise AuditLogError(
            f"审计锚点超过大小上限 {AUDIT_ANCHOR_MAX_BYTES} 字节"
        )
    try:
        atomic_write_bytes(out, payload)
    except OSError as exc:
        raise AuditLogError(f"写入审计锚点失败：{exc}") from exc
    return {
        "ok": True,
        "schema_version": AUDIT_ANCHOR_SCHEMA,
        "log": str(log),
        "anchor": str(out),
        "anchor_file_sha256": hashlib.sha256(payload).hexdigest(),
        "anchor_file_size": len(payload),
        "anchored_at": anchored_text,
        "entries": core["entries"],
        "log_size": core["log_size"],
        "prefix_sha256": core["prefix_sha256"],
        "head_hash": core["head_hash"],
        "first_timestamp": core["first_timestamp"],
        "last_timestamp": core["last_timestamp"],
        "signature_algorithm": signature["algorithm"],
        "signature_key_id": signature["key_id"],
        "signature_verified": True,
    }


def _list_auto_anchor_files(anchor_dir: Path) -> list[Path]:
    try:
        entries = list(anchor_dir.iterdir())
    except OSError as exc:
        raise AuditLogError(f"无法读取自动锚点目录 {anchor_dir}：{exc}") from exc
    selected: list[Path] = []
    for entry in entries:
        if not entry.name.startswith(AUDIT_ANCHOR_AUTO_PREFIX):
            continue
        if entry.is_symlink():
            raise AuditLogError(f"自动锚点路径不能是符号链接：{entry}")
        if not _AUTO_ANCHOR_NAME_RE.match(entry.name):
            continue
        if not entry.is_file():
            raise AuditLogError(f"自动锚点路径不是普通文件：{entry}")
        selected.append(entry)
    selected.sort(key=lambda item: item.name)
    return selected


def _path_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _next_due_at(base: datetime, seconds: int) -> str | None:
    try:
        return _format_utc_timestamp(base + timedelta(seconds=seconds))
    except OverflowError:
        return None


def run_scheduled_audit_anchor(
    log_path: str | os.PathLike[str],
    anchor_dir: str | os.PathLike[str],
    *,
    signing_key: bytes | str,
    interval_seconds: int,
    retention: int | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Create a signed anchor when the schedule is due, or report ``not_due``.

    The command is a one-shot scheduler tick intended to be invoked by cron,
    systemd timers or Windows Task Scheduler.  It uses the same signed anchor
    format as :func:`create_audit_anchor`, stores only timestamped
    ``auto-anchor-*.json`` files in a dedicated directory outside the log's
    directory, serialises concurrent ticks with a host-local run lock and
    never rewrites existing anchors.
    """
    validate_audit_signing_key(signing_key)
    if (
        isinstance(interval_seconds, bool)
        or not isinstance(interval_seconds, int)
        or interval_seconds < AUDIT_ANCHOR_AUTO_MIN_INTERVAL_SECONDS
        or interval_seconds > AUDIT_ANCHOR_AUTO_MAX_INTERVAL_SECONDS
    ):
        raise AuditLogError(
            "interval_seconds 必须是 "
            f"{AUDIT_ANCHOR_AUTO_MIN_INTERVAL_SECONDS}.."
            f"{AUDIT_ANCHOR_AUTO_MAX_INTERVAL_SECONDS} 的整数"
        )
    if retention is not None and (
        isinstance(retention, bool)
        or not isinstance(retention, int)
        or retention < 1
        or retention > AUDIT_ANCHOR_AUTO_MAX_RETENTION
    ):
        raise AuditLogError(
            f"retention 必须是 1..{AUDIT_ANCHOR_AUTO_MAX_RETENTION} 的整数"
        )
    now_text = (
        _format_utc_timestamp(_parse_utc_timestamp(now, "now"))
        if now is not None
        else _now_utc_timestamp()
    )
    now_dt = _parse_utc_timestamp(now_text, "now")
    log = Path(log_path)
    anchor_root = Path(anchor_dir)
    if anchor_root.is_symlink():
        raise AuditLogError(f"自动锚定目录不能是符号链接：{anchor_root}")
    if anchor_root.exists() and not anchor_root.is_dir():
        raise AuditLogError(f"自动锚定目录路径不是目录：{anchor_root}")
    try:
        log_parent = log.resolve(strict=False).parent
        anchor_resolved = anchor_root.resolve(strict=False)
    except OSError as exc:
        raise AuditLogError(f"无法解析自动锚定路径：{exc}") from exc
    if _path_within(anchor_resolved, log_parent):
        raise AuditLogError(
            "自动锚定目录必须位于审计日志目录之外"
            f"（日志目录 {log_parent}，锚点目录 {anchor_resolved}）"
        )
    if not anchor_root.exists():
        try:
            anchor_root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise AuditLogError(f"无法创建自动锚定目录 {anchor_root}：{exc}") from exc
    if anchor_root.is_symlink() or not anchor_root.is_dir():
        raise AuditLogError(f"自动锚定目录无效：{anchor_root}")

    try:
        lock = RunLock(anchor_root, "audit-anchor-auto", str(log.resolve()))
        lock.acquire()
    except (RunLockError, OSError) as exc:
        raise AuditLogError(f"无法获取自动锚定运行锁：{exc}") from exc

    def _report(
        *,
        ok: bool,
        due: bool | None,
        anchored: bool,
        reason: str,
        next_due_at: str | None = None,
        latest_anchor: dict[str, Any] | None = None,
        anchor: dict[str, Any] | None = None,
        pruned: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "log": str(log),
            "anchor_dir": str(anchor_root),
            "now": now_text,
            "interval_seconds": interval_seconds,
            "retention": retention,
            "due": due,
            "anchored": anchored,
            "reason": reason,
            "next_due_at": next_due_at,
            "latest_anchor": latest_anchor,
            "anchor": anchor,
            "pruned": list(pruned or []),
            "errors": list(errors or []),
        }

    try:
        auto_files = _list_auto_anchor_files(anchor_root)
        latest_path: Path | None = auto_files[-1] if auto_files else None
        latest_summary: dict[str, Any] | None = None
        latest_dt: datetime | None = None
        try:
            if latest_path is not None:
                verification = verify_audit_log_file(
                    log, anchor_path=latest_path, anchor_signing_key=signing_key
                )
                block = verification.get("anchor")
                if isinstance(block, dict):
                    latest_summary = {
                        "anchor": str(latest_path),
                        "file_sha256": block.get("file_sha256"),
                        "anchored_at": block.get("anchored_at"),
                        "entries": block.get("anchor_entries"),
                        "log_size": block.get("anchor_log_size"),
                        "prefix_sha256": block.get("anchor_prefix_sha256"),
                        "head_hash": block.get("anchor_head_hash"),
                    }
            else:
                verification = verify_audit_log_file(log)
        except AuditLogError as exc:
            return _report(
                ok=False,
                due=None,
                anchored=False,
                reason="anchor_verification_failed",
                latest_anchor=latest_summary,
                errors=[str(exc)],
            )
        if not verification["ok"]:
            return _report(
                ok=False,
                due=None,
                anchored=False,
                reason="anchor_verification_failed",
                latest_anchor=latest_summary,
                errors=list(verification.get("errors") or ["审计日志或锚点校验失败"]),
            )
        if latest_summary is not None:
            latest_dt = _parse_utc_timestamp(
                latest_summary["anchored_at"], "最新锚点 anchored_at"
            )
            if now_dt < latest_dt:
                return _report(
                    ok=False,
                    due=None,
                    anchored=False,
                    reason="clock_skew",
                    latest_anchor=latest_summary,
                    errors=[
                        f"当前调度时间 {now_text} 早于最新锚点 anchored_at "
                        f"{latest_summary['anchored_at']}"
                    ],
                )
            due = (now_dt - latest_dt).total_seconds() >= interval_seconds
            next_due_text = _next_due_at(latest_dt, interval_seconds)
        else:
            due = True
            next_due_text = None
        if not due:
            return _report(
                ok=True,
                due=False,
                anchored=False,
                reason="not_due",
                next_due_at=next_due_text,
                latest_anchor=latest_summary,
            )
        compact_now = now_text.replace("-", "").replace(":", "")
        output = anchor_root / f"{AUDIT_ANCHOR_AUTO_PREFIX}{compact_now}.json"
        if output.exists() or output.is_symlink():
            return _report(
                ok=False,
                due=True,
                anchored=False,
                reason="anchor_failed",
                latest_anchor=latest_summary,
                errors=[f"自动锚点文件已存在，拒绝覆盖：{output}"],
            )
        try:
            created = create_audit_anchor(
                log, output, signing_key=signing_key, anchored_at=now_text
            )
        except AuditLogError as exc:
            return _report(
                ok=False,
                due=True,
                anchored=False,
                reason="anchor_failed",
                latest_anchor=latest_summary,
                errors=[str(exc)],
            )
        pruned: list[str] = []
        prune_errors: list[str] = []
        if retention is not None:
            try:
                after_files = _list_auto_anchor_files(anchor_root)
            except AuditLogError as exc:
                prune_errors.append(str(exc))
                after_files = []
            excess = max(0, len(after_files) - retention)
            for old in after_files[:excess]:
                if old == output:
                    continue
                try:
                    old.unlink()
                except OSError as exc:
                    prune_errors.append(f"无法清理旧自动锚点 {old}：{exc}")
                else:
                    pruned.append(str(old))
        next_after = _next_due_at(now_dt, interval_seconds)
        return _report(
            ok=not prune_errors,
            due=True,
            anchored=True,
            reason="prune_failed" if prune_errors else "anchored",
            next_due_at=next_after,
            latest_anchor=latest_summary,
            anchor=created,
            pruned=pruned,
            errors=prune_errors,
        )
    finally:
        lock.release()


def verify_audit_log_file(
    log_path: str | os.PathLike[str],
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    expected_head_sha256: str | None = None,
    expected_entries: int | None = None,
    expected_head_key_id: str | None = None,
    anchor_path: str | os.PathLike[str] | None = None,
    anchor_signing_key: bytes | str | None = None,
) -> dict[str, Any]:
    """Verify schema, hash chain, signatures, anchors and optional external pins."""
    normalized_head = (
        normalize_expected_head_sha256(expected_head_sha256)
        if expected_head_sha256 is not None
        else None
    )
    normalized_entries = (
        normalize_expected_entries(expected_entries)
        if expected_entries is not None
        else None
    )
    normalized_head_key = (
        normalize_expected_head_key_id(expected_head_key_id)
        if expected_head_key_id is not None
        else None
    )
    if anchor_path is not None and anchor_signing_key is None:
        raise AuditLogError(
            "--anchor-file 需要同时提供 --anchor-signing-key-env"
        )
    if anchor_signing_key is not None and anchor_path is None:
        raise AuditLogError(
            "--anchor-signing-key-env 需要同时提供 --anchor-file"
        )
    anchor_document = (
        load_audit_anchor_file(anchor_path, signing_key=anchor_signing_key)
        if anchor_path is not None and anchor_signing_key is not None
        else None
    )
    if require_signature and signing_key is None:
        raise AuditLogError("--require-signature 需要同时提供 --signing-key-env")
    if normalized_head_key is not None and signing_key is None:
        raise AuditLogError("--expected-head-key-id 需要同时提供 --signing-key-env")
    if signing_key is not None:
        validate_audit_verification_key(signing_key)
    path = Path(log_path)
    raw = _read_audit_log_file(path)
    file_sha256 = hashlib.sha256(raw).hexdigest()
    entries, errors = _parse_audit_log_bytes(raw)
    signature_required = bool(require_signature or normalized_head_key is not None)
    signature_report: dict[str, Any] = {
        "present": bool(entries) and all("signature" in entry for entry in entries),
        "required": signature_required,
        "verified": None,
        "algorithms": sorted(
            {entry["signature"]["algorithm"] for entry in entries if "signature" in entry}
        ),
        "key_ids": sorted(
            {entry["signature"]["key_id"] for entry in entries if "signature" in entry}
        ),
    }
    report: dict[str, Any] = {
        "ok": False,
        "log": str(path),
        "file_sha256": file_sha256,
        "file_size": len(raw),
        "entries": len(entries),
        "head_hash": entries[-1]["entry_hash"] if entries else None,
        "first_timestamp": entries[0]["timestamp"] if entries else None,
        "last_timestamp": entries[-1]["timestamp"] if entries else None,
        "signature": signature_report,
        "errors": list(errors),
    }
    pin_requested = any(
        value is not None
        for value in (normalized_head, normalized_entries, normalized_head_key)
    )
    if pin_requested:
        report["pinning"] = {
            "enabled": True,
            "expected_head_sha256": normalized_head,
            "actual_head_sha256": report["head_hash"],
            "head_sha256_matches": (
                report["head_hash"] == normalized_head
                if normalized_head is not None and report["head_hash"] is not None
                else (False if normalized_head is not None else None)
            ),
            "expected_entries": normalized_entries,
            "actual_entries": report["entries"],
            "entries_matches": (
                report["entries"] == normalized_entries
                if normalized_entries is not None
                else None
            ),
            "expected_head_key_id": normalized_head_key,
            "actual_head_key_id": (
                entries[-1]["signature"]["key_id"] if entries else None
            ),
            "head_key_id_matches": None,
            "errors": [],
        }
    if anchor_document is not None:
        anchor_errors: list[str] = []
        anchor_size = anchor_document["log_size"]
        anchor_entries = anchor_document["entries"]
        prefix_matches = (
            len(raw) >= anchor_size
            and hashlib.sha256(raw[:anchor_size]).hexdigest()
            == anchor_document["prefix_sha256"]
        )
        entries_sufficient = len(entries) >= anchor_entries
        anchored_entry_hash = (
            entries[anchor_entries - 1]["entry_hash"] if entries_sufficient else None
        )
        head_matches = (
            entries_sufficient
            and anchored_entry_hash == anchor_document["head_hash"]
        )
        if not prefix_matches:
            anchor_errors.append(
                "审计日志前缀与锚点不匹配（锚点记录后日志被截断、重写或替换）"
            )
        if not entries_sufficient:
            anchor_errors.append(
                "审计日志条目数少于锚点记录"
                f"（锚点 {anchor_entries}，当前 {len(entries)}）"
            )
        elif not head_matches:
            anchor_errors.append(
                f"审计日志第 {anchor_entries} 条 entry_hash 与锚点 head_hash 不匹配"
                f"（锚点 {anchor_document['head_hash']}，实际 {anchored_entry_hash}）"
            )
        report["anchor"] = {
            "enabled": True,
            "source": str(anchor_path),
            "file_sha256": anchor_document["anchor_file_sha256"],
            "anchored_at": anchor_document["anchored_at"],
            "anchor_entries": anchor_entries,
            "anchor_head_hash": anchor_document["head_hash"],
            "anchor_log_size": anchor_size,
            "anchor_prefix_sha256": anchor_document["prefix_sha256"],
            "current_entries": len(entries),
            "current_head_hash": report["head_hash"],
            "current_file_size": len(raw),
            "log_grew": (
                len(entries) > anchor_entries if not errors else None
            ),
            "prefix_matches": prefix_matches,
            "entries_matches": entries_sufficient,
            "head_matches": head_matches,
            "signature": {
                "algorithm": anchor_document["signature"]["algorithm"],
                "key_id": anchor_document["signature"]["key_id"],
                "verified": True,
            },
            "errors": anchor_errors,
        }
        report["errors"].extend(anchor_errors)
    if errors:
        return report
    if signing_key is not None:
        signature_errors: list[str] = []
        for entry in entries:
            ok, error = _verify_entry_signature(entry, signing_key)
            if not ok:
                signature_errors.append(
                    f"第 {entry['seq']} 条审计日志签名校验失败：{error or '签名不匹配'}"
                )
        signature_report["verified"] = not signature_errors
        report["errors"].extend(signature_errors)
    elif require_signature:
        report["errors"].append("未提供审计日志验证密钥")
    if pin_requested:
        pinning = report["pinning"]
        if normalized_head is not None and not pinning["head_sha256_matches"]:
            message = (
                "审计日志 head_hash 与 expected_head_sha256 不匹配"
                f"（期望 {normalized_head}，实际 {pinning['actual_head_sha256']}）"
            )
            pinning["errors"].append(message)
            report["errors"].append(message)
        if normalized_entries is not None and not pinning["entries_matches"]:
            message = (
                "审计日志条目数与 expected_entries 不匹配"
                f"（期望 {normalized_entries}，实际 {pinning['actual_entries']}）"
            )
            pinning["errors"].append(message)
            report["errors"].append(message)
        if normalized_head_key is not None:
            matches = (
                pinning["actual_head_key_id"] == normalized_head_key
                and signature_report["verified"] is True
            )
            pinning["head_key_id_matches"] = matches
            if not matches:
                message = (
                    "审计日志末条签名 key_id 与 expected_head_key_id 不匹配或未通过验签"
                    f"（期望 {normalized_head_key}，实际 {pinning['actual_head_key_id']}，"
                    f"签名验证={signature_report['verified']}）"
                )
                pinning["errors"].append(message)
                report["errors"].append(message)
        else:
            pinning["head_key_id_matches"] = None
    report["ok"] = not report["errors"]
    return report
