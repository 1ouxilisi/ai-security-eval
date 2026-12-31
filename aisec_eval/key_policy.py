"""Key revocation lists for signature verification.

A revocation list is a small, strict JSON document (schema
``aisec-key-revocation-list/1``) that names signing key ids which must no
longer be accepted.  The list is an operator-supplied local trust input: it
is validated eagerly, bound to verification key material for a command, and
then carried through every nested manifest / lineage / snapshot / CI / suite
verification without changing the wire format of manifests or bundles.

Revocation applies to both HMAC-SHA256 and Ed25519 signatures.  Matching a
revoked key id always fails closed, even when the cryptographic signature
itself is valid.  Signing with a revoked key is likewise refused.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .atomic import atomic_write_text

KEY_REVOCATION_SCHEMA = "aisec-key-revocation-list/1"
MAX_KEY_REVOCATION_BYTES = 1024 * 1024
MAX_REVOKED_KEYS = 10000
MAX_REVOCATION_REASON_CHARS = 500

_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class KeyRevocationError(ValueError):
    """Raised when a revocation list or revocation operation is invalid."""


def normalize_revoked_key_id(value: object) -> str:
    """Validate and normalize a 16-hex signing key id."""
    if not isinstance(value, str):
        raise KeyRevocationError("key_id 必须是 16 位十六进制字符串")
    normalized = value.strip().lower()
    if not _KEY_ID_RE.match(normalized):
        raise KeyRevocationError(
            f"key_id 必须是 16 位十六进制字符串：{value!r}"
        )
    return normalized


@dataclass(frozen=True)
class KeyRevocationEntry:
    """One revoked signing key id with an optional human-readable reason."""

    key_id: str
    reason: str | None = None

    def to_dict(self) -> dict[str, str]:
        result = {"key_id": self.key_id}
        if self.reason is not None:
            result["reason"] = self.reason
        return result


@dataclass(frozen=True)
class KeyRevocationList:
    """Validated immutable revocation list loaded from a JSON file."""

    entries: tuple[KeyRevocationEntry, ...]
    source: str | None = None
    file_sha256: str | None = None

    def lookup(self, key_id: object) -> KeyRevocationEntry | None:
        if not isinstance(key_id, str):
            return None
        normalized = key_id.strip().lower()
        if not normalized:
            return None
        for entry in self.entries:
            if entry.key_id == normalized:
                return entry
        return None

    def to_report(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "source": self.source,
            "file_sha256": self.file_sha256,
            "revoked_count": len(self.entries),
            "revoked_keys": [entry.to_dict() for entry in self.entries],
            "matched_key_ids": [],
        }


@dataclass(frozen=True)
class PolicyBoundKey:
    """Key material plus the revocation policy that must govern its use."""

    material: bytes | str
    revocation: KeyRevocationList


def unwrap_key_material(key: Any) -> Any:
    """Return the underlying raw key material, peeling policy wrappers."""
    while isinstance(key, PolicyBoundKey):
        key = key.material
    return key


def key_revocation_policy(key: Any) -> KeyRevocationList | None:
    """Return the bound revocation list, if any."""
    if isinstance(key, PolicyBoundKey):
        return key.revocation
    if isinstance(key, KeyRevocationList):
        return key
    return None


def bind_key_revocation_policy(
    key: bytes | str, policy: KeyRevocationList | None
) -> bytes | str | PolicyBoundKey:
    """Bind *key* to *policy* without changing what callers already hold."""
    if policy is None:
        return key
    if isinstance(key, PolicyBoundKey):
        if key.revocation == policy:
            return key
        return PolicyBoundKey(material=key.material, revocation=policy)
    return PolicyBoundKey(material=key, revocation=policy)


def revoked_entry_for_key(key: Any, key_id: object) -> KeyRevocationEntry | None:
    """Look up *key_id* in the revocation list bound to *key*, if present."""
    policy = key_revocation_policy(key)
    if policy is None:
        return None
    return policy.lookup(key_id)


def format_revoked_key_error(label: str, entry: KeyRevocationEntry) -> str:
    """Build a consistent, actionable error message for a revoked key id."""
    if entry.reason:
        return (
            f"{label}已被吊销（key_id={entry.key_id}，原因：{entry.reason}）"
        )
    return f"{label}已被吊销（key_id={entry.key_id}）"


def mark_revoked_match(report: dict[str, Any], key_id: str) -> None:
    """Record a matched revoked key id in a report's ``key_revocation`` block."""
    matched = report.get("matched_key_ids")
    if not isinstance(matched, list):
        matched = []
        report["matched_key_ids"] = matched
    normalized = normalize_revoked_key_id(key_id)
    if normalized not in matched:
        matched.append(normalized)
        matched.sort()


def _reject_duplicate_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise KeyRevocationError(f"吊销列表 JSON 存在重复字段：{key}")
        result[key] = value
    return result


def _parse_revocation_document(
    raw: bytes, *, source: str
) -> tuple[KeyRevocationList, bytes]:
    if len(raw) > MAX_KEY_REVOCATION_BYTES:
        raise KeyRevocationError(
            f"吊销列表文件超过大小上限（{len(raw)} > {MAX_KEY_REVOCATION_BYTES} 字节）"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeyRevocationError(f"吊销列表文件不是有效 UTF-8：{exc}") from exc
    try:
        doc = json.loads(text, object_pairs_hook=_reject_duplicate_fields)
    except KeyRevocationError:
        raise
    except json.JSONDecodeError as exc:
        raise KeyRevocationError(f"吊销列表文件不是有效 JSON：{exc}") from exc
    if not isinstance(doc, dict):
        raise KeyRevocationError("吊销列表文件顶层必须是 JSON 对象")
    expected_keys = {"schema_version", "revoked_keys"}
    unknown = sorted(set(doc) - expected_keys)
    missing = sorted(expected_keys - set(doc))
    if unknown:
        raise KeyRevocationError("吊销列表文件包含未知字段：" + ", ".join(unknown))
    if missing:
        raise KeyRevocationError("吊销列表文件缺少字段：" + ", ".join(missing))
    if doc.get("schema_version") != KEY_REVOCATION_SCHEMA:
        raise KeyRevocationError(
            "吊销列表 schema_version 非法："
            f"{doc.get('schema_version')!r}（期望 {KEY_REVOCATION_SCHEMA!r}）"
        )
    raw_entries = doc.get("revoked_keys")
    if not isinstance(raw_entries, list):
        raise KeyRevocationError("吊销列表 revoked_keys 必须是数组")
    if len(raw_entries) > MAX_REVOKED_KEYS:
        raise KeyRevocationError(
            f"吊销列表条目数超过上限（{len(raw_entries)} > {MAX_REVOKED_KEYS}）"
        )
    entries: list[KeyRevocationEntry] = []
    seen: set[str] = set()
    for idx, raw_entry in enumerate(raw_entries):
        if not isinstance(raw_entry, dict):
            raise KeyRevocationError(f"吊销列表 revoked_keys[{idx}] 必须是对象")
        allowed = {"key_id", "reason"}
        unknown_entry = sorted(set(raw_entry) - allowed)
        if unknown_entry:
            raise KeyRevocationError(
                f"吊销列表 revoked_keys[{idx}] 含未知字段："
                + ", ".join(unknown_entry)
            )
        if "key_id" not in raw_entry:
            raise KeyRevocationError(
                f"吊销列表 revoked_keys[{idx}] 缺少 key_id"
            )
        try:
            key_id = normalize_revoked_key_id(raw_entry.get("key_id"))
        except KeyRevocationError as exc:
            raise KeyRevocationError(
                f"吊销列表 revoked_keys[{idx}].key_id 无效：{exc}"
            ) from exc
        if key_id in seen:
            raise KeyRevocationError(f"吊销列表 key_id 重复：{key_id}")
        seen.add(key_id)
        reason: str | None = None
        if "reason" in raw_entry:
            raw_reason = raw_entry.get("reason")
            if not isinstance(raw_reason, str) or not raw_reason.strip():
                raise KeyRevocationError(
                    f"吊销列表 revoked_keys[{idx}].reason 必须是非空字符串"
                )
            reason = raw_reason.strip()
            if len(reason) > MAX_REVOCATION_REASON_CHARS:
                raise KeyRevocationError(
                    f"吊销列表 revoked_keys[{idx}].reason 超过 "
                    f"{MAX_REVOCATION_REASON_CHARS} 字符"
                )
        entries.append(KeyRevocationEntry(key_id=key_id, reason=reason))
    policy = KeyRevocationList(
        entries=tuple(entries),
        source=source,
        file_sha256=hashlib.sha256(raw).hexdigest(),
    )
    return policy, raw


def load_key_revocation_file(path: str | Path) -> KeyRevocationList:
    """Load and strictly validate a JSON key revocation list file."""
    file_path = Path(path).expanduser()
    if not file_path.exists():
        raise KeyRevocationError(f"吊销列表文件不存在：{file_path}")
    if not file_path.is_file():
        raise KeyRevocationError(f"吊销列表路径不是普通文件：{file_path}")
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise KeyRevocationError(f"无法读取吊销列表文件 {file_path}：{exc}") from exc
    if size > MAX_KEY_REVOCATION_BYTES:
        raise KeyRevocationError(
            f"吊销列表文件超过大小上限（{size} > {MAX_KEY_REVOCATION_BYTES} 字节）"
        )
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise KeyRevocationError(f"无法读取吊销列表文件 {file_path}：{exc}") from exc
    policy, _ = _parse_revocation_document(raw, source=str(file_path.resolve()))
    return policy


def _normalize_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    if not isinstance(reason, str) or not reason.strip():
        raise KeyRevocationError("--reason 必须是非空字符串")
    normalized = reason.strip()
    if len(normalized) > MAX_REVOCATION_REASON_CHARS:
        raise KeyRevocationError(
            f"--reason 超过 {MAX_REVOCATION_REASON_CHARS} 字符"
        )
    return normalized


def write_key_revocation_file(
    output_path: str | Path,
    key_ids: list[str] | tuple[str, ...],
    *,
    reason: str | None = None,
    replace: bool = False,
) -> dict[str, Any]:
    """Create or extend a revocation list atomically and return a summary.

    Without ``replace`` an existing valid list is loaded and new key ids are
    appended; revoking an already-present key id is idempotent and reported in
    ``existing_key_ids``.  With ``replace=True`` the output is rebuilt from the
    supplied key ids only.
    """
    if not isinstance(key_ids, (list, tuple)) or not key_ids:
        raise KeyRevocationError("至少需要一个 --key-id")
    normalized_ids: list[str] = []
    for raw in key_ids:
        key_id = normalize_revoked_key_id(raw)
        if key_id in normalized_ids:
            raise KeyRevocationError(f"--key-id 重复：{key_id}")
        normalized_ids.append(key_id)
    normalized_reason = _normalize_reason(reason)

    target = Path(output_path).expanduser()
    if target.exists() and not target.is_file():
        raise KeyRevocationError(f"吊销列表输出路径不是普通文件：{target}")
    entries: list[KeyRevocationEntry] = []
    existing_ids: list[str] = []
    added_ids: list[str] = []
    if target.exists() and not replace:
        try:
            raw_existing = target.read_bytes()
        except OSError as exc:
            raise KeyRevocationError(f"无法读取已有吊销列表 {target}：{exc}") from exc
        existing_policy, _ = _parse_revocation_document(
            raw_existing, source=str(target.resolve())
        )
        entries = list(existing_policy.entries)
        existing_set = {entry.key_id for entry in entries}
        for key_id in normalized_ids:
            if key_id in existing_set:
                existing_ids.append(key_id)
            else:
                entries.append(
                    KeyRevocationEntry(key_id=key_id, reason=normalized_reason)
                )
                added_ids.append(key_id)
                existing_set.add(key_id)
    else:
        entries = [
            KeyRevocationEntry(key_id=key_id, reason=normalized_reason)
            for key_id in normalized_ids
        ]
        added_ids = list(normalized_ids)

    document = {
        "schema_version": KEY_REVOCATION_SCHEMA,
        "revoked_keys": [entry.to_dict() for entry in entries],
    }
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    try:
        atomic_write_text(target, text)
    except OSError as exc:
        raise KeyRevocationError(f"写入吊销列表失败：{exc}") from exc
    try:
        written_raw = target.read_bytes()
    except OSError as exc:
        raise KeyRevocationError(f"写入后无法读取吊销列表 {target}：{exc}") from exc
    written_policy, _ = _parse_revocation_document(
        written_raw, source=str(target.resolve())
    )
    return {
        "ok": True,
        "schema_version": KEY_REVOCATION_SCHEMA,
        "revocation_file": str(target.resolve()),
        "file_sha256": written_policy.file_sha256,
        "revoked_count": len(written_policy.entries),
        "added_key_ids": added_ids,
        "existing_key_ids": existing_ids,
        "revoked_keys": [entry.to_dict() for entry in written_policy.entries],
    }
