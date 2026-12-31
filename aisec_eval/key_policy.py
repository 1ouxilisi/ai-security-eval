"""Key revocation lists for signature verification.

A revocation list is a small, strict JSON document (schema
``aisec-key-revocation-list/1``) that names signing key ids which must no
longer be accepted.  The list is an operator-supplied local trust input: it
is validated eagerly, bound to verification key material for a command, and
then carried through every nested manifest / lineage / snapshot / CI / suite
verification without changing the wire format of manifests or bundles.

A list may optionally carry an ``issued_at`` / ``next_update`` validity window
and a signature over the canonical document.  Signed lists require an explicit
verification key and are checked for freshness on every load; both checks fail
closed.  Lists without the optional fields keep the original 0.55 wire format
and behavior.

Revocation applies to both HMAC-SHA256 and Ed25519 signatures.  Matching a
revoked key id always fails closed, even when the cryptographic signature
itself is valid.  Signing with a revoked key is likewise refused.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .atomic import atomic_write_text

KEY_REVOCATION_SCHEMA = "aisec-key-revocation-list/1"
MAX_KEY_REVOCATION_BYTES = 1024 * 1024
MAX_REVOKED_KEYS = 10000
MAX_REVOCATION_REASON_CHARS = 500
MAX_REVOCATION_VALID_DAYS = 3650
DEFAULT_REVOCATION_VALID_DAYS = 30

_REVOCATION_SIGNATURE_ALGORITHMS = frozenset({"hmac-sha256", "ed25519"})
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_HMAC_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_ED25519_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")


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


def _parse_utc_timestamp(value: object, label: str) -> datetime:
    """Parse a strict UTC second-resolution timestamp."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.match(value):
        raise KeyRevocationError(
            f"{label} 必须是 UTC 秒级时间戳（YYYY-MM-DDTHH:MM:SSZ）：{value!r}"
        )
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise KeyRevocationError(f"{label} 不是有效时间：{value!r}") from exc
    return parsed.replace(tzinfo=timezone.utc)


def _format_utc_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _coerce_utc_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc, microsecond=0)
    return value.astimezone(timezone.utc).replace(microsecond=0)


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
class KeyRevocationSignature:
    """Detached signature metadata embedded in a revocation list."""

    algorithm: str
    key_id: str
    value: str

    def to_dict(self) -> dict[str, str]:
        return {
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "value": self.value,
        }


@dataclass(frozen=True)
class KeyRevocationList:
    """Validated immutable revocation list loaded from a JSON file."""

    entries: tuple[KeyRevocationEntry, ...]
    source: str | None = None
    file_sha256: str | None = None
    issued_at: str | None = None
    next_update: str | None = None
    signature: KeyRevocationSignature | None = None
    signature_verified: bool | None = None
    signed_payload: bytes | None = field(default=None, repr=False, compare=False)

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
        report: dict[str, Any] = {
            "enabled": True,
            "source": self.source,
            "file_sha256": self.file_sha256,
            "revoked_count": len(self.entries),
            "revoked_keys": [entry.to_dict() for entry in self.entries],
            "matched_key_ids": [],
        }
        if self.issued_at is not None:
            report["issued_at"] = self.issued_at
            report["next_update"] = self.next_update
        if self.signature is not None:
            report["signature"] = {
                "algorithm": self.signature.algorithm,
                "key_id": self.signature.key_id,
                "verified": bool(self.signature_verified),
            }
        return report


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


def _canonical_revocation_bytes(document: dict[str, Any]) -> bytes:
    core = {key: value for key, value in document.items() if key != "signature"}
    return json.dumps(
        core, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _parse_revocation_signature(raw: object) -> KeyRevocationSignature:
    if not isinstance(raw, dict):
        raise KeyRevocationError("吊销列表 signature 必须是对象")
    allowed = {"algorithm", "key_id", "value"}
    unknown = sorted(set(raw) - allowed)
    missing = sorted(allowed - set(raw))
    if unknown:
        raise KeyRevocationError(
            "吊销列表 signature 含未知字段：" + ", ".join(unknown)
        )
    if missing:
        raise KeyRevocationError(
            "吊销列表 signature 缺少字段：" + ", ".join(missing)
        )
    algorithm = raw.get("algorithm")
    if algorithm not in _REVOCATION_SIGNATURE_ALGORITHMS:
        raise KeyRevocationError(
            "吊销列表 signature.algorithm 非法："
            f"{algorithm!r}（期望 hmac-sha256 或 ed25519）"
        )
    key_id = raw.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
        raise KeyRevocationError(
            "吊销列表 signature.key_id 必须是 16 位小写十六进制字符串"
        )
    value = raw.get("value")
    signature_re = (
        _ED25519_SIGNATURE_RE if algorithm == "ed25519" else _HMAC_SIGNATURE_RE
    )
    if not isinstance(value, str) or not signature_re.match(value):
        bits = "128" if algorithm == "ed25519" else "64"
        raise KeyRevocationError(
            f"吊销列表 signature.value 必须是 {bits} 位小写十六进制字符串"
        )
    return KeyRevocationSignature(algorithm=algorithm, key_id=key_id, value=value)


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
    allowed_keys = {
        "schema_version",
        "revoked_keys",
        "issued_at",
        "next_update",
        "signature",
    }
    required_keys = {"schema_version", "revoked_keys"}
    unknown = sorted(set(doc) - allowed_keys)
    missing = sorted(required_keys - set(doc))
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

    issued_at: str | None = None
    next_update: str | None = None
    has_issued = "issued_at" in doc
    has_next = "next_update" in doc
    if has_issued != has_next:
        raise KeyRevocationError(
            "吊销列表 issued_at 与 next_update 必须同时出现"
        )
    if has_issued:
        issued_dt = _parse_utc_timestamp(doc.get("issued_at"), "issued_at")
        next_dt = _parse_utc_timestamp(doc.get("next_update"), "next_update")
        if next_dt <= issued_dt:
            raise KeyRevocationError("吊销列表 next_update 必须晚于 issued_at")
        issued_at = _format_utc_timestamp(issued_dt)
        next_update = _format_utc_timestamp(next_dt)

    signature: KeyRevocationSignature | None = None
    signed_payload: bytes | None = None
    if "signature" in doc:
        if issued_at is None or next_update is None:
            raise KeyRevocationError(
                "吊销列表带 signature 时必须同时包含 issued_at 与 next_update"
            )
        signature = _parse_revocation_signature(doc.get("signature"))
        signed_payload = _canonical_revocation_bytes(doc)

    policy = KeyRevocationList(
        entries=tuple(entries),
        source=source,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        issued_at=issued_at,
        next_update=next_update,
        signature=signature,
        signed_payload=signed_payload,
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


def _signing_key_algorithm(signing_key: bytes | str | Any) -> tuple[Any, str]:
    from .keys import KeyMaterialError, key_material_algorithm

    key = unwrap_key_material(signing_key)
    if isinstance(key, bytearray):
        key = bytes(key)
    if not isinstance(key, (bytes, str)):
        raise KeyRevocationError("吊销列表签名密钥必须是字符串或字节")
    if not key:
        raise KeyRevocationError("吊销列表签名密钥不能为空")
    try:
        algorithm = key_material_algorithm(key)
    except KeyMaterialError as exc:
        raise KeyRevocationError(f"吊销列表签名密钥无效：{exc}") from exc
    if algorithm not in _REVOCATION_SIGNATURE_ALGORITHMS:
        raise KeyRevocationError(
            f"吊销列表签名密钥算法不受支持：{algorithm!r}"
        )
    return key, algorithm


def _sign_revocation_payload(
    payload: bytes, signing_key: bytes | str
) -> KeyRevocationSignature:
    from .keys import KeyMaterialError, sign_ed25519_bytes

    key, algorithm = _signing_key_algorithm(signing_key)
    if algorithm == "ed25519":
        try:
            key_id, signature_hex = sign_ed25519_bytes(key, payload)
        except KeyMaterialError as exc:
            raise KeyRevocationError(f"吊销列表 Ed25519 签名密钥无效：{exc}") from exc
        return KeyRevocationSignature(
            algorithm="ed25519", key_id=key_id, value=signature_hex
        )
    raw = key.encode("utf-8") if isinstance(key, str) else key
    key_id = hashlib.sha256(raw).hexdigest()[:16]
    value = hmac.new(raw, payload, hashlib.sha256).hexdigest()
    return KeyRevocationSignature(
        algorithm="hmac-sha256", key_id=key_id, value=value
    )


def verify_key_revocation_signature(
    policy: KeyRevocationList, signing_key: bytes | str
) -> tuple[bool, str | None]:
    """Verify the embedded signature on *policy* against *signing_key*."""
    if policy.signature is None:
        return False, "吊销列表未签名"
    if policy.issued_at is None or policy.next_update is None:
        return False, "吊销列表缺少有效期字段，无法验证签名"
    try:
        key, algorithm = _signing_key_algorithm(signing_key)
    except KeyRevocationError as exc:
        return False, str(exc)
    signature = policy.signature
    if algorithm != signature.algorithm:
        return False, (
            "吊销列表签名算法不匹配："
            f"列表为 {signature.algorithm}，提供的密钥为 {algorithm}"
        )
    payload = policy.signed_payload
    if payload is None:
        document: dict[str, Any] = {
            "schema_version": KEY_REVOCATION_SCHEMA,
            "revoked_keys": [entry.to_dict() for entry in policy.entries],
            "issued_at": policy.issued_at,
            "next_update": policy.next_update,
        }
        payload = _canonical_revocation_bytes(document)
    if algorithm == "ed25519":
        from .keys import verify_ed25519_bytes

        ok, error = verify_ed25519_bytes(
            key, signature.key_id, signature.value, payload
        )
        return (True, None) if ok else (False, error or "Ed25519 签名校验失败")
    raw = key.encode("utf-8") if isinstance(key, str) else key
    expected_key_id = hashlib.sha256(raw).hexdigest()[:16]
    if expected_key_id != signature.key_id:
        return False, "吊销列表签名 key_id 与提供的密钥不匹配"
    expected = hmac.new(raw, payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.value):
        return False, "吊销列表签名校验失败（内容可能被篡改或密钥不匹配）"
    return True, None


def validate_key_revocation_policy(
    policy: KeyRevocationList,
    *,
    signing_key: bytes | str | None = None,
    now: datetime | None = None,
) -> KeyRevocationList:
    """Enforce signature and freshness checks on a loaded revocation policy.

    Unsigned lists pass unchanged when no verification key is supplied.  If a
    verification key is supplied, the list must be signed and verify against
    it; signed lists always reject when no verification key is supplied.
    Lists carrying ``issued_at`` / ``next_update`` are rejected before
    ``issued_at`` and at/after ``next_update``.
    """
    if not isinstance(policy, KeyRevocationList):
        raise KeyRevocationError("吊销列表策略必须是 KeyRevocationList")
    result = policy
    if policy.signature is not None:
        if signing_key is None:
            raise KeyRevocationError(
                "吊销列表已签名，必须通过 --revocation-signing-key-env 提供验证密钥"
            )
        ok, error = verify_key_revocation_signature(policy, signing_key)
        if not ok:
            raise KeyRevocationError(f"吊销列表签名校验失败：{error}")
        result = replace(policy, signature_verified=True)
    elif signing_key is not None:
        raise KeyRevocationError(
            "提供了吊销列表签名验证密钥，但吊销列表未签名"
        )
    if result.issued_at is not None and result.next_update is not None:
        issued_dt = _parse_utc_timestamp(result.issued_at, "issued_at")
        next_dt = _parse_utc_timestamp(result.next_update, "next_update")
        if now is None:
            current = datetime.now(timezone.utc).replace(microsecond=0)
        elif now.tzinfo is None:
            current = now.replace(tzinfo=timezone.utc).replace(microsecond=0)
        else:
            current = now.astimezone(timezone.utc).replace(microsecond=0)
        current_text = _format_utc_timestamp(current)
        if current < issued_dt:
            raise KeyRevocationError(
                f"吊销列表尚未生效（issued_at={result.issued_at}，当前时间={current_text}）"
            )
        if current >= next_dt:
            raise KeyRevocationError(
                f"吊销列表已过期（next_update={result.next_update}，当前时间={current_text}）"
            )
    return result


def load_verified_key_revocation_file(
    path: str | Path,
    *,
    signing_key: bytes | str | None = None,
    now: datetime | None = None,
) -> KeyRevocationList:
    """Load a revocation list and enforce signature/freshness checks."""
    policy = load_key_revocation_file(path)
    return validate_key_revocation_policy(policy, signing_key=signing_key, now=now)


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
    signing_key: bytes | str | None = None,
    issued_at: str | datetime | None = None,
    valid_days: int | None = None,
) -> dict[str, Any]:
    """Create or extend a revocation list atomically and return a summary.

    Without ``replace`` an existing valid list is loaded and new key ids are
    appended; revoking an already-present key id is idempotent and reported in
    ``existing_key_ids``.  With ``replace=True`` the output is rebuilt from the
    supplied key ids only.

    Supplying ``signing_key`` signs the document and requires an explicit
    ``issued_at`` / ``next_update`` window (default: now + 30 days).  Updating
    an existing signed list requires the same signing key; replacing a signed
    list with a different key requires ``replace=True``.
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

    issued_text: str | None = None
    next_text: str | None = None
    if signing_key is None:
        if issued_at is not None or valid_days is not None:
            raise KeyRevocationError(
                "--issued-at 或 --valid-days 需要同时通过 --signing-key-env 提供签名密钥"
            )
    else:
        if issued_at is None:
            issued_dt = datetime.now(timezone.utc).replace(microsecond=0)
        elif isinstance(issued_at, datetime):
            issued_dt = _coerce_utc_datetime(issued_at)
        else:
            issued_dt = _parse_utc_timestamp(issued_at, "--issued-at")
        days = DEFAULT_REVOCATION_VALID_DAYS if valid_days is None else valid_days
        if isinstance(days, bool) or not isinstance(days, int) or not (
            1 <= days <= MAX_REVOCATION_VALID_DAYS
        ):
            raise KeyRevocationError(
                f"--valid-days 必须在 1..{MAX_REVOCATION_VALID_DAYS} 之间：{valid_days!r}"
            )
        next_dt = issued_dt + timedelta(days=days)
        issued_text = _format_utc_timestamp(issued_dt)
        next_text = _format_utc_timestamp(next_dt)

    target = Path(output_path).expanduser()
    if target.exists() and not target.is_file():
        raise KeyRevocationError(f"吊销列表输出路径不是普通文件：{target}")
    entries: list[KeyRevocationEntry] = []
    existing_ids: list[str] = []
    added_ids: list[str] = []
    existing_policy: KeyRevocationList | None = None
    if target.exists():
        try:
            raw_existing = target.read_bytes()
        except OSError as exc:
            raise KeyRevocationError(f"无法读取已有吊销列表 {target}：{exc}") from exc
        try:
            existing_policy, _ = _parse_revocation_document(
                raw_existing, source=str(target.resolve())
            )
        except KeyRevocationError:
            if not replace:
                raise
            existing_policy = None
    if existing_policy is not None and existing_policy.signature is not None:
        if signing_key is None:
            raise KeyRevocationError(
                "已有吊销列表带签名，更新时必须通过 --signing-key-env 提供签名密钥"
            )
        if not replace:
            ok, error = verify_key_revocation_signature(existing_policy, signing_key)
            if not ok:
                raise KeyRevocationError(f"已有吊销列表签名校验失败：{error}")
    if existing_policy is not None and not replace:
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

    document: dict[str, Any] = {
        "schema_version": KEY_REVOCATION_SCHEMA,
        "revoked_keys": [entry.to_dict() for entry in entries],
    }
    if issued_text is not None and next_text is not None:
        document["issued_at"] = issued_text
        document["next_update"] = next_text
    if signing_key is not None:
        payload = _canonical_revocation_bytes(document)
        signature = _sign_revocation_payload(payload, signing_key)
        document["signature"] = signature.to_dict()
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
    summary: dict[str, Any] = {
        "ok": True,
        "schema_version": KEY_REVOCATION_SCHEMA,
        "revocation_file": str(target.resolve()),
        "file_sha256": written_policy.file_sha256,
        "revoked_count": len(written_policy.entries),
        "added_key_ids": added_ids,
        "existing_key_ids": existing_ids,
        "revoked_keys": [entry.to_dict() for entry in written_policy.entries],
    }
    if written_policy.issued_at is not None:
        summary["issued_at"] = written_policy.issued_at
        summary["next_update"] = written_policy.next_update
    if written_policy.signature is not None:
        summary["signature_algorithm"] = written_policy.signature.algorithm
        summary["signature_key_id"] = written_policy.signature.key_id
        summary["signature_verified"] = True
    return summary
