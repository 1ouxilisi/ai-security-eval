"""Ed25519 signing keys, pure-Python signatures and key file handling.

The evaluator historically signed manifests with a shared HMAC-SHA256 secret.
This module adds an asymmetric Ed25519 option without adding third-party
dependencies: a private key signs offline, and a public key can verify without
being able to forge new signatures.  Key material can be supplied directly via
``ed25519-private:<base64>`` / ``ed25519-public:<base64>`` or through JSON key
files referenced as ``@/path/to/key.json``.  Verification accepts a comma
separated list of public keys so old and new keys can coexist during rotation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .key_policy import (
    format_revoked_key_error,
    revoked_entry_for_key,
    unwrap_key_material,
)

ED25519_KEY_SCHEMA = "aisec-ed25519-key/1"
ED25519_SIGNING_ALGORITHM = "ed25519"
ED25519_PRIVATE_PREFIX = "ed25519-private:"
ED25519_PUBLIC_PREFIX = "ed25519-public:"
ED25519_PRIVATE_KEY_FILENAME = "ed25519-private.json"
ED25519_PUBLIC_KEY_FILENAME = "ed25519-public.json"

_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
_PRIVATE_DOC_KEYS = {
    "schema_version",
    "algorithm",
    "key_id",
    "private_key",
    "public_key",
}
_PUBLIC_DOC_KEYS = {
    "schema_version",
    "algorithm",
    "key_id",
    "public_key",
}


class KeyMaterialError(ValueError):
    """Raised when asymmetric key material cannot be parsed or used."""


# --- RFC 8032 Ed25519 (pure Python) --------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(
    left: tuple[int, int, int, int], right: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (
        (e * f) % _P,
        (g * h) % _P,
        (f * g) % _P,
        (e * h) % _P,
    )


def _point_mul(
    scalar: int, point: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _point_equal(
    left: tuple[int, int, int, int], right: tuple[int, int, int, int]
) -> bool:
    x1, y1, z1, _ = left
    x2, y2, z2, _ = right
    return ((x1 * z2 - x2 * z1) % _P == 0) and (
        (y1 * z2 - y2 * z1) % _P == 0
    )


def _point_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, _P - 2, _P)
    x = (x * z_inv) % _P
    y = (y * z_inv) % _P
    encoded = int.from_bytes(y.to_bytes(32, "little"), "little")
    encoded |= (x & 1) << 255
    return encoded.to_bytes(32, "little")


def _point_decompress(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _xrecover(y)
    if (x & 1) != (encoded[31] >> 7):
        x = _P - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    point = (x, y, 1, (x * y) % _P)
    if _point_compress(point) != encoded:
        return None
    return point


def ed25519_public_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte public key for a 32-byte Ed25519 seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise KeyMaterialError("Ed25519 私钥种子必须是 32 字节")
    digest = hashlib.sha512(bytes(seed)).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _point_compress(_point_mul(scalar, _B))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Return a 64-byte RFC 8032 Ed25519 signature for *message*."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise KeyMaterialError("Ed25519 私钥种子必须是 32 字节")
    seed = bytes(seed)
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public = ed25519_public_from_seed(seed)
    r = int.from_bytes(
        hashlib.sha512(digest[32:] + message).digest(), "little"
    ) % _L
    encoded_r = _point_compress(_point_mul(r, _B))
    k = int.from_bytes(
        hashlib.sha512(encoded_r + public + message).digest(), "little"
    ) % _L
    s = (r + k * scalar) % _L
    return encoded_r + s.to_bytes(32, "little")


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if (
        not isinstance(public, (bytes, bytearray))
        or len(public) != 32
        or not isinstance(signature, (bytes, bytearray))
        or len(signature) != 64
    ):
        return False
    public = bytes(public)
    signature = bytes(signature)
    point_a = _point_decompress(public)
    point_r = _point_decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    if _point_equal(_point_mul(8, point_a), _IDENTITY):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(
        hashlib.sha512(signature[:32] + public + message).digest(), "little"
    ) % _L
    left = _point_mul(s, _B)
    right = _point_add(point_r, _point_mul(k, point_a))
    return _point_equal(left, right)


def ed25519_key_id(public: bytes) -> str:
    """Stable 16-hex key identifier derived from a 32-byte public key."""
    if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
        raise KeyMaterialError("Ed25519 公钥必须是 32 字节")
    return hashlib.sha256(bytes(public)).hexdigest()[:16]


# --- Key material parsing ------------------------------------------------


@dataclass(frozen=True)
class Ed25519KeySpec:
    """One parsed Ed25519 private or public key."""

    kind: str  # "private" or "public"
    key_id: str
    public_key: bytes
    seed: bytes | None = None


def key_material_algorithm(key: bytes | str) -> str:
    """Return ``ed25519`` for key specs/paths, otherwise ``hmac-sha256``."""
    raw_key = unwrap_key_material(key)
    raw = raw_key if isinstance(raw_key, bytes) else str(raw_key).encode("utf-8")
    if raw.startswith(
        (
            ED25519_PRIVATE_PREFIX.encode("ascii"),
            ED25519_PUBLIC_PREFIX.encode("ascii"),
            b"@",
        )
    ):
        return ED25519_SIGNING_ALGORITHM
    return "hmac-sha256"


def _decode_b64(value: object, label: str, expected_len: int) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise KeyMaterialError(f"{label} 必须是非空 base64 字符串")
    try:
        raw = base64.b64decode(value.strip().encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise KeyMaterialError(f"{label} 不是合法 base64：{exc}") from exc
    if len(raw) != expected_len:
        raise KeyMaterialError(
            f"{label} 解码后必须是 {expected_len} 字节（实际 {len(raw)} 字节）"
        )
    return raw


def _key_spec_from_public(
    public: bytes, *, source: str, seed: bytes | None = None
) -> Ed25519KeySpec:
    try:
        key_id = ed25519_key_id(public)
    except KeyMaterialError as exc:
        raise KeyMaterialError(f"{source}：{exc}") from exc
    return Ed25519KeySpec(
        kind="private" if seed is not None else "public",
        key_id=key_id,
        public_key=public,
        seed=seed,
    )


def _load_key_file(path_text: str) -> Ed25519KeySpec:
    path = Path(path_text).expanduser()
    if not path.is_file():
        raise KeyMaterialError(f"Ed25519 密钥文件不存在或不是普通文件：{path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise KeyMaterialError(f"无法读取 Ed25519 密钥文件 {path}：{exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise KeyMaterialError(f"Ed25519 密钥文件不是有效 JSON：{path}") from exc
    if not isinstance(doc, dict):
        raise KeyMaterialError(f"Ed25519 密钥文件顶层必须是 JSON 对象：{path}")
    if doc.get("schema_version") != ED25519_KEY_SCHEMA:
        raise KeyMaterialError(
            f"Ed25519 密钥文件 schema_version 非法：{doc.get('schema_version')!r}"
        )
    if doc.get("algorithm") != ED25519_SIGNING_ALGORITHM:
        raise KeyMaterialError(
            f"Ed25519 密钥文件 algorithm 非法：{doc.get('algorithm')!r}"
        )
    declared_key_id = doc.get("key_id")
    if not isinstance(declared_key_id, str) or not _KEY_ID_RE.match(declared_key_id):
        raise KeyMaterialError("Ed25519 密钥文件 key_id 必须是 16 位小写十六进制字符串")
    if "private_key" in doc:
        if set(doc) != _PRIVATE_DOC_KEYS:
            raise KeyMaterialError("Ed25519 私钥文件字段集合非法")
        seed = _decode_b64(doc.get("private_key"), "private_key", 32)
        public = ed25519_public_from_seed(seed)
        declared_public = _decode_b64(doc.get("public_key"), "public_key", 32)
        if declared_public != public:
            raise KeyMaterialError("Ed25519 私钥文件中的 public_key 与 private_key 不匹配")
        actual_key_id = ed25519_key_id(public)
        if declared_key_id != actual_key_id:
            raise KeyMaterialError(
                "Ed25519 私钥文件 key_id 与公钥不匹配"
                f"（声明 {declared_key_id}，实际 {actual_key_id}）"
            )
        return _key_spec_from_public(public, source=str(path), seed=seed)
    if set(doc) != _PUBLIC_DOC_KEYS:
        raise KeyMaterialError("Ed25519 公钥文件字段集合非法")
    public = _decode_b64(doc.get("public_key"), "public_key", 32)
    actual_key_id = ed25519_key_id(public)
    if declared_key_id != actual_key_id:
        raise KeyMaterialError(
            "Ed25519 公钥文件 key_id 与公钥不匹配"
            f"（声明 {declared_key_id}，实际 {actual_key_id}）"
        )
    return _key_spec_from_public(public, source=str(path))


def _load_key_spec_token(token: str) -> Ed25519KeySpec:
    token = token.strip()
    if not token:
        raise KeyMaterialError("Ed25519 密钥引用不能为空")
    if token.startswith("@"):
        path_text = token[1:].strip()
        if not path_text:
            raise KeyMaterialError("Ed25519 密钥文件引用缺少路径")
        return _load_key_file(path_text)
    if token.startswith(ED25519_PRIVATE_PREFIX):
        payload = token[len(ED25519_PRIVATE_PREFIX) :].strip()
        seed = _decode_b64(payload, "Ed25519 私钥种子", 32)
        public = ed25519_public_from_seed(seed)
        return _key_spec_from_public(public, source="ed25519-private", seed=seed)
    if token.startswith(ED25519_PUBLIC_PREFIX):
        payload = token[len(ED25519_PUBLIC_PREFIX) :].strip()
        public = _decode_b64(payload, "Ed25519 公钥", 32)
        return _key_spec_from_public(public, source="ed25519-public")
    raise KeyMaterialError(
        "Ed25519 密钥必须是 @密钥文件路径、ed25519-private:<base64> 或 "
        "ed25519-public:<base64>"
    )


def _split_key_specs(key: bytes | str) -> list[str]:
    key = unwrap_key_material(key)
    if isinstance(key, bytes):
        try:
            text = key.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise KeyMaterialError("Ed25519 密钥必须是 UTF-8 文本或 @密钥文件路径") from exc
    else:
        text = str(key)
    text = text.strip()
    if not text:
        raise KeyMaterialError("签名密钥不能为空")
    if text.startswith("@"):
        whole_path = Path(text[1:].strip()).expanduser()
        if whole_path.is_file():
            return [text]
    return [part.strip() for part in text.split(",") if part.strip()]


def parse_ed25519_signing_key(key: bytes | str) -> Ed25519KeySpec:
    """Parse exactly one private key usable for signing."""
    tokens = _split_key_specs(key)
    if len(tokens) != 1:
        raise KeyMaterialError("Ed25519 签名只接受一个私钥（不能提供多个密钥）")
    spec = _load_key_spec_token(tokens[0])
    if spec.kind != "private" or spec.seed is None:
        raise KeyMaterialError("Ed25519 签名需要私钥（公钥只能用于验签）")
    revoked = revoked_entry_for_key(key, spec.key_id)
    if revoked is not None:
        raise KeyMaterialError(format_revoked_key_error("Ed25519 签名密钥", revoked))
    return spec


def parse_ed25519_verification_keys(key: bytes | str) -> list[Ed25519KeySpec]:
    """Parse one or more public/private keys usable for verification."""
    tokens = _split_key_specs(key)
    if not tokens:
        raise KeyMaterialError("签名密钥不能为空")
    return [_load_key_spec_token(token) for token in tokens]


def sign_ed25519_bytes(key: bytes | str, message: bytes) -> tuple[str, str]:
    """Return ``(key_id, signature_hex)`` for *message* using a private key."""
    spec = parse_ed25519_signing_key(key)
    assert spec.seed is not None
    return spec.key_id, ed25519_sign(spec.seed, message).hex()


def verify_ed25519_bytes(
    key: bytes | str,
    key_id: str,
    signature_hex: str,
    message: bytes,
) -> tuple[bool, str | None]:
    """Verify an Ed25519 hex signature against one or more candidate keys."""
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id.lower()):
        return False, "Ed25519 签名 key_id 必须是 16 位十六进制字符串"
    if not isinstance(signature_hex, str) or not _SIGNATURE_RE.match(signature_hex.lower()):
        return False, "Ed25519 签名字段格式无效（需要 128 位十六进制）"
    normalized_key_id = key_id.lower()
    revoked = revoked_entry_for_key(key, normalized_key_id)
    if revoked is not None:
        return False, format_revoked_key_error("Ed25519 签名", revoked)
    key = unwrap_key_material(key)
    try:
        specs = parse_ed25519_verification_keys(key)
    except KeyMaterialError as exc:
        return False, f"Ed25519 验证密钥无效：{exc}"
    candidates = [spec for spec in specs if spec.key_id == normalized_key_id]
    if not candidates:
        provided = ", ".join(sorted({spec.key_id for spec in specs}))
        return False, (
            "Ed25519 签名校验失败：签名 key_id 与提供的公钥不匹配"
            f"（签名 {normalized_key_id}，提供 {provided or '无'}）"
        )
    try:
        signature = bytes.fromhex(signature_hex.lower())
    except ValueError:
        return False, "Ed25519 签名字段格式无效（需要 128 位十六进制）"
    for spec in candidates:
        if ed25519_verify(spec.public_key, message, signature):
            return True, None
    return False, "签名校验失败（内容可能被篡改或密钥不匹配）"


# --- Key generation and files -------------------------------------------


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.chmod(tmp_name, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def make_private_key_document(seed: bytes) -> dict[str, str]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise KeyMaterialError("Ed25519 私钥种子必须是 32 字节")
    seed = bytes(seed)
    public = ed25519_public_from_seed(seed)
    return {
        "schema_version": ED25519_KEY_SCHEMA,
        "algorithm": ED25519_SIGNING_ALGORITHM,
        "key_id": ed25519_key_id(public),
        "private_key": base64.b64encode(seed).decode("ascii"),
        "public_key": base64.b64encode(public).decode("ascii"),
    }


def make_public_key_document(public: bytes) -> dict[str, str]:
    if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
        raise KeyMaterialError("Ed25519 公钥必须是 32 字节")
    public = bytes(public)
    return {
        "schema_version": ED25519_KEY_SCHEMA,
        "algorithm": ED25519_SIGNING_ALGORITHM,
        "key_id": ed25519_key_id(public),
        "public_key": base64.b64encode(public).decode("ascii"),
    }


def validate_signing_key_material(key: bytes | str) -> None:
    """Validate an Ed25519 signing reference before any long-running work.

    Raw values are HMAC secrets and always accepted here; Ed25519 references
    must resolve to exactly one valid private key (public keys and malformed
    files raise :class:`KeyMaterialError`).
    """
    raw_key = unwrap_key_material(key)
    if key_material_algorithm(key) != ED25519_SIGNING_ALGORITHM:
        raw_bytes = (
            raw_key if isinstance(raw_key, bytes) else str(raw_key).encode("utf-8")
        )
        key_id = hashlib.sha256(raw_bytes).hexdigest()[:16]
        revoked = revoked_entry_for_key(key, key_id)
        if revoked is not None:
            raise KeyMaterialError(format_revoked_key_error("签名密钥", revoked))
        return
    parse_ed25519_signing_key(key)


def write_ed25519_keypair(
    out_dir: Path | str, *, force: bool = False
) -> dict[str, str]:
    """Generate and atomically write an Ed25519 private/public key pair."""
    directory = Path(out_dir)
    if directory.exists() and not directory.is_dir():
        raise KeyMaterialError(f"输出路径不是目录：{directory}")
    private_path = directory / ED25519_PRIVATE_KEY_FILENAME
    public_path = directory / ED25519_PUBLIC_KEY_FILENAME
    existing = [
        str(path)
        for path in (private_path, public_path)
        if path.exists() or path.is_symlink()
    ]
    if existing and not force:
        raise KeyMaterialError(
            "密钥文件已存在（如确认覆盖请加 --force）：" + ", ".join(existing)
        )
    seed = os.urandom(32)
    public = ed25519_public_from_seed(seed)
    private_doc = make_private_key_document(seed)
    public_doc = make_public_key_document(public)
    private_raw = (
        json.dumps(private_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    public_raw = (
        json.dumps(public_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    try:
        directory.mkdir(parents=True, exist_ok=True)
        _atomic_write(private_path, private_raw, 0o600)
        _atomic_write(public_path, public_raw, 0o644)
    except OSError as exc:
        raise KeyMaterialError(f"写入 Ed25519 密钥文件失败：{exc}") from exc
    return {
        "ok": True,
        "schema_version": ED25519_KEY_SCHEMA,
        "algorithm": ED25519_SIGNING_ALGORITHM,
        "key_id": private_doc["key_id"],
        "private_key_file": str(private_path.resolve()),
        "public_key_file": str(public_path.resolve()),
    }
