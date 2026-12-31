"""CI manifest verification, artifact integrity checks and optional signing.

Signatures default to HMAC-SHA256 for backwards compatibility.  Ed25519 is
also supported: private-key material (``@private.json`` or
``ed25519-private:...``) creates deterministic asymmetric signatures and public
keys (``@public.json`` or ``ed25519-public:...``) verify them without holding
a signing secret.  A comma separated public-key list enables rotation.

The verifier is intentionally standalone (stdlib only) so it can be used by
CI jobs and by downstream consumers that only have the downloaded manifest and
artifact bundle.  It never trusts paths blindly: relative paths are confined to
the manifest directory and legacy absolute paths may be relocated via an
explicit ``artifact_root``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from .keys import (
    ED25519_SIGNING_ALGORITHM,
    KeyMaterialError,
    key_material_algorithm,
    sign_ed25519_bytes,
    verify_ed25519_bytes,
)
from .key_policy import (
    format_revoked_key_error,
    key_revocation_policy,
    mark_revoked_match,
    revoked_entry_for_key,
    unwrap_key_material,
)
from .lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    LineagePinError,
    check_manifest_lineage,
    lineage_report,
    new_lineage_context,
    normalize_expected_lineage_pins,
)

MANIFEST_SCHEMA_VERSION = "1.0"
MANIFEST_STATUSES = ("running", "passed", "failed", "interrupted")
MANIFEST_FORMATS = ("json", "md", "html", "junit", "sarif")
SIGNING_ALGORITHM = "hmac-sha256"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ED25519_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
_MANIFEST_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


class ManifestSigningError(ValueError):
    """Raised when a manifest cannot be signed (for example an empty key)."""


class ManifestPinError(ValueError):
    """Raised when an externally pinned manifest identity value is invalid."""


def normalize_expected_manifest_sha256(value: str) -> str:
    """Validate and normalize an expected manifest file SHA-256 digest."""
    if not isinstance(value, str):
        raise ManifestPinError("expected_manifest_sha256 必须是字符串")
    normalized = value.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[7:].strip()
    if not _SHA256_RE.match(normalized):
        raise ManifestPinError("SHA-256 必须是 64 位十六进制字符串")
    return normalized


def normalize_expected_manifest_key_id(value: str) -> str:
    """Validate and normalize an expected manifest signature key_id."""
    if not isinstance(value, str):
        raise ManifestPinError("expected_manifest_key_id 必须是字符串")
    normalized = value.strip().lower()
    if not _MANIFEST_KEY_ID_RE.match(normalized):
        raise ManifestPinError("manifest 签名 key_id 必须是 16 位十六进制字符串")
    return normalized


def manifest_canonical_bytes(manifest: dict[str, Any]) -> bytes:
    """Canonical JSON bytes covered by a manifest signature.

    The top-level ``signature`` field is excluded so a signature can be
    attached to the manifest without changing what was signed.
    """
    core = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: dict[str, Any], key: bytes | str) -> dict[str, str]:
    """Return a signature object for *manifest* (HMAC-SHA256 or Ed25519).

    Raw secrets keep producing ``hmac-sha256`` signatures.  Key material
    starting with ``@`` (JSON key file), ``ed25519-private:`` or
    ``ed25519-public:`` selects Ed25519; signing requires a private key.
    """
    original_key = key
    if key_material_algorithm(key) == ED25519_SIGNING_ALGORITHM:
        try:
            key_id, value = sign_ed25519_bytes(key, manifest_canonical_bytes(manifest))
        except KeyMaterialError as exc:
            raise ManifestSigningError(str(exc)) from exc
        return {
            "algorithm": ED25519_SIGNING_ALGORITHM,
            "key_id": key_id,
            "value": value,
        }
    raw_key = unwrap_key_material(key)
    if isinstance(raw_key, str):
        raw_key = raw_key.encode("utf-8")
    if not raw_key:
        raise ManifestSigningError("签名密钥不能为空")
    value = hmac.new(raw_key, manifest_canonical_bytes(manifest), hashlib.sha256).hexdigest()
    key_id = hashlib.sha256(raw_key).hexdigest()[:16]
    revoked = revoked_entry_for_key(original_key, key_id)
    if revoked is not None:
        raise ManifestSigningError(
            format_revoked_key_error("manifest 签名密钥", revoked)
        )
    return {"algorithm": SIGNING_ALGORITHM, "key_id": key_id, "value": value}


def verify_manifest_signature(
    manifest: dict[str, Any], key: bytes | str
) -> tuple[bool, str | None]:
    """Verify an embedded manifest signature; return (ok, error_message)."""
    sig = manifest.get("signature")
    if not isinstance(sig, dict):
        return False, "manifest 缺少签名字段"
    algorithm = sig.get("algorithm")
    if algorithm == ED25519_SIGNING_ALGORITHM:
        key_id = sig.get("key_id")
        if not isinstance(key_id, str) or not _MANIFEST_KEY_ID_RE.match(key_id):
            return False, "manifest 签名字段格式无效"
        value = sig.get("value")
        if not isinstance(value, str) or not _ED25519_SIGNATURE_RE.match(value):
            return False, "manifest 签名字段格式无效"
        return verify_ed25519_bytes(
            key, key_id, value, manifest_canonical_bytes(manifest)
        )
    if algorithm != SIGNING_ALGORITHM:
        return False, f"不支持的 manifest 签名算法：{algorithm!r}"
    value = sig.get("value")
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        return False, "manifest 签名字段格式无效"
    revoked = revoked_entry_for_key(key, sig.get("key_id"))
    if revoked is not None:
        return False, format_revoked_key_error("manifest 签名", revoked)
    raw_key = unwrap_key_material(key)
    if isinstance(raw_key, str):
        raw_key = raw_key.encode("utf-8")
    if not raw_key:
        return False, "签名密钥不能为空"
    expected = hmac.new(raw_key, manifest_canonical_bytes(manifest), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(value, expected):
        return False, "manifest 签名校验失败（manifest 可能被篡改或密钥不匹配）"
    return True, None


def _basename(value: str) -> str:
    """Basename for both POSIX and Windows style paths (cross-platform)."""
    return value.replace("\\", "/").rsplit("/", 1)[-1]


def _record_name(record: Any) -> str:
    if not isinstance(record, dict):
        return ""
    rel = record.get("relative_path")
    if isinstance(rel, str) and rel:
        return _basename(rel)
    path = record.get("path")
    if isinstance(path, str) and path:
        return _basename(path)
    return ""


def _expected_names(scan_id: str, formats: list[str]) -> set[str]:
    names: set[str] = set()
    for fmt in formats:
        if fmt == "json":
            names.add(f"scan-{scan_id}.json")
        elif fmt == "md":
            names.add(f"scan-{scan_id}.md")
        elif fmt == "html":
            names.add(f"scan-{scan_id}.html")
        elif fmt == "junit":
            names.add(f"scan-{scan_id}-junit.xml")
        elif fmt == "sarif":
            names.add(f"scan-{scan_id}.sarif")
    return names


def _validate_relative_path(rel: str, manifest_dir: Path) -> tuple[Path | None, str | None]:
    """Validate and confine a manifest-relative artifact path."""
    if "\\" in rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return None, f"relative_path 非法或越出 manifest 目录（必须为安全的相对路径）：{rel!r}"
    pure = PurePosixPath(rel)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts) or not pure.parts:
        return None, f"relative_path 越出 manifest 目录或包含非法路径段：{rel!r}"
    root = manifest_dir.resolve()
    candidate = (manifest_dir / pure).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None, f"relative_path 越出 manifest 目录：{rel!r}"
    return candidate, None


def _resolve_legacy(record_path: str, manifest_dir: Path, artifact_root: Path | None) -> tuple[Path, Path | None]:
    """Resolve a legacy path record (no relative_path).

    Returns (selected_path, existing_fallback_or_none).  Selection prefers an
    existing file but always returns a deterministic candidate for reporting.
    """
    if artifact_root is not None:
        base = _basename(record_path)
        candidate = artifact_root / base
        return candidate, candidate if candidate.is_file() else None
    p = Path(record_path)
    candidates: list[Path] = [p] if p.is_absolute() else [manifest_dir / p, p]
    for candidate in candidates:
        if candidate.is_file():
            return candidate, candidate
    # 0.19 manifests moved alongside their artifacts: try the basename in the
    # manifest directory as a last resort.
    fallback = manifest_dir / _basename(record_path)
    if fallback.is_file():
        return fallback, fallback
    return candidates[0], None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_retest_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_retest_key_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and all(isinstance(item, str) and item for item in value)
        and len(set(value)) == len(value)
    )


def _validate_retest_manifest(manifest: dict[str, Any], manifest_errors: list[str]) -> None:
    """Validate optional selective-retest metadata carried by a CI manifest."""
    has_retest = "retest" in manifest
    has_from = "retest_from" in manifest
    has_from_manifest = "retest_from_manifest" in manifest
    has_retest_manifest = "retest_manifest" in manifest
    if not (has_retest or has_from or has_from_manifest or has_retest_manifest):
        return
    if has_from and has_from_manifest:
        manifest_errors.append(
            "manifest.retest_from 与 manifest.retest_from_manifest 不能同时设置"
        )
    from_value = manifest.get("retest_from")
    if has_from and (not isinstance(from_value, str) or not from_value.strip()):
        manifest_errors.append("manifest.retest_from 必须是非空字符串")
    from_manifest_value = manifest.get("retest_from_manifest")
    if has_from_manifest and (
        not isinstance(from_manifest_value, str) or not from_manifest_value.strip()
    ):
        manifest_errors.append("manifest.retest_from_manifest 必须是非空字符串")
    if has_retest_manifest and not has_from_manifest:
        manifest_errors.append(
            "manifest 提供了 retest_manifest 但缺少 retest_from_manifest 字段"
        )
    if has_from_manifest and not has_retest_manifest:
        manifest_errors.append(
            "manifest 提供了 retest_from_manifest 但缺少 retest_manifest 字段"
        )
    if has_retest_manifest:
        _validate_retest_source_manifest(manifest, manifest_errors)
    if not has_retest:
        if has_from:
            manifest_errors.append("manifest 提供了 retest_from 但缺少 retest 字段")
        elif has_from_manifest:
            manifest_errors.append("manifest 提供了 retest_from_manifest 但缺少 retest 字段")
        elif has_retest_manifest:
            manifest_errors.append("manifest 提供了 retest_manifest 但缺少 retest 字段")
        return
    rt = manifest.get("retest")
    if rt is None:
        if manifest.get("status") == "passed":
            manifest_errors.append("status=passed 但 manifest.retest 为空")
        return
    if not isinstance(rt, dict):
        manifest_errors.append("manifest.retest 必须是对象或 null")
        return
    if not has_from and not has_from_manifest:
        manifest_errors.append("manifest 提供了 retest 但缺少 retest_from 字段")
    if rt.get("schema_version") != "aisec-retest/1":
        manifest_errors.append("manifest.retest.schema_version 必须为 aisec-retest/1")
    if rt.get("partial") is not True:
        manifest_errors.append("manifest.retest.partial 必须为 true")
    sha = rt.get("baseline_sha256")
    if not isinstance(sha, str) or not _SHA256_RE.match(sha):
        manifest_errors.append("manifest.retest.baseline_sha256 必须是 64 位小写十六进制字符串")

    verdicts = rt.get("verdicts")
    canonical_verdicts = [
        item for item in ("VULNERABLE", "ERROR")
        if isinstance(verdicts, list) and item in verdicts
    ]
    if not (
        isinstance(verdicts, list)
        and verdicts
        and all(isinstance(item, str) for item in verdicts)
        and set(verdicts) <= {"VULNERABLE", "ERROR"}
        and len(verdicts) == len(set(verdicts))
        and verdicts == canonical_verdicts
    ):
        manifest_errors.append(
            "manifest.retest.verdicts 必须是 VULNERABLE/ERROR 的非空规范顺序子集"
        )

    selected_tasks = rt.get("selected_tasks")
    tasks_ok = _is_retest_int(selected_tasks) and selected_tasks >= 1
    if not tasks_ok:
        manifest_errors.append("manifest.retest.selected_tasks 必须是正整数")
    keys = rt.get("selected_keys")
    keys_ok = _is_retest_key_list(keys)
    if not keys_ok:
        manifest_errors.append("manifest.retest.selected_keys 必须是无重复非空字符串列表")
    elif tasks_ok and len(keys) != selected_tasks:
        manifest_errors.append("manifest.retest.selected_keys 数量必须等于 selected_tasks")

    counts: dict[str, int | None] = {}
    for name in ("resolved", "remaining", "remaining_vulnerable", "remaining_error", "skipped"):
        value = rt.get(name)
        if not _is_retest_int(value):
            manifest_errors.append(f"manifest.retest.{name} 必须是非负整数")
            counts[name] = None
        else:
            counts[name] = value
    if all(counts[name] is not None for name in counts):
        if counts["remaining"] != counts["remaining_vulnerable"] + counts["remaining_error"]:
            manifest_errors.append(
                "manifest.retest.remaining 必须等于 remaining_vulnerable + remaining_error"
            )
        if tasks_ok and (
            counts["resolved"] + counts["remaining"] + counts["skipped"] != selected_tasks
        ):
            manifest_errors.append(
                "manifest.retest 的 resolved + remaining + skipped 必须等于 selected_tasks"
            )

    key_lists: dict[str, list[str] | None] = {}
    for name in ("resolved_keys", "remaining_keys", "skipped_keys"):
        value = rt.get(name)
        if not _is_retest_key_list(value):
            manifest_errors.append(f"manifest.retest.{name} 必须是无重复非空字符串列表")
            key_lists[name] = None
        else:
            key_lists[name] = value
    if all(value is not None for value in key_lists.values()):
        for list_name, count_name in (
            ("resolved_keys", "resolved"),
            ("remaining_keys", "remaining"),
            ("skipped_keys", "skipped"),
        ):
            if counts[count_name] is not None and len(key_lists[list_name]) != counts[count_name]:
                manifest_errors.append(
                    f"manifest.retest.{list_name} 数量必须等于 {count_name}"
                )
        if keys_ok:
            combined = (
                key_lists["resolved_keys"]
                + key_lists["remaining_keys"]
                + key_lists["skipped_keys"]
            )
            if (
                len(combined) != len(set(combined))
                or len(combined) != len(keys)
                or set(combined) != set(keys)
            ):
                manifest_errors.append(
                    "manifest.retest 的 resolved/remaining/skipped_keys 必须互不重复且恰好覆盖 selected_keys"
                )

    selected_verdicts = rt.get("selected_verdicts")
    if not (
        isinstance(selected_verdicts, dict)
        and keys_ok
        and set(selected_verdicts.keys()) == set(keys)
        and all(
            isinstance(value, str) and value in {"VULNERABLE", "ERROR"}
            for value in selected_verdicts.values()
        )
    ):
        manifest_errors.append(
            "manifest.retest.selected_verdicts 必须与 selected_keys 一一对应且仅含 VULNERABLE/ERROR"
        )

    merged = manifest.get("merged")
    summary = merged.get("summary") if isinstance(merged, dict) else None
    if isinstance(summary, dict) and all(
        counts[name] is not None
        for name in ("resolved", "remaining_vulnerable", "remaining_error", "skipped")
    ):
        expected_summary = {
            "total": selected_tasks,
            "vulnerable": counts["remaining_vulnerable"],
            "error": counts["remaining_error"],
            "blocked": counts["resolved"],
            "skipped": counts["skipped"],
        }
        for field, expected_value in expected_summary.items():
            if summary.get(field) != expected_value:
                manifest_errors.append(
                    f"manifest.retest 与 merged.summary.{field} 不一致"
                )
    artifacts = manifest.get("artifacts")
    artifacts = artifacts if isinstance(artifacts, dict) else {}
    if (
        manifest.get("baseline")
        or manifest.get("baseline_manifest") is not None
        or artifacts.get("diff") is not None
    ):
        manifest_errors.append(
            "选择性复测 manifest 不应包含 baseline 或 artifacts.diff"
            "（也不应包含 baseline_manifest）"
        )


_BASELINE_MANIFEST_KEYS = {
    "manifest",
    "manifest_sha256",
    "run_id",
    "status",
    "exit_code",
    "merged_report",
    "merged_sha256",
    "signature_present",
    "signature_required",
    "signature_verified",
    "signature_key_id",
}

_BASELINE_MANIFEST_PIN_KEYS = {
    "expected_manifest_sha256",
    "expected_manifest_key_id",
    "sha256_matches",
    "key_id_matches",
}

_BASELINE_MANIFEST_OPTIONAL_KEYS = {"manifest_pinning"}


def _validate_baseline_manifest(manifest: dict[str, Any], manifest_errors: list[str]) -> None:
    """Validate the optional provenance of a manifest-backed diff baseline."""
    raw = manifest.get("baseline_manifest")
    if raw is None:
        return
    if not isinstance(raw, dict):
        manifest_errors.append("manifest.baseline_manifest 必须是对象或 null")
        return
    if manifest.get("baseline"):
        manifest_errors.append("manifest.baseline 与 manifest.baseline_manifest 不能同时设置")
    missing = sorted(_BASELINE_MANIFEST_KEYS - set(raw))
    extra = sorted(set(raw) - (_BASELINE_MANIFEST_KEYS | _BASELINE_MANIFEST_OPTIONAL_KEYS))
    if missing:
        manifest_errors.append(
            "manifest.baseline_manifest 缺少字段：" + ", ".join(missing)
        )
    if extra:
        manifest_errors.append(
            "manifest.baseline_manifest 包含未知字段：" + ", ".join(extra)
        )

    manifest_ref = raw.get("manifest")
    if not isinstance(manifest_ref, str) or not manifest_ref.strip():
        manifest_errors.append("manifest.baseline_manifest.manifest 必须是非空字符串")
    manifest_sha = raw.get("manifest_sha256")
    if not isinstance(manifest_sha, str) or not _SHA256_RE.match(manifest_sha):
        manifest_errors.append(
            "manifest.baseline_manifest.manifest_sha256 必须是 64 位小写十六进制字符串"
        )
    run_id = raw.get("run_id")
    run_id_ok = isinstance(run_id, str) and bool(run_id.strip())
    if not run_id_ok:
        manifest_errors.append("manifest.baseline_manifest.run_id 必须是非空字符串")
    status = raw.get("status")
    exit_code = raw.get("exit_code")
    if status not in {"passed", "failed"}:
        manifest_errors.append("manifest.baseline_manifest.status 必须是 passed 或 failed")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code not in {0, 1}:
        manifest_errors.append("manifest.baseline_manifest.exit_code 必须是 0 或 1")
    elif status == "passed" and exit_code != 0:
        manifest_errors.append("manifest.baseline_manifest status=passed 时 exit_code 必须为 0")
    elif status == "failed" and exit_code != 1:
        manifest_errors.append("manifest.baseline_manifest status=failed 时 exit_code 必须为 1")

    merged_report = raw.get("merged_report")
    merged_ok = isinstance(merged_report, str) and bool(merged_report.strip())
    if not merged_ok:
        manifest_errors.append("manifest.baseline_manifest.merged_report 必须是非空字符串")
    else:
        pure = PurePosixPath(merged_report)
        if (
            "\\" in merged_report
            or pure.is_absolute()
            or any(part in {"", ".", ".."} for part in pure.parts)
        ):
            manifest_errors.append(
                "manifest.baseline_manifest.merged_report 必须是安全的相对路径"
            )
        elif run_id_ok and pure.name != f"scan-{run_id}.json":
            manifest_errors.append(
                "manifest.baseline_manifest.merged_report 文件名必须为 "
                f"scan-{run_id}.json"
            )
    merged_sha = raw.get("merged_sha256")
    if not isinstance(merged_sha, str) or not _SHA256_RE.match(merged_sha):
        manifest_errors.append(
            "manifest.baseline_manifest.merged_sha256 必须是 64 位小写十六进制字符串"
        )

    sig_present = raw.get("signature_present")
    sig_required = raw.get("signature_required")
    sig_verified = raw.get("signature_verified")
    sig_key_id = raw.get("signature_key_id")
    if not isinstance(sig_present, bool):
        manifest_errors.append("manifest.baseline_manifest.signature_present 必须是布尔值")
        sig_present = None
    if not isinstance(sig_required, bool):
        manifest_errors.append("manifest.baseline_manifest.signature_required 必须是布尔值")
        sig_required = None
    if sig_verified is not None and not isinstance(sig_verified, bool):
        manifest_errors.append(
            "manifest.baseline_manifest.signature_verified 必须是布尔值或 null"
        )
    if sig_key_id is not None and (
        not isinstance(sig_key_id, str) or not sig_key_id.strip()
    ):
        manifest_errors.append(
            "manifest.baseline_manifest.signature_key_id 必须是非空字符串或 null"
        )
    if sig_present is False:
        if sig_verified is not None:
            manifest_errors.append(
                "manifest.baseline_manifest 未带签名时 signature_verified 必须为 null"
            )
        if sig_key_id is not None:
            manifest_errors.append(
                "manifest.baseline_manifest 未带签名时 signature_key_id 必须为 null"
            )
    elif sig_present is True:
        if not (isinstance(sig_key_id, str) and sig_key_id.strip()):
            manifest_errors.append(
                "manifest.baseline_manifest 带签名时必须提供非空 signature_key_id"
            )
        if sig_verified is False:
            manifest_errors.append(
                "manifest.baseline_manifest.signature_verified 不能为 false（验签失败不应进入 diff）"
            )
    if sig_required is True:
        if sig_present is not True:
            manifest_errors.append(
                "manifest.baseline_manifest 要求签名时必须 signature_present=true"
            )
        if sig_verified is not True:
            manifest_errors.append(
                "manifest.baseline_manifest 要求签名时必须 signature_verified=true"
            )

    pin = raw.get("manifest_pinning")
    if pin is not None:
        if not isinstance(pin, dict):
            manifest_errors.append(
                "manifest.baseline_manifest.manifest_pinning 必须是对象或 null"
            )
        else:
            pin_missing = sorted(_BASELINE_MANIFEST_PIN_KEYS - set(pin))
            pin_extra = sorted(set(pin) - _BASELINE_MANIFEST_PIN_KEYS)
            if pin_missing:
                manifest_errors.append(
                    "manifest.baseline_manifest.manifest_pinning 缺少字段："
                    + ", ".join(pin_missing)
                )
            if pin_extra:
                manifest_errors.append(
                    "manifest.baseline_manifest.manifest_pinning 包含未知字段："
                    + ", ".join(pin_extra)
                )
            expected_sha = pin.get("expected_manifest_sha256")
            expected_key_id = pin.get("expected_manifest_key_id")
            sha_matches = pin.get("sha256_matches")
            key_id_matches = pin.get("key_id_matches")
            if expected_sha is None and expected_key_id is None:
                manifest_errors.append(
                    "manifest.baseline_manifest.manifest_pinning 至少需要固定 "
                    "expected_manifest_sha256 或 expected_manifest_key_id"
                )
            if expected_sha is not None:
                if not isinstance(expected_sha, str) or not _SHA256_RE.match(expected_sha):
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning."
                        "expected_manifest_sha256 必须是 64 位小写十六进制字符串"
                    )
                if sha_matches is not True:
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning 固定 SHA-256 时 "
                        "sha256_matches 必须为 true"
                    )
            elif sha_matches is not None:
                manifest_errors.append(
                    "manifest.baseline_manifest.manifest_pinning 未固定 SHA-256 时 "
                    "sha256_matches 必须为 null"
                )
            if expected_key_id is not None:
                if (
                    not isinstance(expected_key_id, str)
                    or not _MANIFEST_KEY_ID_RE.match(expected_key_id)
                ):
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning."
                        "expected_manifest_key_id 必须是 16 位小写十六进制字符串"
                    )
                if key_id_matches is not True:
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning 固定 key_id 时 "
                        "key_id_matches 必须为 true"
                    )
                if sig_present is not True or sig_verified is not True:
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning 固定 key_id 时"
                        "来源清单必须带已验真签名"
                    )
                if sig_required is not True:
                    manifest_errors.append(
                        "manifest.baseline_manifest.manifest_pinning 固定 key_id 时 "
                        "signature_required 必须为 true"
                    )
            elif key_id_matches is not None:
                manifest_errors.append(
                    "manifest.baseline_manifest.manifest_pinning 未固定 key_id 时 "
                    "key_id_matches 必须为 null"
                )


def _validate_retest_source_manifest(
    manifest: dict[str, Any], manifest_errors: list[str]
) -> None:
    """Validate retest_manifest provenance using the same schema as baseline_manifest."""
    raw = manifest.get("retest_manifest")
    if raw is None:
        manifest_errors.append("manifest.retest_manifest 必须是对象")
        return
    if not isinstance(raw, dict):
        manifest_errors.append("manifest.retest_manifest 必须是对象或 null")
        return
    proxied_errors: list[str] = []
    _validate_baseline_manifest({"baseline_manifest": raw}, proxied_errors)
    for message in proxied_errors:
        manifest_errors.append(
            message.replace("baseline_manifest", "retest_manifest")
            .replace("验签失败不应进入 diff", "验签失败不应进入复测")
        )


def verify_manifest(
    manifest_path: str | Path,
    *,
    artifact_root: str | Path | None = None,
    require_status: str | None = None,
    allow_running: bool = False,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
    _lineage_ctx: dict[str, Any] | None = None,
    _lineage_depth: int = 0,
    _lineage_location_prefix: str = "",
    _lineage_source_index: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Verify a CI manifest and every artifact it references.

    Raises OSError when the manifest file cannot be read.  Malformed JSON,
    structural errors and integrity failures are reported with ``ok == False``
    so callers can print a machine-readable result.

    ``expected_manifest_sha256`` and ``expected_manifest_key_id`` pin the
    top-level manifest to values obtained out of band (for example from a
    trusted ticket), defending against replay with another individually valid
    manifest.  Pinning ``expected_manifest_key_id`` implies a required,
    verifiable manifest signature under ``signing_key`` and only applies to the
    top-level manifest, not recursively referenced lineage manifests.

    With ``check_lineage=True`` the verifier also follows the external source
    manifests referenced by ``baseline_manifest`` / ``retest_manifest`` (and
    nested target manifests inside suite manifests), recursively validating
    their hashes, artifacts, provenance fields and signatures.

    ``expected_lineage_pins`` accepts repeatable ``SHA256[:KEYID]`` strings
    (also via a ``sha256:`` prefix).  When provided, every recursively followed
    ancestor manifest must match one pin by exact file SHA-256, every pin must
    be used at least once, and a pin carrying ``KEYID`` additionally requires
    that source manifest's signature to verify and match that key id.  This
    recursively extends external pinning beyond the root manifest; it requires
    ``check_lineage=True`` and cannot be combined with ``_lineage_ctx``.
    """
    manifest_path = Path(manifest_path)
    manifest_dir = manifest_path.resolve().parent
    root = Path(artifact_root).resolve() if artifact_root is not None else None
    raw = manifest_path.read_bytes()
    pinned_sha256 = (
        None
        if expected_manifest_sha256 is None
        else normalize_expected_manifest_sha256(expected_manifest_sha256)
    )
    pinned_key_id = (
        None
        if expected_manifest_key_id is None
        else normalize_expected_manifest_key_id(expected_manifest_key_id)
    )
    effective_require_signature = bool(require_signature or pinned_key_id is not None)
    normalized_lineage_pins = normalize_expected_lineage_pins(expected_lineage_pins)
    if normalized_lineage_pins and not check_lineage:
        raise LineagePinError("expected_lineage_pins 需要同时启用 check_lineage")
    if normalized_lineage_pins and _lineage_ctx is not None:
        raise LineagePinError(
            "expected_lineage_pins 只能在根清单校验入口指定一次"
        )

    lineage_ctx = _lineage_ctx
    lineage_owner = False
    if check_lineage and lineage_ctx is None:
        ctx_root = Path(lineage_root).resolve() if lineage_root is not None else None
        lineage_ctx = new_lineage_context(
            ctx_root,
            int(lineage_max_depth),
            source_index=_lineage_source_index,
            expected_lineage_pins=normalized_lineage_pins or None,
        )
        lineage_owner = True
    lineage_local_err_start = len(lineage_ctx["errors"]) if lineage_ctx is not None else 0
    lineage_depth = int(_lineage_depth)

    report: dict[str, Any] = {
        "ok": False,
        "manifest": str(manifest_path.resolve()),
        "manifest_type": None,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "run_id": None,
        "tool_version": None,
        "status": None,
        "require_status": require_status,
        "allow_running": bool(allow_running),
        "checked": 0,
        "passed": 0,
        "failed": 0,
        "manifest_errors": [],
        "artifact_errors": [],
        "warnings": [],
        "artifacts": [],
        "signature": {
            "present": False,
            "required": effective_require_signature,
            "verified": None,
            "algorithm": None,
            "key_id": None,
        },
    }
    revocation_report: dict[str, Any] | None = None
    revocation_policy = key_revocation_policy(signing_key)
    if revocation_policy is not None:
        revocation_report = revocation_policy.to_report()
        report["key_revocation"] = revocation_report
    manifest_errors: list[str] = report["manifest_errors"]
    artifact_errors: list[dict[str, Any]] = report["artifact_errors"]

    pin_report: dict[str, Any] | None = None
    pin_errors: list[str] = []
    if pinned_sha256 is not None or pinned_key_id is not None:
        pin_report = {
            "expected_manifest_sha256": pinned_sha256,
            "actual_manifest_sha256": report["manifest_sha256"],
            "sha256_matches": None,
            "expected_key_id": pinned_key_id,
            "actual_key_id": None,
            "key_id_matches": None,
            "errors": pin_errors,
        }
        report["manifest_pinning"] = pin_report
        if pinned_sha256 is not None:
            sha_matches = report["manifest_sha256"] == pinned_sha256
            pin_report["sha256_matches"] = sha_matches
            if not sha_matches:
                pin_errors.append(
                    "manifest SHA-256 与期望值不一致"
                    f"（期望 {pinned_sha256}，实际 {report['manifest_sha256']}）"
                )

    def finish_ok(base_ok: bool) -> bool:
        if lineage_ctx is None:
            return bool(base_ok)
        if lineage_owner:
            report["lineage"] = lineage_report(lineage_ctx)
            for warning in lineage_ctx["warnings"]:
                if warning not in report["warnings"]:
                    report["warnings"].append(warning)
            return bool(base_ok and not lineage_ctx["errors"])
        local_errors = lineage_ctx["errors"][lineage_local_err_start:]
        return bool(base_ok and not local_errors)

    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        manifest_errors.append(f"manifest JSON 无法解析：{exc}")
        if pin_report is not None and pinned_key_id is not None:
            pin_report["key_id_matches"] = False
            pin_errors.append(
                f"manifest 缺少签名，无法匹配期望的 key_id（期望 {pinned_key_id}）"
            )
        report["ok"] = finish_ok(False)
        return report
    if not isinstance(manifest, dict):
        manifest_errors.append("manifest 顶层必须是 JSON 对象")
        if pin_report is not None and pinned_key_id is not None:
            pin_report["key_id_matches"] = False
            pin_errors.append(
                f"manifest 缺少签名，无法匹配期望的 key_id（期望 {pinned_key_id}）"
            )
        report["ok"] = finish_ok(False)
        return report

    manifest_type = manifest.get("manifest_type", "ci")
    if not isinstance(manifest_type, str) or manifest_type not in ("ci", "suite"):
        manifest_errors.append(f"不支持的 manifest_type：{manifest_type!r}（期望 ci 或 suite）")
        report["manifest_type"] = manifest_type if isinstance(manifest_type, str) else None
    else:
        report["manifest_type"] = manifest_type

    # --- top-level metadata -------------------------------------------------
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        manifest_errors.append(
            f"不支持的 manifest schema_version：{manifest.get('schema_version')!r}"
            f"（期望 {MANIFEST_SCHEMA_VERSION!r}）"
        )
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        manifest_errors.append("run_id 必须是非空字符串")
        run_id = None
    report["run_id"] = run_id
    tool_version = manifest.get("tool_version")
    if not isinstance(tool_version, str) or not tool_version.strip():
        manifest_errors.append("tool_version 必须是非空字符串")
    report["tool_version"] = tool_version
    started_at = manifest.get("started_at")
    if not isinstance(started_at, str) or not started_at.strip():
        manifest_errors.append("started_at 必须是非空字符串")

    status = manifest.get("status")
    report["status"] = status
    if status not in MANIFEST_STATUSES:
        manifest_errors.append(f"未知的 manifest status：{status!r}")
    if require_status is not None and status != require_status:
        manifest_errors.append(f"manifest 状态不满足要求：status={status!r}，要求 {require_status!r}")

    exit_code = manifest.get("exit_code")
    finished_at = manifest.get("finished_at")
    if status == "running":
        if exit_code is not None:
            manifest_errors.append("status=running 时 exit_code 必须为 null")
        if finished_at is not None:
            manifest_errors.append("status=running 时 finished_at 必须为 null")
        if not allow_running:
            manifest_errors.append("manifest 状态为 running（运行尚未结束）；如确需校验请加 --allow-running")
    elif status == "passed":
        if isinstance(exit_code, bool) or exit_code != 0:
            manifest_errors.append(f"status=passed 时 exit_code 必须为 0，实际为 {exit_code!r}")
        if not isinstance(finished_at, str) or not finished_at.strip():
            manifest_errors.append("status=passed 时 finished_at 必须是非空字符串")
    elif status == "failed":
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code not in (1, 2):
            manifest_errors.append(f"status=failed 时 exit_code 必须为 1 或 2，实际为 {exit_code!r}")
        if not isinstance(finished_at, str) or not finished_at.strip():
            manifest_errors.append("status=failed 时 finished_at 必须是非空字符串")
    elif status == "interrupted":
        if isinstance(exit_code, bool) or exit_code != 130:
            manifest_errors.append(f"status=interrupted 时 exit_code 必须为 130，实际为 {exit_code!r}")
        if not isinstance(finished_at, str) or not finished_at.strip():
            manifest_errors.append("status=interrupted 时 finished_at 必须是非空字符串")

    # --- signature ----------------------------------------------------------
    signature = manifest.get("signature")
    sig_report = report["signature"]
    if signature is not None:
        sig_report["present"] = True
        if isinstance(signature, dict):
            sig_report["algorithm"] = signature.get("algorithm")
            sig_report["key_id"] = signature.get("key_id")
        if not isinstance(signature, dict):
            manifest_errors.append("manifest 签名字段必须是对象")
            sig_report["verified"] = False
        else:
            if revocation_policy is not None:
                sig_report["revoked"] = False
            sig_key_text = sig_report.get("key_id")
            revoked = None
            if (
                isinstance(sig_key_text, str)
                and _MANIFEST_KEY_ID_RE.match(sig_key_text.strip().lower())
            ):
                revoked = revoked_entry_for_key(signing_key, sig_key_text)
            if revoked is not None:
                sig_report["revoked"] = True
                sig_report["verified"] = False
                manifest_errors.append(
                    format_revoked_key_error("manifest 签名", revoked)
                )
                if revocation_report is not None:
                    mark_revoked_match(revocation_report, revoked.key_id)
            elif signing_key is None:
                if effective_require_signature:
                    manifest_errors.append("manifest 含签名，但未提供签名密钥，无法完成强制签名校验")
                else:
                    report["warnings"].append("manifest 含签名但未提供 --signing-key-env，签名未验证")
            else:
                ok_sig, sig_err = verify_manifest_signature(manifest, signing_key)
                sig_report["verified"] = bool(ok_sig)
                if not ok_sig:
                    manifest_errors.append(sig_err or "manifest 签名校验失败")
    elif effective_require_signature:
        signature_label = (
            "Ed25519"
            if signing_key is not None
            and key_material_algorithm(signing_key) == ED25519_SIGNING_ALGORITHM
            else "HMAC"
        )
        if pinned_key_id is not None:
            manifest_errors.append(
                f"manifest 缺少 {signature_label} 签名（--expected-manifest-key-id 需要有效签名）"
            )
        else:
            manifest_errors.append(
                f"manifest 缺少 {signature_label} 签名（--require-signature）"
            )
        sig_report["verified"] = False

    if pin_report is not None and pinned_key_id is not None:
        actual_key_id = sig_report.get("key_id")
        pin_report["actual_key_id"] = actual_key_id
        if not sig_report.get("present"):
            pin_report["key_id_matches"] = False
            pin_errors.append(
                f"manifest 缺少签名，无法匹配期望的 key_id（期望 {pinned_key_id}）"
            )
        elif not isinstance(actual_key_id, str) or not actual_key_id.strip():
            pin_report["key_id_matches"] = False
            pin_errors.append(
                f"manifest 签名缺少可比较的 key_id（期望 {pinned_key_id}）"
            )
        elif actual_key_id.strip().lower() != pinned_key_id:
            pin_report["key_id_matches"] = False
            pin_errors.append(
                "manifest 签名 key_id 与期望值不一致"
                f"（期望 {pinned_key_id}，实际 {actual_key_id}）"
            )
        else:
            pin_report["key_id_matches"] = True

    # --- per-record verification -------------------------------------------
    def _check_record(record: Any, location: str) -> None:
        report["checked"] += 1
        errs: list[str] = []
        if not isinstance(record, dict):
            errs.append("文件记录必须是对象")
        else:
            path_value = record.get("path")
            size = record.get("size")
            sha_value = record.get("sha256")
            if not isinstance(path_value, str) or not path_value.strip():
                errs.append("path 必须是非空字符串")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                errs.append("size 必须是非负整数")
            if not isinstance(sha_value, str) or not _SHA256_RE.match(sha_value):
                errs.append("sha256 必须是 64 位小写十六进制字符串")
            rel = record.get("relative_path")
            if rel is not None and (not isinstance(rel, str) or not rel.strip()):
                errs.append("relative_path 必须是非空字符串或 null")
        if errs:
            report["failed"] += 1
            message = "；".join(errs)
            artifact_errors.append({"kind": "invalid_record", "location": location, "path": None, "message": message})
            report["artifacts"].append({
                "location": location, "path": record.get("path") if isinstance(record, dict) else None,
                "relative_path": record.get("relative_path") if isinstance(record, dict) else None,
                "resolved_path": None, "status": "invalid",
                "expected_size": None, "actual_size": None,
                "expected_sha256": None, "actual_sha256": None,
                "message": message,
            })
            return

        assert isinstance(record, dict)
        rel = record.get("relative_path")
        candidate: Path | None = None
        if isinstance(rel, str) and rel.strip():
            candidate, rel_err = _validate_relative_path(rel, manifest_dir)
            if rel_err is not None or candidate is None:
                report["failed"] += 1
                artifact_errors.append({
                    "kind": "path_escape", "location": location, "path": record.get("path"),
                    "message": rel_err or "relative_path 非法",
                })
                report["artifacts"].append({
                    "location": location, "path": record.get("path"), "relative_path": rel,
                    "resolved_path": None, "status": "invalid",
                    "expected_size": record.get("size"), "actual_size": None,
                    "expected_sha256": record.get("sha256"), "actual_sha256": None,
                    "message": rel_err or "relative_path 非法",
                })
                return
        else:
            candidate, _ = _resolve_legacy(record["path"], manifest_dir, root)

        entry: dict[str, Any] = {
            "location": location,
            "path": record.get("path"),
            "relative_path": rel,
            "resolved_path": str(candidate),
            "status": "ok",
            "expected_size": record["size"],
            "actual_size": None,
            "expected_sha256": record["sha256"],
            "actual_sha256": None,
            "message": None,
        }
        if not candidate.is_file():
            report["failed"] += 1
            message = f"产物不存在：{candidate}"
            if root is None and rel is None:
                message += "（旧版清单绝对路径失效时可用 --artifact-root 指定产物目录）"
            entry["status"] = "missing"
            entry["message"] = message
            artifact_errors.append({"kind": "missing", "location": location, "path": record.get("path"), "message": message})
            report["artifacts"].append(entry)
            return
        actual_size = candidate.stat().st_size
        actual_sha = _sha256_file(candidate)
        entry["actual_size"] = actual_size
        entry["actual_sha256"] = actual_sha
        if actual_size != record["size"] or actual_sha != record["sha256"]:
            report["failed"] += 1
            entry["status"] = "tampered"
            reasons = []
            if actual_size != record["size"]:
                reasons.append(f"大小不匹配（期望 {record['size']}，实际 {actual_size}）")
            if actual_sha != record["sha256"]:
                reasons.append(f"SHA-256 不匹配（期望 {record['sha256']}，实际 {actual_sha}）")
            message = "产物内容与清单不一致：" + "；".join(reasons)
            entry["message"] = message
            artifact_errors.append({"kind": "mismatch", "location": location, "path": record.get("path"), "message": message})
            report["artifacts"].append(entry)
            return
        report["passed"] += 1
        report["artifacts"].append(entry)

    if manifest_type == "suite":
        from .suite import verify_suite_payload

        verify_suite_payload(
            manifest,
            manifest_path,
            manifest_dir,
            root,
            report,
            _check_record,
            signing_key=signing_key,
            require_signature=require_signature,
            check_lineage=bool(check_lineage),
            lineage_root=(
                lineage_ctx.get("root") if lineage_ctx is not None else lineage_root
            ),
            require_lineage_signature=bool(require_lineage_signature),
            lineage_max_depth=int(lineage_max_depth),
            _lineage_ctx=lineage_ctx,
            _lineage_depth=lineage_depth,
            _lineage_location_prefix=_lineage_location_prefix,
        )
        report["ok"] = finish_ok(
            not manifest_errors
            and not artifact_errors
            and report["failed"] == 0
            and not pin_errors
        )
        return report

    # --- formats ------------------------------------------------------------
    formats_raw = manifest.get("formats")
    formats: list[str] = []
    if isinstance(formats_raw, str) and formats_raw.strip():
        formats = [part.strip() for part in formats_raw.split(",") if part.strip()]
    else:
        manifest_errors.append("formats 必须是非空逗号分隔字符串")
    unknown_formats = sorted({f for f in formats if f not in MANIFEST_FORMATS})
    if unknown_formats:
        manifest_errors.append(f"formats 包含未知格式：{', '.join(unknown_formats)}")
    formats = [f for f in formats if f in MANIFEST_FORMATS]

    # --- artifacts structure ------------------------------------------------
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict):
        manifest_errors.append("artifacts 必须是对象")
        artifacts = {}
    for key in ("preflight", "shards", "merged"):
        if key not in artifacts:
            manifest_errors.append(f"artifacts 缺少 {key} 字段")
        elif not isinstance(artifacts.get(key), list):
            manifest_errors.append(f"artifacts.{key} 必须是列表")
    if "diff" not in artifacts:
        manifest_errors.append("artifacts 缺少 diff 字段")
    elif artifacts.get("diff") is not None and not isinstance(artifacts.get("diff"), dict):
        manifest_errors.append("artifacts.diff 必须是文件记录或 null")

    shards = manifest.get("shards")
    if not isinstance(shards, list):
        manifest_errors.append("shards 必须是列表")
        shards = []
    for idx, shard in enumerate(shards):
        if not isinstance(shard, dict):
            manifest_errors.append(f"shards[{idx}] 必须是对象")
            continue
        if "artifacts" not in shard:
            manifest_errors.append(f"shards[{idx}].artifacts 缺失")
        elif not isinstance(shard.get("artifacts"), list):
            manifest_errors.append(f"shards[{idx}].artifacts 必须是列表")

    top_shard_records = artifacts.get("shards")
    if isinstance(top_shard_records, list):
        flat: list[Any] = []
        for shard in shards:
            if isinstance(shard, dict) and isinstance(shard.get("artifacts"), list):
                flat.extend(shard["artifacts"])
        if flat != top_shard_records:
            manifest_errors.append("artifacts.shards 与 shards[].artifacts 记录不一致")

    _validate_retest_manifest(manifest, manifest_errors)
    _validate_baseline_manifest(manifest, manifest_errors)

    # --- completeness checks for a passed manifest --------------------------
    if status == "passed" and formats:
        if run_id:
            merged_records = artifacts.get("merged") if isinstance(artifacts.get("merged"), list) else []
            merged_names = {_record_name(r) for r in merged_records}
            missing_merged = sorted(_expected_names(run_id, formats) - merged_names)
            if missing_merged:
                manifest_errors.append("已声明格式缺少合并产物：" + ", ".join(missing_merged))
        if not shards:
            manifest_errors.append("status=passed 但 manifest 缺少分片记录")
        for idx, shard in enumerate(shards):
            if not isinstance(shard, dict):
                continue
            shard_id = shard.get("scan_id")
            if not isinstance(shard_id, str) or not shard_id.strip():
                manifest_errors.append(f"shards[{idx}].scan_id 必须是非空字符串")
                continue
            shard_records = shard.get("artifacts") if isinstance(shard.get("artifacts"), list) else []
            shard_names = {_record_name(r) for r in shard_records}
            missing_shard = sorted(_expected_names(shard_id, formats) - shard_names)
            if missing_shard:
                manifest_errors.append(
                    f"分片 {shard_id} 缺少已声明格式产物：" + ", ".join(missing_shard)
                )
        baseline = manifest.get("baseline")
        baseline_manifest = manifest.get("baseline_manifest")
        has_baseline = bool(baseline) or baseline_manifest is not None
        diff_artifact = artifacts.get("diff")
        if has_baseline and diff_artifact is None:
            label = "baseline" if baseline else "baseline_manifest"
            manifest_errors.append(f"提供了 {label} 但 artifacts.diff 为空")
        if not has_baseline and diff_artifact is not None:
            manifest_errors.append("未提供 baseline 但 artifacts.diff 非空")
        steps = manifest.get("steps")
        if isinstance(steps, list):
            for step in steps:
                if (
                    isinstance(step, dict)
                    and step.get("name") == "preflight"
                    and step.get("ok") is True
                    and not step.get("skipped")
                ):
                    preflight_records = (
                        artifacts.get("preflight")
                        if isinstance(artifacts.get("preflight"), list)
                        else []
                    )
                    if not preflight_records:
                        manifest_errors.append("preflight 已执行但 artifacts.preflight 为空")
                    break

    if isinstance(artifacts.get("preflight"), list):
        for idx, record in enumerate(artifacts["preflight"]):
            _check_record(record, f"artifacts.preflight[{idx}]")
    if isinstance(artifacts.get("shards"), list):
        for idx, record in enumerate(artifacts["shards"]):
            _check_record(record, f"artifacts.shards[{idx}]")
    if isinstance(artifacts.get("merged"), list):
        for idx, record in enumerate(artifacts["merged"]):
            _check_record(record, f"artifacts.merged[{idx}]")
    if isinstance(artifacts.get("diff"), dict):
        _check_record(artifacts["diff"], "artifacts.diff")

    if lineage_ctx is not None and manifest_type == "ci":
        stack_key = (str(manifest_path.resolve()), report["manifest_sha256"])
        lineage_ctx["stack"].append(stack_key)
        try:
            check_manifest_lineage(
                manifest,
                manifest_path,
                manifest_dir,
                signing_key=signing_key,
                require_lineage_signature=bool(require_lineage_signature),
                ctx=lineage_ctx,
                depth=lineage_depth,
                location_prefix=_lineage_location_prefix,
            )
        finally:
            lineage_ctx["stack"].pop()

    report["ok"] = finish_ok(
        not manifest_errors
        and not artifact_errors
        and report["failed"] == 0
        and not pin_errors
    )
    return report
