"""Recursive provenance-chain verification for CI manifests.

``verify-manifest --check-lineage`` follows the provenance objects embedded in
a CI manifest (``baseline_manifest`` and ``retest_manifest``) and re-verifies
every referenced source manifest, its artifacts and its own transitive
provenance.  The root verifier already pins source manifest hashes; this
module closes the remaining gap where the referenced source file itself was
not read again during offline verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from .key_policy import (
    format_revoked_key_error,
    key_revocation_policy,
    mark_revoked_match,
    revoked_entry_for_key,
    unwrap_key_material,
)
from .keys import (
    ED25519_SIGNING_ALGORITHM,
    KeyMaterialError,
    ed25519_sign,
    key_material_algorithm,
    parse_ed25519_signing_key,
    verify_ed25519_bytes,
)

DEFAULT_LINEAGE_MAX_DEPTH = 16
LINEAGE_MAX_DEPTH_LIMIT = 32
LINEAGE_ROOT_SNAPSHOT_INDEX = "lineage-snapshot.json"
LINEAGE_ROOT_SNAPSHOT_SCHEMA = "aisec-lineage-snapshot/1"
LINEAGE_ROOT_SNAPSHOT_SOURCES_PREFIX = "lineage/sources/"
LINEAGE_ROOT_SNAPSHOT_SIGNATURE = "lineage-snapshot.sig.json"
LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA = "aisec-lineage-snapshot-signature/1"
SNAPSHOT_SIGNING_ALGORITHM = "hmac-sha256"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ED25519_SIGNATURE_RE = re.compile(r"^[0-9a-f]{128}$")
_SNAPSHOT_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SNAPSHOT_INDEX_KEYS = {"schema_version", "sources"}
_SNAPSHOT_INDEX_SIGNATURE_KEYS = {
    "schema_version",
    "algorithm",
    "key_id",
    "index_sha256",
    "source_count",
    "file_count",
    "value",
}
_SNAPSHOT_SOURCE_KEYS = {
    "id",
    "role",
    "depth",
    "stored_manifest",
    "manifest_path",
    "manifest_sha256",
    "files",
}
_SNAPSHOT_FILE_KEYS = {"path", "size", "sha256"}


def _snapshot_relpath_error(name: Any) -> str | None:
    if not isinstance(name, str) or not name:
        return "路径为空或类型非法"
    if "\x00" in name:
        return f"路径包含 NUL 字符：{name!r}"
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return f"路径非法：{name!r}"
    pure = PurePosixPath(name)
    if pure.is_absolute() or not pure.parts or any(
        part in {"", ".", ".."} for part in pure.parts
    ):
        return f"路径越界或包含非法路径段：{name!r}"
    return None


def _snapshot_file_problem(root: Path, rel_path: str) -> str | None:
    current = root
    for part in PurePosixPath(rel_path).parts:
        current = current / part
        if current.is_symlink():
            return f"来源链快照目录条目不能是符号链接：{rel_path}"
    if not current.exists():
        return f"来源链快照目录缺少文件：{rel_path}"
    if not current.is_file():
        return f"来源链快照目录条目不是普通文件：{rel_path}"
    return None


def load_lineage_root_snapshot(
    root: Path | None,
) -> tuple[bool, dict[str, Path] | None, list[str]]:
    """Load an exported lineage snapshot directory usable as ``--lineage-root``.

    Returns ``(present, source_index, errors)``.  When
    ``<root>/lineage-snapshot.json`` exists the directory is treated as a
    self-contained offline lineage snapshot root: every declared source
    manifest and artifact is validated against the snapshot index (schema,
    field whitelist, safe relative paths, sizes, SHA-256, symlinks and
    undeclared files under ``lineage/``).  ``present`` is True even when the
    snapshot is invalid so callers fail closed without falling back to legacy
    basename probing.  A directory without the index file is a normal legacy
    lineage root and returns ``(False, None, [])``.
    """
    if root is None:
        return False, None, []
    root_path = Path(root)
    index_path = root_path / LINEAGE_ROOT_SNAPSHOT_INDEX
    if not index_path.exists() and not index_path.is_symlink():
        return False, None, []
    errors: list[str] = []
    if index_path.is_symlink() or not index_path.is_file():
        return True, {}, ["lineage-snapshot.json 不是普通文件"]
    try:
        raw_index = index_path.read_bytes()
    except OSError as exc:
        return True, {}, [f"无法读取 lineage-snapshot.json：{exc}"]
    try:
        loaded = json.loads(raw_index.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return True, {}, [f"lineage-snapshot.json 无法解析：{exc}"]
    if not isinstance(loaded, dict) or set(loaded) != _SNAPSHOT_INDEX_KEYS:
        return True, {}, ["lineage-snapshot.json 顶层字段集合非法"]
    schema_version = loaded.get("schema_version")
    if schema_version != LINEAGE_ROOT_SNAPSHOT_SCHEMA:
        return True, {}, [f"lineage-snapshot.json schema_version 非法：{schema_version!r}"]
    sources = loaded.get("sources")
    if not isinstance(sources, list):
        return True, {}, ["lineage-snapshot.json sources 必须是数组"]

    root_resolved = root_path.resolve()
    declared_files: dict[str, dict[str, Any]] = {}
    candidate_manifests: dict[str, str] = {}
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    for idx, source in enumerate(sources):
        label = f"lineage-snapshot.json sources[{idx}]"
        if not isinstance(source, dict) or set(source) != _SNAPSHOT_SOURCE_KEYS:
            errors.append(f"{label} 字段集合非法")
            continue
        source_errors: list[str] = []
        source_id = source.get("id")
        role = source.get("role")
        depth = source.get("depth")
        stored_manifest = source.get("stored_manifest")
        manifest_path = source.get("manifest_path")
        manifest_sha = source.get("manifest_sha256")
        files = source.get("files")
        if not isinstance(source_id, str) or not re.fullmatch(r"[0-9]+", source_id):
            source_errors.append(f"{label} id 非法")
            source_id = None
        elif source_id in seen_ids:
            source_errors.append(f"{label} id 重复：{source_id}")
        else:
            seen_ids.add(source_id)
        if role not in ("baseline", "retest"):
            source_errors.append(f"{label} role 非法：{role!r}")
        if (
            isinstance(depth, bool)
            or not isinstance(depth, int)
            or not (1 <= depth <= LINEAGE_MAX_DEPTH_LIMIT)
        ):
            source_errors.append(f"{label} depth 非法：{depth!r}")
        if not isinstance(stored_manifest, str) or not stored_manifest.strip():
            source_errors.append(f"{label} stored_manifest 非法")
        if not isinstance(manifest_sha, str) or not _SHA256_RE.match(manifest_sha):
            source_errors.append(f"{label} manifest_sha256 非法")
            manifest_sha = None
        manifest_declared_ok = False
        prefix = (
            f"{LINEAGE_ROOT_SNAPSHOT_SOURCES_PREFIX}{source_id}/"
            if source_id is not None
            else None
        )
        path_error = _snapshot_relpath_error(manifest_path)
        if path_error is not None:
            source_errors.append(f"{label} manifest_path {path_error}")
            manifest_path = None
        elif prefix is None or manifest_path != prefix + "manifest.json":
            source_errors.append(f"{label} manifest_path 非法：{manifest_path!r}")
            manifest_path = None
        if not isinstance(files, list) or not files:
            source_errors.append(f"{label} files 必须是非空数组")
            files = []
        for file_idx, item in enumerate(files):
            file_label = f"{label}.files[{file_idx}]"
            if not isinstance(item, dict) or set(item) != _SNAPSHOT_FILE_KEYS:
                source_errors.append(f"{file_label} 字段集合非法")
                continue
            path = item.get("path")
            size = item.get("size")
            sha = item.get("sha256")
            file_path_error = _snapshot_relpath_error(path)
            if file_path_error is not None:
                source_errors.append(f"{file_label} {file_path_error}")
                continue
            if prefix is None or not path.startswith(prefix):
                source_errors.append(
                    f"{file_label} 路径越出所属来源目录：{path!r}"
                )
                continue
            if path in declared_files:
                source_errors.append(f"来源链快照目录条目路径重复：{path}")
                continue
            if (
                isinstance(size, bool)
                or not isinstance(size, int)
                or size < 0
                or not isinstance(sha, str)
                or not _SHA256_RE.match(sha)
            ):
                source_errors.append(f"{file_label} size 或 sha256 非法：{path}")
                continue
            declared_files[path] = {"size": size, "sha256": sha}
            if path == manifest_path and sha == manifest_sha:
                manifest_declared_ok = True
        if not manifest_declared_ok:
            source_errors.append(f"{label} 缺少与 manifest_sha256 一致的 manifest_path 条目")
        if manifest_sha is None:
            pass
        elif manifest_sha in seen_hashes:
            source_errors.append(
                f"来源链快照目录包含重复的 manifest_sha256：{manifest_sha}"
            )
            candidate_manifests.pop(manifest_sha, None)
        else:
            seen_hashes.add(manifest_sha)
            if manifest_declared_ok and manifest_path is not None:
                candidate_manifests[manifest_sha] = manifest_path
        if source_errors:
            errors.extend(source_errors)

    lineage_dir = root_resolved / "lineage"
    actual_files: set[str] = set()
    if lineage_dir.exists() or lineage_dir.is_symlink():
        if lineage_dir.is_symlink() or not lineage_dir.is_dir():
            errors.append("来源链快照目录 lineage 不是普通目录")
        else:
            for entry in sorted(lineage_dir.rglob("*")):
                try:
                    rel = entry.relative_to(root_resolved).as_posix()
                except ValueError:  # pragma: no cover - defensive
                    continue
                if entry.is_symlink():
                    errors.append(f"来源链快照目录条目不能是符号链接：{rel}")
                elif entry.is_file():
                    actual_files.add(rel)
                elif not entry.is_dir():
                    errors.append(f"来源链快照目录条目类型非法：{rel}")
    extra = sorted(actual_files - set(declared_files))
    if extra:
        errors.append("来源链快照目录包含未声明的条目：" + ", ".join(extra))
    verified_files: set[str] = set()
    for rel in sorted(declared_files):
        meta = declared_files[rel]
        problem = _snapshot_file_problem(root_resolved, rel)
        if problem is not None:
            errors.append(problem)
            continue
        target = root_resolved / PurePosixPath(rel)
        try:
            raw = target.read_bytes()
        except OSError as exc:
            errors.append(f"来源链快照目录文件无法读取：{rel}: {exc}")
            continue
        if len(raw) != meta["size"]:
            errors.append(
                f"来源链快照目录条目大小与声明不一致：{rel}"
                f"（声明 {meta['size']}，实际 {len(raw)}）"
            )
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != meta["sha256"]:
            errors.append(f"来源链快照目录条目 SHA-256 与声明不一致：{rel}")
            continue
        verified_files.add(rel)
    source_index: dict[str, Path] = {}
    for manifest_sha, manifest_path in candidate_manifests.items():
        if manifest_path in verified_files:
            source_index[manifest_sha] = (
                root_resolved / PurePosixPath(manifest_path)
            ).resolve()
    return True, source_index, errors


class LineageSnapshotSigningError(ValueError):
    """Raised when a lineage snapshot index cannot be signed."""


class LineageSnapshotPinError(ValueError):
    """Raised when an externally pinned snapshot index value is invalid."""


class LineagePinError(ValueError):
    """Raised when an externally pinned lineage ancestor value is invalid."""


def normalize_expected_lineage_pin(value: str) -> dict[str, str | None]:
    """Validate one ``SHA256[:KEYID]`` lineage ancestor pin.

    The SHA-256 accepts an optional ``sha256:`` prefix and is normalized to
    lowercase.  The optional key id (after ``:``) must be 16 lowercase hex
    characters after normalization.
    """
    if not isinstance(value, str):
        raise LineagePinError("expected_lineage_pin 必须是字符串")
    raw = value.strip()
    if not raw:
        raise LineagePinError("来源链固定值不能为空")
    if raw.lower().startswith("sha256:"):
        raw = raw[7:].strip()
    parts = raw.split(":")
    if len(parts) > 2:
        raise LineagePinError("来源链固定值格式非法：应为 SHA-256 或 SHA-256:KEYID")
    sha = parts[0].strip().lower()
    if not _SHA256_RE.match(sha):
        raise LineagePinError("来源链固定值中的 SHA-256 必须是 64 位十六进制字符串")
    key_id: str | None = None
    if len(parts) == 2:
        key_id = parts[1].strip().lower()
        if not _SNAPSHOT_KEY_ID_RE.match(key_id):
            raise LineagePinError("来源链固定值中的 key_id 必须是 16 位十六进制字符串")
    return {"manifest_sha256": sha, "key_id": key_id}


def normalize_expected_lineage_pins(
    values: list[str] | tuple[str, ...] | None,
) -> list[dict[str, str | None]]:
    """Validate and normalize a list of lineage ancestor pins."""
    if values is None:
        return []
    if isinstance(values, str) or not isinstance(values, (list, tuple)):
        raise LineagePinError("expected_lineage_pins 必须是字符串列表")
    pins: list[dict[str, str | None]] = []
    seen: set[str] = set()
    for raw in values:
        pin = normalize_expected_lineage_pin(raw)  # type: ignore[arg-type]
        digest = pin["manifest_sha256"]
        assert digest is not None
        if digest in seen:
            raise LineagePinError(f"来源链固定值重复：{digest}")
        seen.add(digest)
        pins.append(pin)
    return pins


def format_expected_lineage_pin(pin: dict[str, str | None]) -> str:
    """Render a normalized lineage pin back to its canonical CLI string."""
    digest = pin["manifest_sha256"]
    key_id = pin.get("key_id")
    return f"{digest}:{key_id}" if key_id else str(digest)


def normalize_expected_index_sha256(value: str) -> str:
    """Validate and normalize an expected snapshot index SHA-256 digest."""
    if not isinstance(value, str):
        raise LineageSnapshotPinError("expected_index_sha256 必须是字符串")
    normalized = value.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[7:].strip()
    if not _SHA256_RE.match(normalized):
        raise LineageSnapshotPinError("SHA-256 必须是 64 位十六进制字符串")
    return normalized


def normalize_expected_index_key_id(value: str) -> str:
    """Validate and normalize an expected snapshot index signature key_id."""
    if not isinstance(value, str):
        raise LineageSnapshotPinError("expected_index_key_id 必须是字符串")
    normalized = value.strip().lower()
    if not _SNAPSHOT_KEY_ID_RE.match(normalized):
        raise LineageSnapshotPinError("索引签名 key_id 必须是 16 位十六进制字符串")
    return normalized


def _snapshot_signing_key_bytes(key: bytes | str) -> bytes:
    key = unwrap_key_material(key)
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not key:
        raise LineageSnapshotSigningError("签名密钥不能为空")
    return key


def snapshot_index_signature_payload(
    *, index_sha256: str, source_count: int, file_count: int
) -> bytes:
    """Canonical bytes covered by a detached snapshot index signature."""
    payload = {
        "purpose": "aisec-lineage-snapshot-index",
        "schema_version": LINEAGE_ROOT_SNAPSHOT_SCHEMA,
        "index_sha256": index_sha256,
        "source_count": source_count,
        "file_count": file_count,
    }
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def verify_lineage_snapshot(
    root: Path | str,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    require_index_signature: bool = False,
    expected_index_sha256: str | None = None,
    expected_index_key_id: str | None = None,
) -> dict[str, Any]:
    """Verify an exported lineage snapshot directory standalone.

    The snapshot index and all declared files are validated exactly like a
    ``--lineage-root`` snapshot root, then every indexed source manifest is
    re-verified from disk (artifacts, manifest schema/status, optional HMAC
    signature).  The report is self-contained and does not require an outer
    manifest; it is intended for auditing or preflighting an extracted
    snapshot directory before using it as ``--lineage-root``.

    ``expected_index_sha256`` and ``expected_index_key_id`` pin the snapshot
    index to values obtained out of band (for example from a trusted ticket),
    defending against whole-snapshot replay with a different but individually
    valid snapshot.  Pinning ``expected_index_key_id`` implies a required,
    verifiable index signature under ``signing_key``.
    """
    root_path = Path(root)
    index_path = root_path / LINEAGE_ROOT_SNAPSHOT_INDEX
    pinned_sha256 = (
        None
        if expected_index_sha256 is None
        else normalize_expected_index_sha256(expected_index_sha256)
    )
    pinned_key_id = (
        None
        if expected_index_key_id is None
        else normalize_expected_index_key_id(expected_index_key_id)
    )
    effective_require_index_signature = bool(
        require_index_signature or pinned_key_id is not None
    )
    report: dict[str, Any] = {
        "ok": False,
        "root": str(root_path.resolve()),
        "index_file": str(index_path.resolve()),
        "index_sha256": None,
        "schema_version": None,
        "source_count": 0,
        "file_count": 0,
        "checked": 0,
        "verified": 0,
        "errors": [],
        "warnings": [],
        "index_signature": {
            "file": str(
                (root_path / LINEAGE_ROOT_SNAPSHOT_SIGNATURE).resolve()
            ),
            "present": False,
            "required": effective_require_index_signature,
            "verified": None,
            "algorithm": None,
            "key_id": None,
            "index_sha256": None,
            "schema_version": None,
            "errors": [],
        },
        "sources": [],
    }
    revocation_report: dict[str, Any] | None = None
    revocation_policy = key_revocation_policy(signing_key)
    if revocation_policy is not None:
        revocation_report = revocation_policy.to_report()
        report["key_revocation"] = revocation_report
    errors: list[str] = report["errors"]
    warnings: list[str] = report["warnings"]
    if not root_path.is_dir():
        errors.append(f"来源链快照目录不存在或不是目录：{root_path}")
        return report

    present, source_index, snapshot_errors = load_lineage_root_snapshot(root_path)
    errors.extend(snapshot_errors)
    if not present:
        errors.append("来源链快照目录缺少 lineage-snapshot.json")
        return report

    raw_index: bytes | None = None
    if not index_path.is_symlink() and index_path.is_file():
        try:
            raw_index = index_path.read_bytes()
        except OSError:
            raw_index = None
        if raw_index is not None:
            report["index_sha256"] = hashlib.sha256(raw_index).hexdigest()

    parsed_sources: list[Any] = []
    if raw_index is not None:
        try:
            parsed_index = json.loads(raw_index.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_index = None
        if isinstance(parsed_index, dict):
            schema_version = parsed_index.get("schema_version")
            if isinstance(schema_version, str):
                report["schema_version"] = schema_version
            raw_sources = parsed_index.get("sources")
            if isinstance(raw_sources, list):
                parsed_sources = raw_sources
                report["source_count"] = len(raw_sources)
                report["file_count"] = sum(
                    len(source.get("files", []))
                    for source in raw_sources
                    if isinstance(source, dict)
                    and isinstance(source.get("files", []), list)
                )

    mapping = source_index if isinstance(source_index, dict) else {}
    source_reports: list[dict[str, Any]] = report["sources"]

    # --- detached index signature (lineage-snapshot.sig.json) -------------
    sig_report = report["index_signature"]
    sig_errors: list[str] = sig_report["errors"]
    sig_path = root_path / LINEAGE_ROOT_SNAPSHOT_SIGNATURE
    sig_present = sig_path.exists() or sig_path.is_symlink()
    if effective_require_index_signature and signing_key is None:
        sig_errors.append("要求验证快照索引签名但未提供签名密钥")
    if sig_present:
        sig_report["present"] = True
        if sig_path.is_symlink() or not sig_path.is_file():
            sig_errors.append("来源链快照索引签名文件不是普通文件")
        else:
            try:
                raw_sig = sig_path.read_bytes()
            except OSError as exc:
                sig_errors.append(f"无法读取来源链快照索引签名：{exc}")
            else:
                try:
                    parsed_sig = json.loads(raw_sig.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    sig_errors.append(f"来源链快照索引签名不是有效 JSON：{exc}")
                    parsed_sig = None
                if isinstance(parsed_sig, dict):
                    if set(parsed_sig) != _SNAPSHOT_INDEX_SIGNATURE_KEYS:
                        sig_errors.append("来源链快照索引签名字段集合非法")
                    else:
                        sig_schema = parsed_sig.get("schema_version")
                        algorithm = parsed_sig.get("algorithm")
                        key_id = parsed_sig.get("key_id")
                        sig_index_sha = parsed_sig.get("index_sha256")
                        sig_source_count = parsed_sig.get("source_count")
                        sig_file_count = parsed_sig.get("file_count")
                        value = parsed_sig.get("value")
                        if isinstance(sig_schema, str):
                            sig_report["schema_version"] = sig_schema
                        if isinstance(algorithm, str):
                            sig_report["algorithm"] = algorithm
                        if isinstance(key_id, str):
                            sig_report["key_id"] = key_id
                        if isinstance(sig_index_sha, str):
                            sig_report["index_sha256"] = sig_index_sha
                        if sig_schema != LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA:
                            sig_errors.append(
                                "来源链快照索引签名 schema_version 非法："
                                f"{sig_schema!r}"
                            )
                        if algorithm not in (
                            SNAPSHOT_SIGNING_ALGORITHM,
                            ED25519_SIGNING_ALGORITHM,
                        ):
                            sig_errors.append(
                                f"不支持的快照索引签名算法：{algorithm!r}"
                            )
                        if not isinstance(key_id, str) or not key_id.strip():
                            sig_errors.append("来源链快照索引签名 key_id 非法")
                        if (
                            not isinstance(sig_index_sha, str)
                            or not _SHA256_RE.match(sig_index_sha)
                        ):
                            sig_errors.append("来源链快照索引签名 index_sha256 非法")
                        elif sig_index_sha != report["index_sha256"]:
                            sig_errors.append(
                                "快照索引签名覆盖的 index_sha256 与当前索引不一致"
                                f"（签名 {sig_index_sha}，实际 {report['index_sha256']}）"
                            )
                        for label, count, actual in (
                            ("source_count", sig_source_count, report["source_count"]),
                            ("file_count", sig_file_count, report["file_count"]),
                        ):
                            if (
                                isinstance(count, bool)
                                or not isinstance(count, int)
                                or count < 0
                            ):
                                sig_errors.append(
                                    f"来源链快照索引签名 {label} 非法：{count!r}"
                                )
                            elif count != actual:
                                sig_errors.append(
                                    f"快照索引签名 {label} 与当前快照不一致"
                                    f"（签名 {count}，实际 {actual}）"
                                )
                        value_pattern = (
                            _ED25519_SIGNATURE_RE
                            if algorithm == ED25519_SIGNING_ALGORITHM
                            else _SHA256_RE
                        )
                        if not isinstance(value, str) or not value_pattern.match(value):
                            sig_errors.append("来源链快照索引签名 value 非法")
                        revoked = None
                        if (
                            signing_key is not None
                            and isinstance(key_id, str)
                            and _SNAPSHOT_KEY_ID_RE.match(key_id.strip().lower())
                        ):
                            revoked = revoked_entry_for_key(signing_key, key_id)
                        if revocation_policy is not None:
                            sig_report["revoked"] = False
                        if revoked is not None:
                            sig_report["revoked"] = True
                            sig_report["verified"] = False
                            sig_errors.append(
                                format_revoked_key_error(
                                    "来源链快照索引签名", revoked
                                )
                            )
                            if revocation_report is not None:
                                mark_revoked_match(
                                    revocation_report, revoked.key_id
                                )
                        elif signing_key is None:
                            if effective_require_index_signature:
                                if not any(
                                    "未提供签名密钥" in e for e in sig_errors
                                ):
                                    sig_errors.append(
                                        "要求验证快照索引签名但未提供签名密钥"
                                    )
                            else:
                                warnings.append(
                                    "快照索引：签名未验证（未提供签名密钥）"
                                )
                        elif not sig_errors:
                            payload = snapshot_index_signature_payload(
                                index_sha256=report["index_sha256"],
                                source_count=report["source_count"],
                                file_count=report["file_count"],
                            )
                            if algorithm == ED25519_SIGNING_ALGORITHM:
                                ok_sig, sig_detail = verify_ed25519_bytes(
                                    signing_key, key_id, value, payload
                                )
                                if ok_sig:
                                    sig_report["verified"] = True
                                else:
                                    sig_report["verified"] = False
                                    if sig_detail and "验证密钥无效" in sig_detail:
                                        sig_errors.append(
                                            f"快照索引签名验证失败：{sig_detail}"
                                        )
                                    else:
                                        sig_errors.append(
                                            "快照索引签名校验失败（索引可能被篡改或密钥不匹配）"
                                        )
                            else:
                                raw_key = unwrap_key_material(signing_key)
                                key_bytes = (
                                    raw_key.encode("utf-8")
                                    if isinstance(raw_key, str)
                                    else raw_key
                                )
                                if not key_bytes:
                                    sig_report["verified"] = False
                                    sig_errors.append("签名密钥不能为空")
                                else:
                                    expected_value = hmac.new(
                                        key_bytes,
                                        payload,
                                        hashlib.sha256,
                                    ).hexdigest()
                                    if hmac.compare_digest(value, expected_value):
                                        sig_report["verified"] = True
                                    else:
                                        sig_report["verified"] = False
                                        sig_errors.append(
                                            "快照索引签名校验失败（索引可能被篡改或密钥不匹配）"
                                        )
                        else:
                            sig_report["verified"] = False
                elif parsed_sig is not None:
                    sig_errors.append("来源链快照索引签名顶层必须是 JSON 对象")
        if signing_key is not None and sig_report["verified"] is None:
            sig_report["verified"] = False
    elif effective_require_index_signature:
        if require_index_signature:
            sig_errors.append("来源链快照缺少索引签名（--require-index-signature）")
        else:
            sig_errors.append(
                "来源链快照缺少索引签名（--expected-index-key-id 需要有效索引签名）"
            )

    # --- external pinning of snapshot identity (trust anchor) -------------
    pin_report: dict[str, Any] | None = None
    pin_errors: list[str] = []
    if pinned_sha256 is not None or pinned_key_id is not None:
        pin_report = {
            "expected_index_sha256": pinned_sha256,
            "actual_index_sha256": report["index_sha256"],
            "sha256_matches": None,
            "expected_key_id": pinned_key_id,
            "actual_key_id": sig_report.get("key_id"),
            "key_id_matches": None,
            "errors": pin_errors,
        }
        report["index_pinning"] = pin_report
        if pinned_sha256 is not None:
            sha_matches = report["index_sha256"] == pinned_sha256
            pin_report["sha256_matches"] = sha_matches
            if not sha_matches:
                if report["index_sha256"] is None:
                    pin_errors.append(
                        "无法固定快照索引 SHA-256：索引文件缺失或不可读"
                        f"（期望 {pinned_sha256}）"
                    )
                else:
                    pin_errors.append(
                        "快照索引 SHA-256 与期望值不一致"
                        f"（期望 {pinned_sha256}，实际 {report['index_sha256']}）"
                    )
        if pinned_key_id is not None:
            actual_key_id = sig_report.get("key_id")
            if not sig_report.get("present"):
                pin_report["key_id_matches"] = False
                pin_errors.append(
                    "快照缺少索引签名，无法匹配期望的 key_id"
                    f"（期望 {pinned_key_id}）"
                )
            elif not isinstance(actual_key_id, str) or not actual_key_id.strip():
                pin_report["key_id_matches"] = False
                pin_errors.append(
                    "快照索引签名缺少可比较的 key_id"
                    f"（期望 {pinned_key_id}）"
                )
            elif actual_key_id.strip().lower() != pinned_key_id:
                pin_report["key_id_matches"] = False
                pin_errors.append(
                    "快照索引签名 key_id 与期望值不一致"
                    f"（期望 {pinned_key_id}，实际 {actual_key_id}）"
                )
            else:
                pin_report["key_id_matches"] = True

    def _scalar(value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return None
        return value

    for idx, source in enumerate(parsed_sources):
        entry: dict[str, Any] = {
            "index": idx,
            "id": None,
            "role": None,
            "depth": None,
            "stored_manifest": None,
            "manifest_path": None,
            "manifest_sha256": None,
            "file_count": 0,
            "resolved_manifest": None,
            "actual_manifest_sha256": None,
            "manifest_type": None,
            "run_id": None,
            "status": None,
            "checked": 0,
            "passed": 0,
            "failed": 0,
            "signature": None,
            "ok": False,
            "errors": [],
            "manifest_errors": [],
            "artifact_errors": [],
        }
        source_reports.append(entry)
        if not isinstance(source, dict):
            entry["errors"].append(f"lineage-snapshot.json sources[{idx}] 不是对象")
            continue
        entry["id"] = _scalar(source.get("id"))
        entry["role"] = _scalar(source.get("role"))
        entry["depth"] = _scalar(source.get("depth"))
        entry["stored_manifest"] = _scalar(source.get("stored_manifest"))
        entry["manifest_path"] = _scalar(source.get("manifest_path"))
        manifest_sha = source.get("manifest_sha256")
        if isinstance(manifest_sha, str):
            entry["manifest_sha256"] = manifest_sha
        files = source.get("files")
        if isinstance(files, list):
            entry["file_count"] = len(files)

        resolved = mapping.get(manifest_sha) if isinstance(manifest_sha, str) else None
        if resolved is None:
            entry["errors"].append("来源清单未通过快照索引/文件校验")
            continue
        resolved_path = Path(resolved)
        entry["resolved_manifest"] = str(resolved_path)
        try:
            manifest_raw = resolved_path.read_bytes()
        except OSError as exc:
            entry["errors"].append(f"来源清单无法读取：{exc}")
            continue
        actual_sha = hashlib.sha256(manifest_raw).hexdigest()
        entry["actual_manifest_sha256"] = actual_sha
        if actual_sha != manifest_sha:
            entry["errors"].append(
                "来源清单 SHA-256 与快照索引不一致"
                f"（期望 {manifest_sha}，实际 {actual_sha}）"
            )
            continue

        from .verification import verify_manifest

        try:
            nested = verify_manifest(
                resolved_path,
                signing_key=signing_key,
                require_signature=require_signature,
            )
        except OSError as exc:
            entry["errors"].append(f"来源清单无法校验：{exc}")
            continue
        entry["manifest_type"] = nested.get("manifest_type")
        entry["run_id"] = nested.get("run_id")
        entry["status"] = nested.get("status")
        entry["checked"] = int(nested.get("checked", 0) or 0)
        entry["passed"] = int(nested.get("passed", 0) or 0)
        entry["failed"] = int(nested.get("failed", 0) or 0)
        sig = nested.get("signature")
        if isinstance(sig, dict):
            source_signature = {
                "present": bool(sig.get("present")),
                "required": bool(sig.get("required")),
                "verified": sig.get("verified"),
                "algorithm": sig.get("algorithm"),
                "key_id": sig.get("key_id"),
            }
            if "revoked" in sig:
                source_signature["revoked"] = sig.get("revoked")
            entry["signature"] = source_signature
        nested_revocation = nested.get("key_revocation")
        if (
            revocation_report is not None
            and isinstance(nested_revocation, dict)
        ):
            for matched_key_id in nested_revocation.get("matched_key_ids", []):
                if isinstance(matched_key_id, str):
                    mark_revoked_match(revocation_report, matched_key_id)
        for warning in nested.get("warnings", []):
            message = f"来源 {entry['id'] if entry['id'] is not None else idx}：{warning}"
            if message not in warnings:
                warnings.append(message)
        if nested.get("manifest_type") != "ci":
            entry["errors"].append(
                f"来源清单必须是 CI manifest（实际：{nested.get('manifest_type')!r}）"
            )
        manifest_errors = [str(item) for item in nested.get("manifest_errors", [])]
        artifact_errors: list[str] = []
        for item in nested.get("artifact_errors", []):
            if isinstance(item, dict):
                msg = item.get("message") or item.get("kind") or "产物校验失败"
                loc = item.get("location")
                artifact_errors.append(f"{loc}: {msg}" if loc else str(msg))
            else:  # pragma: no cover - defensive
                artifact_errors.append(str(item))
        entry["manifest_errors"] = manifest_errors
        entry["artifact_errors"] = artifact_errors
        if manifest_errors:
            entry["errors"].append(
                "来源清单校验失败：" + _summarize_messages(manifest_errors)
            )
        if artifact_errors:
            entry["errors"].append(
                "来源清单产物校验失败：" + _summarize_messages(artifact_errors)
            )
        entry["ok"] = bool(
            nested.get("ok") is True
            and nested.get("manifest_type") == "ci"
            and not entry["errors"]
        )

    report["checked"] = len(source_reports)
    report["verified"] = sum(1 for entry in source_reports if entry.get("ok") is True)
    report["ok"] = bool(
        not errors
        and not sig_errors
        and not pin_errors
        and len(source_reports) == len(parsed_sources)
        and report["verified"] == len(parsed_sources)
    )
    return report


def sign_lineage_snapshot(
    root: Path | str, key: bytes | str
) -> dict[str, Any]:
    """Create a detached HMAC-SHA256 or Ed25519 signature for a snapshot index.

    The snapshot is fully verified (without requiring manifest signatures or an
    index signature) before anything is written.  The detached signature file
    ``lineage-snapshot.sig.json`` lives next to ``lineage-snapshot.json`` and
    covers the raw index SHA-256 plus schema/source/file counts.  Raw secrets
    produce ``hmac-sha256``; ``@key.json`` or ``ed25519-private:...``
    key material produces an ``ed25519`` signature from the private seed.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise LineageSnapshotSigningError(
            f"来源链快照目录不存在或不是目录：{root_path}"
        )
    use_ed25519 = key_material_algorithm(key) == ED25519_SIGNING_ALGORITHM
    ed_spec = None
    key_bytes = b""
    if use_ed25519:
        try:
            ed_spec = parse_ed25519_signing_key(key)
        except KeyMaterialError as exc:
            raise LineageSnapshotSigningError(str(exc)) from exc
    else:
        key_bytes = _snapshot_signing_key_bytes(key)
    report = verify_lineage_snapshot(root_path)
    if not report.get("ok"):
        messages = [str(item) for item in report.get("errors", [])]
        for source in report.get("sources", []):
            messages.extend(str(item) for item in source.get("errors", []))
        detail = "；".join(messages[:3]) or "快照校验未通过"
        raise LineageSnapshotSigningError(
            f"拒绝签名未通过校验的来源链快照：{detail}"
        )
    index_sha = report.get("index_sha256")
    source_count = report.get("source_count")
    file_count = report.get("file_count")
    if (
        not isinstance(index_sha, str)
        or not _SHA256_RE.match(index_sha)
        or isinstance(source_count, bool)
        or not isinstance(source_count, int)
        or source_count < 0
        or isinstance(file_count, bool)
        or not isinstance(file_count, int)
        or file_count < 0
    ):
        raise LineageSnapshotSigningError("来源链快照报告缺少可签名的索引信息")
    payload = snapshot_index_signature_payload(
        index_sha256=index_sha,
        source_count=source_count,
        file_count=file_count,
    )
    if use_ed25519:
        assert ed_spec is not None and ed_spec.seed is not None
        algorithm = ED25519_SIGNING_ALGORITHM
        key_id = ed_spec.key_id
        value = ed25519_sign(ed_spec.seed, payload).hex()
    else:
        algorithm = SNAPSHOT_SIGNING_ALGORITHM
        value = hmac.new(
            key_bytes,
            payload,
            hashlib.sha256,
        ).hexdigest()
        key_id = hashlib.sha256(key_bytes).hexdigest()[:16]
        revoked = revoked_entry_for_key(key, key_id)
        if revoked is not None:
            raise LineageSnapshotSigningError(
                format_revoked_key_error("来源链快照签名密钥", revoked)
            )
    signature_obj = {
        "schema_version": LINEAGE_ROOT_SNAPSHOT_SIGNATURE_SCHEMA,
        "algorithm": algorithm,
        "key_id": key_id,
        "index_sha256": index_sha,
        "source_count": source_count,
        "file_count": file_count,
        "value": value,
    }
    sig_path = root_path / LINEAGE_ROOT_SNAPSHOT_SIGNATURE
    if sig_path.is_symlink() or (sig_path.exists() and not sig_path.is_file()):
        raise LineageSnapshotSigningError("来源链快照索引签名目标不是普通文件")
    raw_sig = (
        json.dumps(signature_obj, ensure_ascii=False, indent=2, sort_keys=True)
        + "\n"
    ).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=".lineage-snapshot.sig.", dir=str(root_path)
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_sig)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, sig_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return {
        "ok": True,
        "root": report["root"],
        "index_file": report["index_file"],
        "signature_file": str(sig_path.resolve()),
        "schema_version": signature_obj["schema_version"],
        "index_sha256": index_sha,
        "source_count": source_count,
        "file_count": file_count,
        "signature": {
            "algorithm": algorithm,
            "key_id": key_id,
            "value": value,
        },
    }


def new_lineage_context(
    root: Path | None,
    max_depth: int,
    *,
    source_index: dict[str, Path] | None = None,
    expected_lineage_pins: list[dict[str, str | None]] | None = None,
) -> dict[str, Any]:
    """Create the mutable state shared by one verification invocation.

    ``source_index`` maps a provenance ``manifest_sha256`` to a verified local
    manifest path.  Bundles with an embedded lineage snapshot use it to resolve
    source manifests whose original external paths are unavailable.  When an
    explicit ``root`` directory carries ``lineage-snapshot.json`` (for example
    a directory exported via ``verify-bundle --extract-lineage DIR``), the
    directory is loaded as an offline snapshot root with the same indexed-only
    resolution semantics; a plain directory without the index keeps legacy
    relative/basename probing.

    ``expected_lineage_pins`` is a normalized list from
    :func:`normalize_expected_lineage_pins`; when non-empty every followed
    ancestor manifest must match one pin and every pin must be used.
    """
    pins = list(expected_lineage_pins or [])
    ctx: dict[str, Any] = {
        "root": root,
        "root_display": str(root) if root is not None else None,
        "max_depth": max_depth,
        "sources": [],
        "errors": [],
        "warnings": [],
        "stack": [],
        "source_index": dict(source_index) if source_index is not None else None,
        "source_index_kind": "bundle" if source_index is not None else None,
        "root_snapshot": False,
        "lineage_pin_states": None,
        "lineage_pin_errors": [],
        "lineage_pinning_finalized": False,
    }
    if pins:
        ctx["lineage_pin_states"] = [
            {
                "expected_manifest_sha256": pin["manifest_sha256"],
                "expected_key_id": pin["key_id"],
                "matched": False,
                "locations": [],
                "actual_key_id": None,
                "sha256_matches": False,
                "key_id_matches": None,
                "errors": [],
            }
            for pin in pins
        ]
    if root is not None and source_index is None:
        present, root_index, snapshot_errors = load_lineage_root_snapshot(root)
        if present:
            ctx["root_snapshot"] = True
            ctx["source_index"] = dict(root_index) if root_index is not None else {}
            ctx["source_index_kind"] = "root_snapshot"
            for err in snapshot_errors:
                ctx["errors"].append(f"来源链快照目录校验失败：{err}")
    return ctx


def _finalize_lineage_pinning(ctx: dict[str, Any]) -> None:
    """Record unused pins and pin states that never completed verification."""
    states = ctx.get("lineage_pin_states")
    if states is None or ctx.get("lineage_pinning_finalized"):
        return
    ctx["lineage_pinning_finalized"] = True
    for state in states:
        if state.get("matched"):
            continue
        if state.get("sha256_matches"):
            if not state.get("errors"):
                message = "来源清单固定校验未完成（来源清单校验失败）"
                state["errors"].append(message)
                ctx["lineage_pin_errors"].append(message)
            continue
        message = (
            "来源链固定值未匹配任何来源清单"
            f"（manifest_sha256={state['expected_manifest_sha256']}）"
        )
        state["errors"].append(message)
        full = f"来源链固定失败：{message}"
        if full not in ctx["lineage_pin_errors"]:
            ctx["lineage_pin_errors"].append(full)
        if full not in ctx["errors"]:
            ctx["errors"].append(full)


def _lineage_pinning_report(ctx: dict[str, Any]) -> dict[str, Any]:
    states = ctx.get("lineage_pin_states") or []
    matched_locations = {
        location
        for state in states
        if state.get("matched")
        for location in state.get("locations", [])
    }
    unmatched_sources: list[dict[str, Any]] = []
    matched_sources = 0
    for entry in ctx.get("sources", []):
        if not isinstance(entry, dict):
            continue
        location = entry.get("location")
        if location in matched_locations:
            matched_sources += 1
        else:
            unmatched_sources.append(
                {
                    "location": location,
                    "actual_manifest_sha256": entry.get("actual_manifest_sha256"),
                }
            )
    pins = [
        {
            "expected_manifest_sha256": state["expected_manifest_sha256"],
            "expected_key_id": state["expected_key_id"],
            "matched": bool(state["matched"]),
            "locations": list(state["locations"]),
            "actual_key_id": state["actual_key_id"],
            "sha256_matches": bool(state["sha256_matches"]),
            "key_id_matches": state["key_id_matches"],
            "errors": list(state["errors"]),
        }
        for state in states
    ]
    return {
        "enabled": True,
        "pins": pins,
        "checked_sources": len(ctx.get("sources", [])),
        "matched_sources": matched_sources,
        "unmatched_sources": unmatched_sources,
        "errors": list(ctx.get("lineage_pin_errors", [])),
    }


def lineage_report(ctx: dict[str, Any]) -> dict[str, Any]:
    """Return the JSON-serializable lineage section for the root report."""
    _finalize_lineage_pinning(ctx)
    sources = ctx["sources"]
    report = {
        "enabled": True,
        "root": ctx["root_display"],
        "max_depth": ctx["max_depth"],
        "checked": len(sources),
        "verified": sum(1 for entry in sources if entry.get("ok") is True),
        "errors": list(ctx["errors"]),
        "sources": sources,
    }
    if ctx.get("root_snapshot") is True:
        report["root_snapshot"] = True
    if ctx.get("lineage_pin_states") is not None:
        report["pinning"] = _lineage_pinning_report(ctx)
    return report


def _add_warning(ctx: dict[str, Any], message: str) -> None:
    if message not in ctx["warnings"]:
        ctx["warnings"].append(message)


def _candidate_paths(
    stored: str, manifest_dir: Path, root: Path | None
) -> list[Path]:
    """Deterministic path candidates for a provenance ``manifest`` value."""
    candidates: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        try:
            resolved = path.resolve()
        except OSError:  # pragma: no cover - defensive
            resolved = path.absolute()
        key = str(resolved)
        if key not in seen:
            seen.add(key)
            candidates.append(resolved)

    stored_path = Path(stored)
    pure = PurePosixPath(stored.replace("\\", "/"))
    basename = pure.name or stored_path.name
    has_backslash = "\\" in stored

    if root is not None:
        root_resolved = root.resolve()
        if not pure.is_absolute() and not has_backslash:
            if all(part not in {"", ".", ".."} for part in pure.parts):
                candidate = (root_resolved / pure).resolve()
                try:
                    candidate.relative_to(root_resolved)
                except ValueError:
                    pass
                else:
                    add(candidate)
        add(root_resolved / basename)
        return candidates

    if pure.is_absolute() or stored_path.is_absolute():
        add(stored_path)
    else:
        if not has_backslash and all(
            part not in {"", ".", ".."} for part in pure.parts
        ):
            add(Path.cwd() / pure)
            add(manifest_dir / pure)
        else:
            add(Path.cwd() / stored_path)
        add(stored_path)
    add(manifest_dir / basename)
    return candidates


def _summarize_messages(messages: list[str], limit: int = 3) -> str:
    cleaned = [str(item) for item in messages if str(item).strip()]
    if not cleaned:
        return ""
    shown = "；".join(cleaned[:limit])
    if len(cleaned) > limit:
        shown += f"（等 {len(cleaned)} 项）"
    return shown


def _record_entry(
    ctx: dict[str, Any],
    entry: dict[str, Any],
    *,
    location: str,
    entry_errors: list[str],
    already_in_ctx: list[str] | None = None,
    already_listed: bool = False,
) -> None:
    """Finalize one source entry, appending only entry-level errors to ctx."""
    entry["errors"] = list(entry_errors)
    if already_in_ctx:
        entry["errors"].extend(already_in_ctx)
    entry["ok"] = not entry["errors"]
    if not already_listed:
        ctx["sources"].append(entry)
    if not entry["ok"]:
        for message in entry_errors:
            full = f"{location}：{message}"
            if full not in ctx["errors"]:
                ctx["errors"].append(full)


def _new_entry(
    *, location: str, role: str, depth: int, stored: Any, expected_sha: Any
) -> dict[str, Any]:
    return {
        "location": location,
        "role": role,
        "depth": depth,
        "stored_manifest": stored if isinstance(stored, str) else None,
        "resolved_manifest": None,
        "expected_manifest_sha256": (
            expected_sha if isinstance(expected_sha, str) else None
        ),
        "actual_manifest_sha256": None,
        "manifest_type": None,
        "run_id": None,
        "status": None,
        "ok": False,
        "errors": [],
    }


def check_manifest_lineage(
    manifest: dict[str, Any],
    manifest_path: Path,
    manifest_dir: Path,
    *,
    signing_key: bytes | str | None,
    require_lineage_signature: bool,
    ctx: dict[str, Any],
    depth: int,
    location_prefix: str,
) -> None:
    """Check any baseline/retest provenance attached to a CI manifest."""
    for key, role in (("baseline_manifest", "baseline"), ("retest_manifest", "retest")):
        raw = manifest.get(key)
        if raw is None or not isinstance(raw, dict):
            continue
        location = f"{location_prefix}.{key}" if location_prefix else key
        _check_source(
            raw,
            role=role,
            location=location,
            manifest_dir=manifest_dir,
            signing_key=signing_key,
            require_lineage_signature=require_lineage_signature,
            ctx=ctx,
            depth=depth + 1,
        )


def _check_source(
    provenance: dict[str, Any],
    *,
    role: str,
    location: str,
    manifest_dir: Path,
    signing_key: bytes | str | None,
    require_lineage_signature: bool,
    ctx: dict[str, Any],
    depth: int,
) -> None:
    stored = provenance.get("manifest")
    expected_sha = provenance.get("manifest_sha256")
    entry = _new_entry(
        location=location, role=role, depth=depth, stored=stored, expected_sha=expected_sha
    )
    entry_errors: list[str] = []

    if not isinstance(stored, str) or not stored.strip():
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=["来源溯源缺少合法的 manifest 路径，无法跟随"],
        )
        return
    if not isinstance(expected_sha, str) or not _SHA256_RE.match(expected_sha):
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=["来源溯源 manifest_sha256 非法，无法跟随"],
        )
        return
    if depth > int(ctx["max_depth"]):
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=[f"来源链深度超过上限 {ctx['max_depth']}（depth={depth}）"],
        )
        return

    source_index = ctx.get("source_index")
    if source_index is not None:
        indexed = source_index.get(expected_sha)
        if indexed is None:
            snapshot_label = (
                "内嵌来源链快照"
                if ctx.get("source_index_kind") == "bundle"
                else "来源链快照目录"
            )
            _record_entry(
                ctx,
                entry,
                location=location,
                entry_errors=[
                    f"{snapshot_label}缺少来源清单"
                    f"（manifest_sha256={expected_sha}）"
                ],
            )
            return
        indexed_path = Path(indexed).resolve()
        resolved = indexed_path if indexed_path.is_file() else None
        candidates = [indexed_path]
    else:
        candidates = _candidate_paths(stored, manifest_dir, ctx.get("root"))
        resolved = next((path for path in candidates if path.is_file()), None)
    if resolved is None:
        tried = "、".join(str(path) for path in candidates) or str(manifest_dir)
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=[f"来源清单不存在（已尝试：{tried}）"],
        )
        return
    entry["resolved_manifest"] = str(resolved)

    try:
        raw_bytes = resolved.read_bytes()
    except OSError as exc:
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=[f"来源清单无法读取：{exc}"],
        )
        return
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    entry["actual_manifest_sha256"] = actual_sha
    if actual_sha != expected_sha:
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=[
                "来源清单 SHA-256 与溯源不一致"
                f"（期望 {expected_sha}，实际 {actual_sha}）"
            ],
        )
        return

    pin_states = ctx.get("lineage_pin_states")
    pin_state: dict[str, Any] | None = None
    if pin_states is not None:
        pin_state = next(
            (
                state
                for state in pin_states
                if state["expected_manifest_sha256"] == actual_sha
            ),
            None,
        )
        if pin_state is None:
            message = f"来源清单未被外部固定（manifest_sha256={actual_sha}）"
            entry_errors.append(message)
            full = f"{location}：{message}"
            if full not in ctx["lineage_pin_errors"]:
                ctx["lineage_pin_errors"].append(full)
        else:
            pin_state["sha256_matches"] = True
            if location not in pin_state["locations"]:
                pin_state["locations"].append(location)

    stack_key = (str(resolved), expected_sha)
    if stack_key in ctx["stack"]:
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=["来源链出现循环引用"],
        )
        return

    from .verification import verify_manifest

    ctx["sources"].append(entry)
    err_start = len(ctx["errors"])
    try:
        nested = verify_manifest(
            resolved,
            signing_key=signing_key,
            require_signature=require_lineage_signature,
            check_lineage=True,
            lineage_root=ctx.get("root"),
            require_lineage_signature=require_lineage_signature,
            lineage_max_depth=int(ctx["max_depth"]),
            _lineage_ctx=ctx,
            _lineage_depth=depth,
            _lineage_location_prefix=location,
        )
    except OSError as exc:
        _record_entry(
            ctx,
            entry,
            location=location,
            entry_errors=[f"来源清单无法校验：{exc}"],
            already_listed=True,
        )
        return
    nested_lineage_errors = ctx["errors"][err_start:]

    entry["manifest_type"] = nested.get("manifest_type")
    entry["run_id"] = nested.get("run_id")
    entry["status"] = nested.get("status")

    if pin_states is not None and pin_state is not None:
        sig_info = nested.get("signature")
        sig_info = sig_info if isinstance(sig_info, dict) else {}
        actual_key = sig_info.get("key_id")
        expected_key = pin_state["expected_key_id"]
        if isinstance(actual_key, str) and actual_key.strip():
            pin_state["actual_key_id"] = actual_key.strip()
        if expected_key is None:
            pin_state["matched"] = True
        else:
            key_message: str | None = None
            if not sig_info.get("present"):
                pin_state["key_id_matches"] = False
                key_message = (
                    "来源清单缺少签名，无法匹配固定的 key_id"
                    f"（期望 {expected_key}）"
                )
            elif not isinstance(actual_key, str) or not actual_key.strip():
                pin_state["key_id_matches"] = False
                key_message = (
                    "来源清单签名缺少可比较的 key_id"
                    f"（期望 {expected_key}）"
                )
            elif sig_info.get("verified") is not True:
                pin_state["key_id_matches"] = False
                if sig_info.get("verified") is None:
                    key_message = (
                        "来源清单签名未验证，无法匹配固定的 key_id"
                        f"（期望 {expected_key}）"
                    )
                else:
                    key_message = (
                        "来源清单签名校验失败，无法匹配固定的 key_id"
                        f"（期望 {expected_key}）"
                    )
            elif actual_key.strip().lower() != expected_key:
                pin_state["key_id_matches"] = False
                key_message = (
                    "来源清单签名 key_id 与固定值不一致"
                    f"（期望 {expected_key}，实际 {actual_key.strip().lower()}）"
                )
            else:
                pin_state["key_id_matches"] = True
                pin_state["matched"] = True
                pin_state["actual_key_id"] = actual_key.strip().lower()
            if key_message is not None:
                entry_errors.append(key_message)
                if key_message not in pin_state["errors"]:
                    pin_state["errors"].append(key_message)
                full = f"{location}：{key_message}"
                if full not in ctx["lineage_pin_errors"]:
                    ctx["lineage_pin_errors"].append(full)

    if nested.get("manifest_type") != "ci":
        entry_errors.append(
            f"来源清单必须是 CI manifest（实际：{nested.get('manifest_type')!r}）"
        )
    manifest_errors = [str(item) for item in nested.get("manifest_errors", [])]
    artifact_errors: list[str] = []
    for item in nested.get("artifact_errors", []):
        if isinstance(item, dict):
            msg = item.get("message") or item.get("kind") or "产物校验失败"
            loc = item.get("location")
            artifact_errors.append(f"{loc}: {msg}" if loc else str(msg))
        else:  # pragma: no cover - defensive
            artifact_errors.append(str(item))
    if manifest_errors:
        entry_errors.append(
            "来源清单校验失败：" + _summarize_messages(manifest_errors)
        )
    if artifact_errors:
        entry_errors.append(
            "来源清单产物校验失败：" + _summarize_messages(artifact_errors)
        )

    parsed: dict[str, Any] | None = None
    try:
        loaded = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(loaded, dict):
            parsed = loaded
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed = None

    if parsed is not None:
        for field in ("run_id", "status", "exit_code"):
            expected_value = provenance.get(field)
            actual_value = parsed.get(field)
            if actual_value != expected_value:
                entry_errors.append(
                    f"来源清单 {field} 与溯源不一致"
                    f"（期望 {expected_value!r}，实际 {actual_value!r}）"
                )

        artifacts = parsed.get("artifacts")
        merged_records = (
            artifacts.get("merged") if isinstance(artifacts, dict) else None
        )
        merged_report = provenance.get("merged_report")
        merged_sha = provenance.get("merged_sha256")
        matches = [
            record
            for record in (merged_records if isinstance(merged_records, list) else [])
            if isinstance(record, dict)
            and record.get("relative_path") == merged_report
            and record.get("sha256") == merged_sha
        ]
        if len(matches) != 1:
            entry_errors.append(
                "来源清单 artifacts.merged 中缺少与溯源 merged_report/merged_sha256 "
                "匹配的记录"
            )

        signature = nested.get("signature")
        sig_info = signature if isinstance(signature, dict) else {}
        source_present = bool(sig_info.get("present"))
        if source_present != provenance.get("signature_present"):
            entry_errors.append(
                "来源清单 signature_present 与溯源不一致"
                f"（期望 {provenance.get('signature_present')!r}，实际 {source_present!r}）"
            )
        source_key_id = sig_info.get("key_id") if source_present else None
        if source_present and source_key_id != provenance.get("signature_key_id"):
            entry_errors.append(
                "来源清单 signature_key_id 与溯源不一致"
                f"（期望 {provenance.get('signature_key_id')!r}，实际 {source_key_id!r}）"
            )
        if source_present:
            if signing_key is None:
                _add_warning(
                    ctx,
                    f"{location}：来源清单含签名但未提供签名密钥，签名未验证",
                )
            elif (
                provenance.get("signature_verified") is True
                and sig_info.get("verified") is not True
            ):
                entry_errors.append("来源清单 signature_verified 与当前验签结果不一致")

    # Child errors were already appended to ctx with their own locations;
    # they are copied into this entry for display but not appended again.
    if not nested.get("ok") and not entry_errors and not nested_lineage_errors:
        entry_errors.append("来源清单校验失败")

    _record_entry(
        ctx,
        entry,
        location=location,
        entry_errors=entry_errors,
        already_in_ctx=nested_lineage_errors,
        already_listed=True,
    )