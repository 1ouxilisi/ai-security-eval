"""Portable CI artifact bundles and safe offline verification.

A bundle is a deterministic ZIP archive containing:

* ``manifest.json`` — the exact bytes of a verified CI manifest (including any
  embedded HMAC signature);
* every artifact referenced by the manifest, stored at its portable
  ``relative_path`` (or basename for legacy manifests without one).

Creating a bundle re-verifies the manifest and every artifact first, then
re-hashes each artifact while streaming it into the archive so a file changed
mid-packaging cannot silently produce an inconsistent bundle.  Verification
extracts entries into a private temporary directory only after strict archive
validation (no path traversal, symlinks, duplicates, encryption, unsupported
compression, or unreasonable entry counts/uncompressed sizes) and then runs the
same ``verify_manifest`` rules against the extracted content.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

from .atomic import atomic_write_stream
from .lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    LINEAGE_MAX_DEPTH_LIMIT,
    normalize_expected_lineage_pins,
)
from .verification import (
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    verify_manifest,
)

BUNDLE_MANIFEST_NAME = "manifest.json"
BUNDLE_LINEAGE_INDEX_NAME = "lineage-snapshot.json"
BUNDLE_LINEAGE_PREFIX = "lineage/"
BUNDLE_LINEAGE_SOURCES_PREFIX = "lineage/sources/"
BUNDLE_LINEAGE_SNAPSHOT_SCHEMA = "aisec-lineage-snapshot/1"
DEFAULT_MAX_BUNDLE_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_BUNDLE_ENTRIES = 1024
_BUNDLE_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class BundleError(ValueError):
    """Raised when a bundle cannot be created (configuration/conflict/limit)."""


class _BundleSourceChanged(RuntimeError):
    """Artifact bytes no longer match the manifest after verification."""


class _BundleLimitError(RuntimeError):
    """Archive content exceeded verification limits while extracting."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1]


def normalize_expected_sha256(value: str) -> str:
    """Validate and normalize an expected bundle SHA-256 digest."""
    if not isinstance(value, str):
        raise ValueError("expected_sha256 必须是字符串")
    normalized = value.strip().lower()
    if normalized.startswith("sha256:"):
        normalized = normalized[7:].strip()
    if not _SHA256_RE.match(normalized):
        raise ValueError("SHA-256 必须是 64 位十六进制字符串")
    return normalized


def _validate_bundle_name(name: str) -> str | None:
    """Return an error message if a ZIP entry name is unsafe."""
    if not isinstance(name, str) or not name:
        return "bundle 条目名不能为空"
    if "\x00" in name:
        return f"bundle 条目名包含 NUL 字符：{name!r}"
    if name.endswith("/") or name.endswith("\\"):
        return f"bundle 不允许目录条目：{name!r}"
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return f"bundle 条目路径非法：{name!r}"
    pure = PurePosixPath(name)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return f"bundle 条目路径越界或包含非法路径段：{name!r}"
    return None


def _zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=_BUNDLE_ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = (0o100644 & 0xFFFF) << 16
    return info


def _failed_creation_report(manifest_report: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    report = {
        "ok": False,
        "bundle": None,
        "bundle_size": None,
        "bundle_sha256": None,
        "manifest_sha256": manifest_report.get("manifest_sha256"),
        "manifest_type": manifest_report.get("manifest_type"),
        "run_id": manifest_report.get("run_id"),
        "status": manifest_report.get("status"),
        "entry_count": 0,
        "entries": [],
        "bundle_errors": list(errors),
        "warnings": list(manifest_report.get("warnings", [])),
        "signature": manifest_report.get("signature"),
        "manifest_report": manifest_report,
    }
    lineage = manifest_report.get("lineage")
    if isinstance(lineage, dict):
        report["lineage"] = lineage
    key_revocation = manifest_report.get("key_revocation")
    if isinstance(key_revocation, dict):
        report["key_revocation"] = key_revocation
    return report


def _validate_lineage_options(
    *,
    check_lineage: bool,
    lineage_root: str | Path | None,
    require_lineage_signature: bool,
    lineage_max_depth: int,
) -> Path | None:
    if lineage_root is not None and not check_lineage:
        raise BundleError("lineage_root 需要同时启用 check_lineage")
    if require_lineage_signature and not check_lineage:
        raise BundleError("require_lineage_signature 需要同时启用 check_lineage")
    if (
        isinstance(lineage_max_depth, bool)
        or not isinstance(lineage_max_depth, int)
        or not (1 <= lineage_max_depth <= LINEAGE_MAX_DEPTH_LIMIT)
    ):
        raise BundleError(
            f"lineage_max_depth 必须在 1..{LINEAGE_MAX_DEPTH_LIMIT} 之间"
        )
    root = Path(lineage_root) if lineage_root is not None else None
    if root is not None and not root.is_dir():
        raise BundleError(f"lineage_root 不是目录：{root}")
    return root


def _snapshot_artifact_name(artifact: dict[str, Any]) -> str:
    rel = artifact.get("relative_path")
    if isinstance(rel, str) and rel.strip():
        if "\\" in rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
            raise BundleError(f"来源产物 relative_path 非法：{rel!r}")
        pure = PurePosixPath(rel)
        if (
            pure.is_absolute()
            or not pure.parts
            or any(part in {"", ".", ".."} for part in pure.parts)
        ):
            raise BundleError(f"来源产物 relative_path 非法：{rel!r}")
        name = pure.as_posix()
    else:
        name = _basename(str(artifact.get("path") or artifact.get("resolved_path") or ""))
    err = _validate_bundle_name(name)
    if err:
        raise BundleError(f"来源产物路径非法：{err}")
    return name


def _build_lineage_snapshot(
    manifest_report: dict[str, Any],
    *,
    signing_key: bytes | str | None,
) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
    """Collect verified external lineage sources into a deterministic snapshot."""
    lineage = manifest_report.get("lineage")
    raw_sources = lineage.get("sources") if isinstance(lineage, dict) else None
    if not isinstance(raw_sources, list):
        raise BundleError("内嵌来源链快照缺少 lineage.sources 报告")
    plans: list[dict[str, Any]] = []
    snapshot_files: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for source in raw_sources:
        if not isinstance(source, dict) or source.get("ok") is not True:
            raise BundleError("来源链存在未通过校验的来源，无法内嵌快照")
        expected_sha = source.get("expected_manifest_sha256")
        resolved_raw = source.get("resolved_manifest")
        if (
            not isinstance(expected_sha, str)
            or not _SHA256_RE.match(expected_sha)
            or not isinstance(resolved_raw, str)
        ):
            raise BundleError("来源链报告缺少已解析的来源清单路径或 SHA-256")
        if expected_sha in seen_hashes:
            continue
        seen_hashes.add(expected_sha)
        src_path = Path(resolved_raw)
        if not src_path.is_file():
            raise BundleError(f"内嵌来源链快照找不到来源清单：{src_path}")
        manifest_bytes = src_path.read_bytes()
        if hashlib.sha256(manifest_bytes).hexdigest() != expected_sha:
            raise BundleError(f"内嵌来源链快照期间来源清单发生变化：{src_path}")
        src_report = verify_manifest(src_path, signing_key=signing_key)
        if not src_report.get("ok"):
            raise BundleError(f"来源清单二次校验失败，无法内嵌快照：{src_path}")

        source_id = f"{len(plans) + 1:04d}"
        prefix = f"{BUNDLE_LINEAGE_SOURCES_PREFIX}{source_id}/"
        manifest_name = prefix + BUNDLE_MANIFEST_NAME
        files_by_name: dict[str, dict[str, Any]] = {
            manifest_name: {
                "path": manifest_name,
                "size": len(manifest_bytes),
                "sha256": expected_sha,
            }
        }
        payload_by_name: dict[str, dict[str, Any]] = {
            manifest_name: {
                "name": manifest_name,
                "source": src_path.resolve(),
                "size": len(manifest_bytes),
                "sha256": expected_sha,
            }
        }
        for artifact in src_report.get("artifacts", []):
            if artifact.get("status") != "ok" or not artifact.get("resolved_path"):
                raise BundleError("来源清单包含未通过校验的产物，无法内嵌快照")
            rel = _snapshot_artifact_name(artifact)
            if rel == BUNDLE_MANIFEST_NAME:
                raise BundleError(f"来源产物与来源清单保留名冲突：{rel}")
            name = prefix + rel
            src = Path(artifact["resolved_path"]).resolve()
            size = artifact.get("expected_size")
            sha = artifact.get("expected_sha256")
            if (
                isinstance(size, bool)
                or not isinstance(size, int)
                or size < 0
                or not isinstance(sha, str)
                or not _SHA256_RE.match(sha)
            ):
                raise BundleError(f"来源产物记录缺少合法大小或 SHA-256：{name}")
            existing = files_by_name.get(name)
            if existing is not None:
                if (
                    existing["size"] != size
                    or existing["sha256"] != sha
                    or payload_by_name[name]["source"] != src
                ):
                    raise BundleError(f"多个来源产物映射到同一快照路径：{name}")
                continue
            files_by_name[name] = {"path": name, "size": size, "sha256": sha}
            payload_by_name[name] = {
                "name": name,
                "source": src,
                "size": size,
                "sha256": sha,
            }
        ordered_names = sorted(files_by_name)
        snapshot_files.extend(payload_by_name[name] for name in ordered_names)
        role = source.get("role")
        if role not in ("baseline", "retest"):
            raise BundleError(f"来源链报告 role 非法：{role!r}")
        depth = source.get("depth")
        if (
            isinstance(depth, bool)
            or not isinstance(depth, int)
            or not (1 <= depth <= LINEAGE_MAX_DEPTH_LIMIT)
        ):
            raise BundleError(f"来源链报告 depth 非法：{depth!r}")
        stored = source.get("stored_manifest")
        if not isinstance(stored, str) or not stored.strip():
            raise BundleError("来源链报告缺少 stored_manifest")
        plans.append(
            {
                "id": source_id,
                "role": role,
                "depth": depth,
                "stored_manifest": stored,
                "manifest_path": manifest_name,
                "manifest_sha256": expected_sha,
                "files": [files_by_name[name] for name in ordered_names],
            }
        )
    index = {
        "schema_version": BUNDLE_LINEAGE_SNAPSHOT_SCHEMA,
        "sources": plans,
    }
    index_bytes = (
        json.dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    snapshot_files.sort(key=lambda item: item["name"])
    return index, index_bytes, snapshot_files


def _plan_bundle_entries(
    manifest_path: Path,
    manifest_report: dict[str, Any],
) -> list[dict[str, Any]]:
    manifest_resolved = manifest_path.resolve()
    seen: dict[str, dict[str, Any]] = {}
    entries: list[dict[str, Any]] = []
    for artifact in manifest_report.get("artifacts", []):
        if artifact.get("status") != "ok" or not artifact.get("resolved_path"):
            raise BundleError("manifest 报告包含未通过校验的产物记录，无法打包")
        rel = artifact.get("relative_path")
        if isinstance(rel, str) and rel.strip():
            name = PurePosixPath(rel).as_posix()
        else:
            raw = artifact.get("path") or artifact["resolved_path"]
            name = _basename(raw)
        name_err = _validate_bundle_name(name)
        if name_err:
            raise BundleError(name_err)
        if name == BUNDLE_MANIFEST_NAME:
            raise BundleError(f"产物路径与保留条目冲突：{BUNDLE_MANIFEST_NAME}")
        source = Path(artifact["resolved_path"]).resolve()
        if source == manifest_resolved:
            raise BundleError("manifest 不应将自身作为产物条目")
        entry = {
            "name": name,
            "source": source,
            "size": artifact["expected_size"],
            "sha256": artifact["expected_sha256"],
        }
        existing = seen.get(name)
        if existing is not None:
            if (
                existing["source"] != source
                or existing["size"] != entry["size"]
                or existing["sha256"] != entry["sha256"]
            ):
                raise BundleError(
                    f"多个产物映射到同一 bundle 路径 {name!r}（旧版清单缺少 relative_path 时请避免同名产物）"
                )
            continue
        seen[name] = entry
        entries.append(entry)
    entries.sort(key=lambda item: item["name"])
    return entries


def create_bundle(
    manifest_path: str | Path,
    output_path: str | Path,
    *,
    artifact_root: str | Path | None = None,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    embed_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
    max_uncompressed_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
    max_entries: int = DEFAULT_MAX_BUNDLE_ENTRIES,
) -> dict[str, Any]:
    """Verify *manifest_path* and package it with all artifacts into a ZIP.

    Raises ``OSError`` when the manifest cannot be read, and ``BundleError``
    when the output conflicts with an input file, lineage options are invalid
    or archive limits are exceeded.  With ``embed_lineage=True`` (which
    requires ``check_lineage=True``) the verified external source manifests and
    all of their referenced artifacts are embedded under ``lineage/sources/``
    together with a deterministic ``lineage-snapshot.json`` index, so a bundle
    can later verify its lineage without access to the original source files.
    Manifest/artifact/signature/lineage verification failures are returned as
    ``{"ok": False, ...}`` without writing or replacing the output file.
    """
    if (
        isinstance(max_uncompressed_bytes, bool)
        or not isinstance(max_uncompressed_bytes, int)
        or max_uncompressed_bytes <= 0
    ):
        raise BundleError("max_uncompressed_bytes 必须是正整数")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
        raise BundleError("max_entries 必须是正整数")
    normalized_lineage_pins = normalize_expected_lineage_pins(expected_lineage_pins)
    if normalized_lineage_pins and not check_lineage:
        raise BundleError("expected_lineage_pins 需要同时启用 check_lineage")
    lineage_root = _validate_lineage_options(
        check_lineage=bool(check_lineage),
        lineage_root=lineage_root,
        require_lineage_signature=bool(require_lineage_signature),
        lineage_max_depth=lineage_max_depth,
    )
    if embed_lineage and not check_lineage:
        raise BundleError("embed_lineage 需要同时启用 check_lineage")

    manifest_path = Path(manifest_path)
    output_path = Path(output_path)
    manifest_report = verify_manifest(
        manifest_path,
        artifact_root=artifact_root,
        signing_key=signing_key,
        require_signature=require_signature,
        check_lineage=bool(check_lineage),
        lineage_root=lineage_root,
        require_lineage_signature=bool(require_lineage_signature),
        lineage_max_depth=int(lineage_max_depth),
        expected_lineage_pins=expected_lineage_pins,
    )
    if not manifest_report["ok"]:
        return _failed_creation_report(manifest_report, [])

    manifest_bytes = manifest_path.read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest_report["manifest_sha256"]:
        return _failed_creation_report(manifest_report, ["打包期间 manifest 内容发生变化，未生成 bundle"])

    entries = _plan_bundle_entries(manifest_path, manifest_report)
    snapshot_index: dict[str, Any] | None = None
    snapshot_bytes: bytes | None = None
    snapshot_files: list[dict[str, Any]] = []
    if embed_lineage:
        snapshot_index, snapshot_bytes, snapshot_files = _build_lineage_snapshot(
            manifest_report, signing_key=signing_key
        )
        for entry in entries:
            if entry["name"] == BUNDLE_LINEAGE_INDEX_NAME or entry["name"].startswith(
                BUNDLE_LINEAGE_PREFIX
            ):
                raise BundleError(f"产物路径与内嵌来源链保留名冲突：{entry['name']}")
    snapshot_entry_count = (
        0 if snapshot_index is None else 1 + len(snapshot_files)
    )
    total_entries = 1 + len(entries) + snapshot_entry_count
    total_uncompressed = len(manifest_bytes) + sum(e["size"] for e in entries)
    if snapshot_bytes is not None:
        total_uncompressed += len(snapshot_bytes) + sum(
            item["size"] for item in snapshot_files
        )
    if total_entries > max_entries:
        raise BundleError(f"bundle 条目数超过上限（{total_entries} > {max_entries}）")
    if total_uncompressed > max_uncompressed_bytes:
        raise BundleError(
            f"bundle 解压后大小超过上限（{total_uncompressed} > {max_uncompressed_bytes} 字节）"
        )

    output_resolved = output_path.resolve()
    manifest_resolved = manifest_path.resolve()
    if output_resolved == manifest_resolved:
        raise BundleError("输出路径不能覆盖 manifest 本身")
    for entry in entries:
        if output_resolved == entry["source"]:
            raise BundleError(f"输出路径不能覆盖产物文件：{entry['name']}")
    for item in snapshot_files:
        if output_resolved == item["source"]:
            raise BundleError(f"输出路径不能覆盖内嵌来源链文件：{item['name']}")
    if output_path.exists() and output_path.is_dir():
        raise BundleError(f"输出路径是目录：{output_path}")

    digest_state: dict[str, Any] = {}

    def _write_zip(fh) -> None:
        with zipfile.ZipFile(
            fh, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9, allowZip64=True
        ) as zf:
            zf.writestr(_zip_info(BUNDLE_MANIFEST_NAME), manifest_bytes)

            def _write_payload(
                name: str,
                source: Path,
                size: int,
                sha256: str,
                *,
                embedded: bool = False,
            ) -> None:
                info = _zip_info(name)
                digest = hashlib.sha256()
                count = 0
                with source.open("rb") as src, zf.open(info, "w") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        count += len(chunk)
                        digest.update(chunk)
                        dst.write(chunk)
                if count != size or digest.hexdigest() != sha256:
                    if embedded:
                        raise _BundleSourceChanged(
                            f"打包期间内嵌来源链文件发生变化：{name}（大小或 SHA-256 与快照不一致）"
                        )
                    raise _BundleSourceChanged(
                        f"打包期间产物发生变化：{name}（大小或 SHA-256 与 manifest 不一致）"
                    )

            for entry in entries:
                _write_payload(
                    entry["name"], entry["source"], entry["size"], entry["sha256"]
                )
            if snapshot_bytes is not None:
                zf.writestr(_zip_info(BUNDLE_LINEAGE_INDEX_NAME), snapshot_bytes)
            for item in snapshot_files:
                _write_payload(
                    item["name"],
                    item["source"],
                    item["size"],
                    item["sha256"],
                    embedded=True,
                )

    def _capture_temp(tmp_path: Path) -> None:
        digest_state["bundle_sha256"] = _sha256_file(tmp_path)
        digest_state["bundle_size"] = tmp_path.stat().st_size

    try:
        atomic_write_stream(output_path, _write_zip, before_replace=_capture_temp)
    except _BundleSourceChanged as exc:
        return _failed_creation_report(manifest_report, [str(exc)])

    result_entries = [
        {
            "name": BUNDLE_MANIFEST_NAME,
            "size": len(manifest_bytes),
            "sha256": manifest_report["manifest_sha256"],
        }
    ] + [
        {"name": entry["name"], "size": entry["size"], "sha256": entry["sha256"]}
        for entry in entries
    ]
    if snapshot_bytes is not None:
        result_entries.append(
            {
                "name": BUNDLE_LINEAGE_INDEX_NAME,
                "size": len(snapshot_bytes),
                "sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
            }
        )
        result_entries.extend(
            {
                "name": item["name"],
                "size": item["size"],
                "sha256": item["sha256"],
            }
            for item in snapshot_files
        )
    result: dict[str, Any] = {
        "ok": True,
        "bundle": str(output_path.resolve()),
        "bundle_size": digest_state["bundle_size"],
        "bundle_sha256": digest_state["bundle_sha256"],
        "manifest_sha256": manifest_report["manifest_sha256"],
        "manifest_type": manifest_report.get("manifest_type"),
        "run_id": manifest_report["run_id"],
        "status": manifest_report["status"],
        "entry_count": len(result_entries),
        "entries": result_entries,
        "bundle_errors": [],
        "warnings": list(manifest_report.get("warnings", [])),
        "signature": manifest_report["signature"],
        "manifest_report": manifest_report,
    }
    lineage = manifest_report.get("lineage")
    if isinstance(lineage, dict):
        result["lineage"] = lineage
    key_revocation = manifest_report.get("key_revocation")
    if isinstance(key_revocation, dict):
        result["key_revocation"] = key_revocation
    if snapshot_index is not None:
        result["lineage_snapshot"] = {
            "embedded": True,
            "schema_version": BUNDLE_LINEAGE_SNAPSHOT_SCHEMA,
            "source_count": len(snapshot_index["sources"]),
            "file_count": len(snapshot_files),
        }
    return result


def _validate_zip_entries(
    infos: list[zipfile.ZipInfo],
    *,
    max_entries: int,
    max_uncompressed_bytes: int,
) -> list[str]:
    errors: list[str] = []
    if not infos:
        return ["bundle 为空，缺少 manifest.json"]
    if len(infos) > max_entries:
        errors.append(f"bundle 条目数超过上限（{len(infos)} > {max_entries}）")
    names = [info.filename for info in infos]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        errors.append("bundle 包含重复条目：" + ", ".join(duplicates))
    declared_total = 0
    for info in infos:
        name = info.filename
        name_err = _validate_bundle_name(name)
        if name_err:
            errors.append(name_err)
        if info.is_dir():
            errors.append(f"bundle 不允许目录条目：{name!r}")
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode:
            file_type = stat.S_IFMT(mode)
            if file_type not in (0, stat.S_IFREG):
                if stat.S_ISLNK(mode):
                    errors.append(f"bundle 不允许符号链接条目：{name!r}")
                else:
                    errors.append(f"bundle 条目不是普通文件：{name!r}")
        if info.flag_bits & 0x1:
            errors.append(f"bundle 不允许加密条目：{name!r}")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            errors.append(f"bundle 条目使用了不支持的压缩方式：{name!r}")
        if info.file_size < 0:
            errors.append(f"bundle 条目大小非法：{name!r}")
        else:
            declared_total += info.file_size
    if declared_total > max_uncompressed_bytes:
        errors.append(
            f"bundle 声明的解压总大小超过上限（{declared_total} > {max_uncompressed_bytes} 字节）"
        )
    if BUNDLE_MANIFEST_NAME not in names:
        errors.append(f"bundle 缺少 {BUNDLE_MANIFEST_NAME}")
    return errors


def _validate_embedded_lineage_snapshot(
    root: Path,
    entries_meta: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any] | None, list[str], dict[str, Path], set[str]]:
    """Validate an embedded lineage snapshot and build its hash resolution index."""
    if BUNDLE_LINEAGE_INDEX_NAME not in entries_meta:
        return None, [], {}, set()
    info: dict[str, Any] = {
        "present": True,
        "used": False,
        "source_count": 0,
        "file_count": 0,
    }
    actual_snapshot_names = {
        name
        for name in entries_meta
        if name == BUNDLE_LINEAGE_INDEX_NAME or name.startswith(BUNDLE_LINEAGE_PREFIX)
    }
    errors: list[str] = []
    try:
        raw = (root / BUNDLE_LINEAGE_INDEX_NAME).read_bytes()
    except OSError as exc:
        return info, [f"内嵌来源链快照无法读取：{exc}"], {}, actual_snapshot_names
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return info, [f"内嵌来源链快照不是有效 JSON：{exc}"], {}, actual_snapshot_names
    if not isinstance(parsed, dict):
        return info, ["内嵌来源链快照顶层必须是 JSON 对象"], {}, actual_snapshot_names
    if set(parsed) != {"schema_version", "sources"}:
        errors.append("内嵌来源链快照顶层字段集合非法")
    if parsed.get("schema_version") != BUNDLE_LINEAGE_SNAPSHOT_SCHEMA:
        errors.append(
            "内嵌来源链快照 schema_version 非法"
            f"（期望 {BUNDLE_LINEAGE_SNAPSHOT_SCHEMA!r}，实际 {parsed.get('schema_version')!r}）"
        )
    sources = parsed.get("sources")
    if not isinstance(sources, list):
        errors.append("内嵌来源链快照 sources 必须是数组")
        sources = []
    info["source_count"] = len(sources)

    declared_paths: set[str] = set()
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    source_index: dict[str, Path] = {}
    source_keys = {
        "id",
        "role",
        "depth",
        "stored_manifest",
        "manifest_path",
        "manifest_sha256",
        "files",
    }
    file_keys = {"path", "size", "sha256"}

    for idx, source in enumerate(sources):
        label = f"内嵌来源链快照 sources[{idx}]"
        if not isinstance(source, dict):
            errors.append(f"{label} 必须是对象")
            continue
        if set(source) != source_keys:
            errors.append(f"{label} 字段集合非法")
            continue
        source_id = source.get("id")
        if not isinstance(source_id, str) or not re.fullmatch(r"[0-9]+", source_id):
            errors.append(f"{label} id 非法：{source_id!r}")
            continue
        if source_id in seen_ids:
            errors.append(f"{label} id 重复：{source_id}")
            continue
        seen_ids.add(source_id)
        prefix = f"{BUNDLE_LINEAGE_SOURCES_PREFIX}{source_id}/"
        manifest_path = source.get("manifest_path")
        if manifest_path != prefix + BUNDLE_MANIFEST_NAME:
            errors.append(f"{label} manifest_path 非法：{manifest_path!r}")
            continue
        role = source.get("role")
        if role not in ("baseline", "retest"):
            errors.append(f"{label} role 非法：{role!r}")
            continue
        depth = source.get("depth")
        if (
            isinstance(depth, bool)
            or not isinstance(depth, int)
            or not (1 <= depth <= LINEAGE_MAX_DEPTH_LIMIT)
        ):
            errors.append(f"{label} depth 非法：{depth!r}")
            continue
        stored = source.get("stored_manifest")
        if not isinstance(stored, str) or not stored.strip():
            errors.append(f"{label} stored_manifest 非法")
            continue
        manifest_sha = source.get("manifest_sha256")
        if not isinstance(manifest_sha, str) or not _SHA256_RE.match(manifest_sha):
            errors.append(f"{label} manifest_sha256 非法：{manifest_sha!r}")
            continue
        files = source.get("files")
        if not isinstance(files, list) or not files:
            errors.append(f"{label} files 必须是非空数组")
            continue
        source_errors: list[str] = []
        manifest_ok = False
        for file_idx, item in enumerate(files):
            file_label = f"{label}.files[{file_idx}]"
            if not isinstance(item, dict) or set(item) != file_keys:
                source_errors.append(f"{file_label} 字段集合非法")
                continue
            path = item.get("path")
            size = item.get("size")
            sha = item.get("sha256")
            if not isinstance(path, str):
                source_errors.append(f"{file_label} path 非法")
                continue
            name_err = _validate_bundle_name(path)
            if name_err or not path.startswith(prefix):
                source_errors.append(f"{file_label} 路径非法或越出所属来源目录：{path!r}")
                continue
            if path in declared_paths:
                source_errors.append(f"内嵌来源链快照条目路径重复：{path}")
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
            declared_paths.add(path)
            meta = entries_meta.get(path)
            meta_matches = False
            if meta is None:
                source_errors.append(f"内嵌来源链快照缺少声明的条目：{path}")
            elif meta["size"] != size or meta["sha256"] != sha:
                source_errors.append(f"内嵌来源链快照条目与声明大小或 SHA-256 不一致：{path}")
            else:
                meta_matches = True
            if path == manifest_path and sha == manifest_sha and meta_matches:
                manifest_ok = True
        if not manifest_ok:
            source_errors.append(
                f"{label} 缺少与 manifest_sha256 一致的 manifest_path 条目"
            )
        duplicate_hash = manifest_sha in seen_hashes
        if duplicate_hash:
            source_errors.append(f"内嵌来源链快照包含重复的 manifest_sha256：{manifest_sha}")
        seen_hashes.add(manifest_sha)
        if source_errors:
            errors.extend(source_errors)
        if manifest_ok and not duplicate_hash:
            source_index[manifest_sha] = (root / manifest_path).resolve()

    expected_names = {BUNDLE_LINEAGE_INDEX_NAME} | declared_paths
    extra = sorted(actual_snapshot_names - expected_names)
    if extra:
        errors.append("内嵌来源链快照包含未声明的条目：" + ", ".join(extra))
    missing = sorted(path for path in expected_names if path not in entries_meta)
    if missing:
        errors.append("内嵌来源链快照缺少条目：" + ", ".join(missing))
    info["file_count"] = len(declared_paths)
    return info, errors, source_index, actual_snapshot_names | declared_paths


def _extract_embedded_lineage_snapshot(
    source_root: Path,
    snapshot_names: set[str],
    target: str | Path,
    *,
    source_count: int,
) -> dict[str, Any]:
    """Atomically materialize verified embedded snapshot entries into ``target``.

    Files are copied into a temporary sibling directory first and renamed into
    place only after every entry has been written and fsynced, so a failure or
    an existing target never leaves a partially extracted snapshot behind.
    """
    target_path = Path(target).resolve()
    parent = target_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    stage: Path | None = Path(
        tempfile.mkdtemp(prefix=f".{target_path.name}.extract-", dir=str(parent))
    )
    try:
        for rel_name in sorted(snapshot_names):
            src = source_root / PurePosixPath(rel_name)
            dst = stage / PurePosixPath(rel_name)
            dst.parent.mkdir(parents=True, exist_ok=True)
            with src.open("rb") as rf, dst.open("wb") as wf:
                while True:
                    chunk = rf.read(1024 * 1024)
                    if not chunk:
                        break
                    wf.write(chunk)
                wf.flush()
                os.fsync(wf.fileno())
        if target_path.exists() or target_path.is_symlink():
            raise FileExistsError(f"目标已存在：{target_path}")
        os.rename(stage, target_path)
        stage = None
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    return {
        "directory": str(target_path),
        "source_count": source_count,
        "file_count": len(snapshot_names) - 1,
        "index_file": str(target_path / BUNDLE_LINEAGE_INDEX_NAME),
    }


def verify_bundle(
    bundle_path: str | Path,
    *,
    expected_sha256: str | None = None,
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
    extract_lineage: str | Path | None = None,
    max_uncompressed_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
    max_entries: int = DEFAULT_MAX_BUNDLE_ENTRIES,
) -> dict[str, Any]:
    """Safely verify a ZIP bundle and its embedded manifest/artifacts.

    ``expected_manifest_sha256`` and ``expected_manifest_key_id`` pin the
    embedded root manifest to values obtained out of band and are forwarded to
    :func:`aisec_eval.verification.verify_manifest`; pinning the key id implies
    a required, verifiable manifest signature under ``signing_key`` and only
    applies to the embedded top-level manifest, not recursively referenced
    lineage manifests.  When enabled, the pin detail is exposed both in the
    nested manifest report and as top-level ``manifest_pinning``.
    Raises ``OSError`` when the bundle file cannot be read and ``ValueError``
    for an invalid ``expected_sha256``, invalid manifest pin format or lineage
    options.  Corrupt archives,
    unsafe entries, hash mismatches, manifest errors, signature failures and
    lineage failures are reported in the returned structured report
    (``ok == False``).  When the archive carries a valid embedded lineage
    snapshot and ``check_lineage=True`` without an explicit ``lineage_root``,
    external source manifests are resolved from the embedded snapshot instead
    of the filesystem; an explicit ``lineage_root`` overrides it.  With
    ``extract_lineage=<dir>`` (requiring ``check_lineage=True`` and no
    explicit ``lineage_root``) a fully verified embedded snapshot is exported
    to a new directory that can be reused directly as an offline
    ``--lineage-root`` snapshot root.
    """
    if (
        isinstance(max_uncompressed_bytes, bool)
        or not isinstance(max_uncompressed_bytes, int)
        or max_uncompressed_bytes <= 0
    ):
        raise ValueError("max_uncompressed_bytes 必须是正整数")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
        raise ValueError("max_entries 必须是正整数")
    normalized_lineage_pins = normalize_expected_lineage_pins(expected_lineage_pins)
    if normalized_lineage_pins and not check_lineage:
        raise BundleError("expected_lineage_pins 需要同时启用 check_lineage")
    lineage_root = _validate_lineage_options(
        check_lineage=bool(check_lineage),
        lineage_root=lineage_root,
        require_lineage_signature=bool(require_lineage_signature),
        lineage_max_depth=lineage_max_depth,
    )
    extract_lineage_path = (
        Path(extract_lineage) if extract_lineage is not None else None
    )
    if extract_lineage_path is not None:
        if not check_lineage:
            raise BundleError("extract_lineage 需要同时启用 check_lineage")
        if lineage_root is not None:
            raise BundleError("extract_lineage 不能与 lineage_root 同时使用")
        if extract_lineage_path.exists() or extract_lineage_path.is_symlink():
            raise BundleError(f"extract_lineage 目标已存在：{extract_lineage_path}")
    normalized_expected = (
        normalize_expected_sha256(expected_sha256) if expected_sha256 is not None else None
    )
    normalized_pinned_manifest_sha256 = (
        normalize_expected_manifest_sha256(expected_manifest_sha256)
        if expected_manifest_sha256 is not None
        else None
    )
    normalized_pinned_manifest_key_id = (
        normalize_expected_manifest_key_id(expected_manifest_key_id)
        if expected_manifest_key_id is not None
        else None
    )

    bundle_path = Path(bundle_path)
    bundle_size = bundle_path.stat().st_size
    bundle_sha256 = _sha256_file(bundle_path)
    report: dict[str, Any] = {
        "ok": False,
        "bundle": str(bundle_path.resolve()),
        "bundle_size": bundle_size,
        "bundle_sha256": bundle_sha256,
        "expected_sha256": normalized_expected,
        "expected_sha256_match": None if normalized_expected is None else False,
        "entry_count": 0,
        "entries": [],
        "manifest_entry": BUNDLE_MANIFEST_NAME,
        "bundle_errors": [],
        "warnings": [],
        "manifest_type": None,
        "run_id": None,
        "status": None,
        "checked": 0,
        "passed": 0,
        "failed": 0,
        "signature": None,
        "manifest": None,
    }
    if normalized_expected is not None:
        if bundle_sha256 != normalized_expected:
            report["bundle_errors"].append(
                f"bundle SHA-256 不匹配（期望 {normalized_expected}，实际 {bundle_sha256}）"
            )
            return report
        report["expected_sha256_match"] = True

    try:
        zf = zipfile.ZipFile(bundle_path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as exc:
        report["bundle_errors"].append(f"bundle 不是有效的 ZIP 文件：{exc}")
        return report

    with zf:
        infos = zf.infolist()
        report["entry_count"] = len(infos)
        entry_errors = _validate_zip_entries(
            infos, max_entries=max_entries, max_uncompressed_bytes=max_uncompressed_bytes
        )
        if entry_errors:
            report["bundle_errors"].extend(entry_errors)
            return report

        entries_meta: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="aisec-bundle-") as tmp:
            root = Path(tmp).resolve()
            actual_total = 0
            try:
                for info in infos:
                    target = (root / PurePosixPath(info.filename)).resolve()
                    try:
                        target.relative_to(root)
                    except ValueError:
                        raise _BundleLimitError(f"bundle 条目路径越界：{info.filename!r}")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    digest = hashlib.sha256()
                    written = 0
                    with zf.open(info, "r") as src, target.open("wb") as dst:
                        while True:
                            chunk = src.read(1024 * 1024)
                            if not chunk:
                                break
                            written += len(chunk)
                            actual_total += len(chunk)
                            if written > info.file_size:
                                raise _BundleLimitError(
                                    f"bundle 条目实际大小超过声明大小：{info.filename!r}"
                                )
                            if actual_total > max_uncompressed_bytes:
                                raise _BundleLimitError(
                                    f"bundle 解压总大小超过上限（> {max_uncompressed_bytes} 字节）"
                                )
                            digest.update(chunk)
                            dst.write(chunk)
                    if written != info.file_size:
                        raise _BundleLimitError(
                            f"bundle 条目大小与声明不符：{info.filename!r}"
                        )
                    entries_meta.append({
                        "name": info.filename,
                        "size": written,
                        "sha256": digest.hexdigest(),
                    })
            except _BundleLimitError as exc:
                report["entries"] = entries_meta
                report["bundle_errors"].append(str(exc))
                return report
            except (
                zipfile.BadZipFile,
                zipfile.LargeZipFile,
                RuntimeError,
                EOFError,
                OSError,
                zlib.error,
            ) as exc:
                report["entries"] = entries_meta
                report["bundle_errors"].append(f"bundle 解压失败：{exc}")
                return report

            entries_meta_map = {item["name"]: item for item in entries_meta}
            (
                snapshot_info,
                snapshot_errors,
                snapshot_index,
                snapshot_names,
            ) = _validate_embedded_lineage_snapshot(root, entries_meta_map)
            if snapshot_info is not None:
                report["lineage_snapshot"] = snapshot_info
            if snapshot_errors:
                report["bundle_errors"].extend(snapshot_errors)
            use_embedded = bool(
                check_lineage
                and lineage_root is None
                and snapshot_info is not None
            )
            if snapshot_info is not None:
                snapshot_info["used"] = use_embedded

            manifest_report = verify_manifest(
                root / BUNDLE_MANIFEST_NAME,
                artifact_root=root,
                require_status=require_status,
                allow_running=allow_running,
                signing_key=signing_key,
                require_signature=require_signature,
                expected_manifest_sha256=normalized_pinned_manifest_sha256,
                expected_manifest_key_id=normalized_pinned_manifest_key_id,
                check_lineage=bool(check_lineage),
                lineage_root=lineage_root,
                require_lineage_signature=bool(require_lineage_signature),
                lineage_max_depth=int(lineage_max_depth),
                expected_lineage_pins=expected_lineage_pins,
                _lineage_source_index=snapshot_index if use_embedded else None,
            )
            archive_names = {info.filename for info in infos}
            manifest_file = (root / BUNDLE_MANIFEST_NAME).resolve()
            if manifest_report["manifest_errors"] == []:
                referenced = {BUNDLE_MANIFEST_NAME}
                references_self = False
                for artifact in manifest_report.get("artifacts", []):
                    resolved = artifact.get("resolved_path")
                    if not isinstance(resolved, str):
                        continue
                    resolved_path = Path(resolved).resolve()
                    if resolved_path == manifest_file:
                        references_self = True
                    try:
                        referenced.add(resolved_path.relative_to(root).as_posix())
                    except ValueError:
                        pass
                if references_self:
                    report["bundle_errors"].append("manifest 不应将自身作为产物条目引用")
                if snapshot_names:
                    overlap = sorted(referenced & snapshot_names)
                    if overlap:
                        report["bundle_errors"].append(
                            "bundle 根产物与内嵌来源链快照路径冲突：" + ", ".join(overlap)
                        )
                    referenced.update(snapshot_names)
                extra = sorted(archive_names - referenced)
                if extra:
                    report["bundle_errors"].append(
                        "bundle 包含 manifest 未引用的额外条目：" + ", ".join(extra)
                    )
                missing = sorted(
                    name for name in referenced - archive_names if name != BUNDLE_MANIFEST_NAME
                )
                if missing:
                    report["bundle_errors"].append(
                        "bundle 缺少 manifest 引用的产物：" + ", ".join(missing)
                    )

            bundle_virtual = f"{bundle_path.resolve()}!"
            manifest_report["manifest"] = bundle_virtual + BUNDLE_MANIFEST_NAME
            for artifact in manifest_report.get("artifacts", []):
                resolved = artifact.get("resolved_path")
                if isinstance(resolved, str):
                    try:
                        rel = Path(resolved).resolve().relative_to(root).as_posix()
                    except ValueError:
                        continue
                    artifact["resolved_path"] = bundle_virtual + rel
            embedded_lineage = manifest_report.get("lineage")
            if isinstance(embedded_lineage, dict):
                for source in embedded_lineage.get("sources", []):
                    if not isinstance(source, dict):
                        continue
                    resolved = source.get("resolved_manifest")
                    if isinstance(resolved, str):
                        try:
                            rel = Path(resolved).resolve().relative_to(root).as_posix()
                        except ValueError:
                            continue
                        source["resolved_manifest"] = bundle_virtual + rel

            report["entries"] = entries_meta
            report["manifest"] = manifest_report
            report["manifest_type"] = manifest_report.get("manifest_type")
            report["run_id"] = manifest_report["run_id"]
            report["status"] = manifest_report["status"]
            report["checked"] = manifest_report["checked"]
            report["passed"] = manifest_report["passed"]
            report["failed"] = manifest_report["failed"]
            report["signature"] = manifest_report["signature"]
            manifest_pinning = manifest_report.get("manifest_pinning")
            if isinstance(manifest_pinning, dict):
                report["manifest_pinning"] = manifest_pinning
            key_revocation = manifest_report.get("key_revocation")
            if isinstance(key_revocation, dict):
                report["key_revocation"] = key_revocation
            report["warnings"] = list(manifest_report.get("warnings", []))
            lineage = manifest_report.get("lineage")
            if isinstance(lineage, dict):
                report["lineage"] = lineage
            report["ok"] = not report["bundle_errors"] and bool(manifest_report["ok"])
            if extract_lineage_path is not None and report["ok"]:
                if snapshot_info is None or snapshot_info.get("used") is not True:
                    report["lineage_extract_errors"] = [
                        "bundle 不含可用的内嵌来源链快照，无法导出"
                    ]
                    report["ok"] = False
                else:
                    try:
                        report["lineage_extracted"] = (
                            _extract_embedded_lineage_snapshot(
                                root,
                                snapshot_names,
                                extract_lineage_path,
                                source_count=int(snapshot_info.get("source_count", 0)),
                            )
                        )
                    except (OSError, ValueError) as exc:
                        report["lineage_extract_errors"] = [
                            f"无法导出内嵌来源链快照：{exc}"
                        ]
                        report["ok"] = False
            return report