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
import re
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

from .atomic import atomic_write_stream
from .lineage import DEFAULT_LINEAGE_MAX_DEPTH, LINEAGE_MAX_DEPTH_LIMIT
from .verification import verify_manifest

BUNDLE_MANIFEST_NAME = "manifest.json"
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
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    max_uncompressed_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
    max_entries: int = DEFAULT_MAX_BUNDLE_ENTRIES,
) -> dict[str, Any]:
    """Verify *manifest_path* and package it with all artifacts into a ZIP.

    Raises ``OSError`` when the manifest cannot be read, and ``BundleError``
    when the output conflicts with an input file, lineage options are invalid
    or archive limits are exceeded.  Manifest/artifact/signature/lineage
    verification failures are returned as ``{"ok": False, ...}`` without
    writing or replacing the output file.
    """
    if (
        isinstance(max_uncompressed_bytes, bool)
        or not isinstance(max_uncompressed_bytes, int)
        or max_uncompressed_bytes <= 0
    ):
        raise BundleError("max_uncompressed_bytes 必须是正整数")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
        raise BundleError("max_entries 必须是正整数")
    lineage_root = _validate_lineage_options(
        check_lineage=bool(check_lineage),
        lineage_root=lineage_root,
        require_lineage_signature=bool(require_lineage_signature),
        lineage_max_depth=lineage_max_depth,
    )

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
    )
    if not manifest_report["ok"]:
        return _failed_creation_report(manifest_report, [])

    manifest_bytes = manifest_path.read_bytes()
    if hashlib.sha256(manifest_bytes).hexdigest() != manifest_report["manifest_sha256"]:
        return _failed_creation_report(manifest_report, ["打包期间 manifest 内容发生变化，未生成 bundle"])

    entries = _plan_bundle_entries(manifest_path, manifest_report)
    total_uncompressed = len(manifest_bytes) + sum(e["size"] for e in entries)
    if 1 + len(entries) > max_entries:
        raise BundleError(f"bundle 条目数超过上限（{1 + len(entries)} > {max_entries}）")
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
    if output_path.exists() and output_path.is_dir():
        raise BundleError(f"输出路径是目录：{output_path}")

    digest_state: dict[str, Any] = {}

    def _write_zip(fh) -> None:
        with zipfile.ZipFile(
            fh, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9, allowZip64=True
        ) as zf:
            zf.writestr(_zip_info(BUNDLE_MANIFEST_NAME), manifest_bytes)
            for entry in entries:
                info = _zip_info(entry["name"])
                digest = hashlib.sha256()
                count = 0
                with entry["source"].open("rb") as src, zf.open(info, "w") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        count += len(chunk)
                        digest.update(chunk)
                        dst.write(chunk)
                if count != entry["size"] or digest.hexdigest() != entry["sha256"]:
                    raise _BundleSourceChanged(
                        f"打包期间产物发生变化：{entry['name']}（大小或 SHA-256 与 manifest 不一致）"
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


def verify_bundle(
    bundle_path: str | Path,
    *,
    expected_sha256: str | None = None,
    require_status: str | None = None,
    allow_running: bool = False,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    max_uncompressed_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
    max_entries: int = DEFAULT_MAX_BUNDLE_ENTRIES,
) -> dict[str, Any]:
    """Safely verify a ZIP bundle and its embedded manifest/artifacts.

    Raises ``OSError`` when the bundle file cannot be read and ``ValueError``
    for an invalid ``expected_sha256`` or lineage options.  Corrupt archives,
    unsafe entries, hash mismatches, manifest errors, signature failures and
    lineage failures are reported in the returned structured report
    (``ok == False``).
    """
    if (
        isinstance(max_uncompressed_bytes, bool)
        or not isinstance(max_uncompressed_bytes, int)
        or max_uncompressed_bytes <= 0
    ):
        raise ValueError("max_uncompressed_bytes 必须是正整数")
    if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries <= 0:
        raise ValueError("max_entries 必须是正整数")
    lineage_root = _validate_lineage_options(
        check_lineage=bool(check_lineage),
        lineage_root=lineage_root,
        require_lineage_signature=bool(require_lineage_signature),
        lineage_max_depth=lineage_max_depth,
    )
    normalized_expected = (
        normalize_expected_sha256(expected_sha256) if expected_sha256 is not None else None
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

            manifest_report = verify_manifest(
                root / BUNDLE_MANIFEST_NAME,
                artifact_root=root,
                require_status=require_status,
                allow_running=allow_running,
                signing_key=signing_key,
                require_signature=require_signature,
                check_lineage=bool(check_lineage),
                lineage_root=lineage_root,
                require_lineage_signature=bool(require_lineage_signature),
                lineage_max_depth=int(lineage_max_depth),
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

            report["entries"] = entries_meta
            report["manifest"] = manifest_report
            report["manifest_type"] = manifest_report.get("manifest_type")
            report["run_id"] = manifest_report["run_id"]
            report["status"] = manifest_report["status"]
            report["checked"] = manifest_report["checked"]
            report["passed"] = manifest_report["passed"]
            report["failed"] = manifest_report["failed"]
            report["signature"] = manifest_report["signature"]
            report["warnings"] = list(manifest_report.get("warnings", []))
            lineage = manifest_report.get("lineage")
            if isinstance(lineage, dict):
                report["lineage"] = lineage
            report["ok"] = not report["bundle_errors"] and bool(manifest_report["ok"])
            return report