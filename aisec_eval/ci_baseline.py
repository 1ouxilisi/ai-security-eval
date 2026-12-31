"""Load a verified merged scan report from a previous CI manifest.

Two provenance-checked entry points share the same verification core:

* ``load_baseline_scan_from_manifest`` rejects partial (selective-retest)
  manifests and supplies a full-run baseline for ``ci --baseline-manifest``.
* ``load_retest_scan_from_manifest`` accepts any completed CI manifest
  (full or selective-retest) and returns the verified merged report bytes so
  ``ci --retest-from-manifest`` can safely build its retest plan and feed an
  immutable snapshot to the scan subprocess.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from .lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    LineagePinError,
    normalize_expected_lineage_pins,
)
from .models import ScanReport
from .verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    verify_manifest,
)


class CIBaselineError(ValueError):
    """Raised when a baseline/retest-source CI manifest cannot be verified or used."""


def _artifact_error_messages(report: dict[str, Any]) -> list[str]:
    messages: list[str] = []
    for err in report.get("artifact_errors", []):
        if isinstance(err, dict):
            msg = err.get("message") or err.get("kind") or "产物校验失败"
            location = err.get("location")
            messages.append(f"{location}: {msg}" if location else str(msg))
    return messages


def _safe_relative_path(rel: Any, manifest_dir: Path, role: str) -> Path:
    noun = "基线" if role == "baseline" else "复测源"
    if not isinstance(rel, str) or not rel.strip():
        raise CIBaselineError(f"{noun} CI manifest 的合并报告缺少 relative_path")
    if "\\" in rel or rel.startswith("/") or PurePosixPath(rel).is_absolute():
        raise CIBaselineError(f"{noun} CI manifest 的合并报告 relative_path 非法：{rel!r}")
    pure = PurePosixPath(rel)
    if any(part in {"", ".", ".."} for part in pure.parts):
        raise CIBaselineError(f"{noun} CI manifest 的合并报告 relative_path 非法：{rel!r}")
    root = manifest_dir.resolve()
    candidate = (manifest_dir / pure).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise CIBaselineError(
            f"{noun} CI manifest 的合并报告越出 manifest 目录：{rel!r}"
        ) from exc
    return candidate


def _has_retest_fields(manifest: dict[str, Any]) -> bool:
    return any(
        manifest.get(key) is not None
        for key in ("retest", "retest_from", "retest_from_manifest", "retest_manifest")
    )


def _load_manifest_scan(
    path: str | Path,
    *,
    signing_key: bytes | str | None,
    require_signature: bool,
    role: str,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
) -> tuple[ScanReport, dict[str, Any], bytes, dict[str, Any] | None]:
    noun = "基线" if role == "baseline" else "复测源"
    manifest_path = Path(path)
    pinned_sha256 = None
    if expected_manifest_sha256 is not None:
        try:
            pinned_sha256 = normalize_expected_manifest_sha256(expected_manifest_sha256)
        except ManifestPinError as exc:
            raise CIBaselineError(
                f"{noun} CI manifest 的 expected_manifest_sha256 无效：{exc}"
            ) from exc
    pinned_key_id = None
    if expected_manifest_key_id is not None:
        try:
            pinned_key_id = normalize_expected_manifest_key_id(expected_manifest_key_id)
        except ManifestPinError as exc:
            raise CIBaselineError(
                f"{noun} CI manifest 的 expected_manifest_key_id 无效：{exc}"
            ) from exc
    if require_lineage_signature and not check_lineage:
        raise CIBaselineError("require_lineage_signature 需要同时启用 check_lineage")
    try:
        normalized_lineage_pins = normalize_expected_lineage_pins(expected_lineage_pins)
    except LineagePinError as exc:
        raise CIBaselineError(f"来源链固定值无效：{exc}") from exc
    if normalized_lineage_pins and not check_lineage:
        raise CIBaselineError("expected_lineage_pins 需要同时启用 check_lineage")
    if any(pin.get("key_id") for pin in normalized_lineage_pins) and signing_key is None:
        if role == "baseline":
            raise CIBaselineError(
                "来源链固定值包含 key_id 但未提供基线验签密钥"
                "（--baseline-signing-key-env 或 --manifest-signing-key-env）"
            )
        raise CIBaselineError(
            "来源链固定值包含 key_id 但未提供复测源验签密钥"
            "（--retest-signing-key-env 或 --manifest-signing-key-env）"
        )
    if require_signature and signing_key is None:
        if role == "baseline":
            raise CIBaselineError(
                "要求基线签名校验但未提供签名密钥（--baseline-signing-key-env）"
            )
        raise CIBaselineError(
            "要求复测源签名校验但未提供签名密钥（--retest-signing-key-env 或 --manifest-signing-key-env）"
        )
    if require_lineage_signature and signing_key is None:
        if role == "baseline":
            raise CIBaselineError(
                "要求基线来源链签名校验但未提供签名密钥（--baseline-signing-key-env 或 --manifest-signing-key-env）"
            )
        raise CIBaselineError(
            "要求复测源来源链签名校验但未提供签名密钥（--retest-signing-key-env 或 --manifest-signing-key-env）"
        )
    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        raise CIBaselineError(f"{noun} manifest 无法读取：{manifest_path}: {exc}") from exc

    try:
        report = verify_manifest(
            manifest_path,
            signing_key=signing_key,
            require_signature=require_signature,
            check_lineage=check_lineage,
            lineage_root=lineage_root,
            require_lineage_signature=require_lineage_signature,
            lineage_max_depth=lineage_max_depth,
            expected_manifest_sha256=pinned_sha256,
            expected_manifest_key_id=pinned_key_id,
            expected_lineage_pins=expected_lineage_pins,
        )
    except OSError as exc:
        raise CIBaselineError(f"{noun} manifest 无法读取：{manifest_path}: {exc}") from exc

    errors = list(report.get("manifest_errors") or [])
    errors.extend(_artifact_error_messages(report))
    pinning = report.get("manifest_pinning")
    if not isinstance(pinning, dict):
        pinning = None
    if pinning is not None:
        for line in pinning.get("errors") or []:
            errors.append(f"清单固定校验失败：{line}")
    lineage = report.get("lineage") if isinstance(report.get("lineage"), dict) else None
    if isinstance(lineage, dict):
        for line in lineage.get("errors") or []:
            errors.append(f"来源链校验失败：{line}")
        if (
            not report.get("ok")
            and not (lineage.get("errors") or [])
            and lineage.get("checked") != lineage.get("verified")
        ):
            errors.append("来源链校验失败")
    if not report.get("ok"):
        if role == "baseline":
            label = (
                "基线 CI manifest 校验失败"
                if report.get("manifest_type") == "ci"
                else "基线文件不是有效的 CI manifest"
            )
        else:
            label = (
                "复测源 CI manifest 校验失败"
                if report.get("manifest_type") == "ci"
                else "复测源文件不是有效的 CI manifest"
            )
        detail = "；".join(errors) if errors else "未知校验错误"
        raise CIBaselineError(f"{label}：{detail}")
    if report.get("manifest_type") != "ci":
        raise CIBaselineError(
            f"{noun} manifest 必须是 CI manifest（实际：{report.get('manifest_type')!r}）"
        )

    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:  # pragma: no cover
        raise CIBaselineError(f"{noun} CI manifest JSON 无法解析：{exc}") from exc
    if not isinstance(manifest, dict):  # pragma: no cover - verify_manifest rejects
        raise CIBaselineError(f"{noun} CI manifest 顶层必须是 JSON 对象")

    run_id = manifest.get("run_id")
    status = manifest.get("status")
    exit_code = manifest.get("exit_code")
    if not isinstance(run_id, str) or not run_id.strip():  # pragma: no cover
        raise CIBaselineError(f"{noun} CI manifest 缺少合法 run_id")
    if status == "passed" and exit_code == 0:
        pass
    elif status == "failed" and exit_code == 1:
        pass
    elif status == "failed" and exit_code == 2:
        raise CIBaselineError(
            f"{noun} CI manifest 是失败中止的清单（status=failed, exit_code=2），"
            f"没有可用于{'对比' if role == 'baseline' else '复测'}的完整合并报告"
        )
    else:
        if role == "baseline":
            raise CIBaselineError(
                "基线 CI manifest 必须是已完成的全量运行（status=passed/exit_code=0 "
                f"或 status=failed/exit_code=1），实际为 status={status!r} exit_code={exit_code!r}"
            )
        raise CIBaselineError(
            "复测源 CI manifest 必须是已完成的全量或选择性复测运行"
            "（status=passed/exit_code=0 或 status=failed/exit_code=1），"
            f"实际为 status={status!r} exit_code={exit_code!r}"
        )
    if role == "baseline" and _has_retest_fields(manifest):
        raise CIBaselineError(
            "基线 CI manifest 是选择性复测清单（partial），不能作为全量 diff 基线；"
            "请改用未启用 --retest-from 的 CI manifest"
        )

    artifacts = manifest.get("artifacts")
    merged_records = (
        artifacts.get("merged")
        if isinstance(artifacts, dict) and isinstance(artifacts.get("merged"), list)
        else []
    )
    expected_name = f"scan-{run_id}.json"
    matches = [
        rec for rec in merged_records
        if isinstance(rec, dict)
        and isinstance(rec.get("relative_path"), str)
        and PurePosixPath(rec["relative_path"]).name == expected_name
    ]
    if len(matches) != 1:
        raise CIBaselineError(
            f"{noun} CI manifest 的 artifacts.merged 中缺少唯一的合并 JSON 报告：{expected_name}"
        )
    merged_record = matches[0]
    merged_rel = merged_record.get("relative_path")
    merged_path = _safe_relative_path(merged_rel, manifest_path.resolve().parent, role)
    try:
        merged_raw = merged_path.read_bytes()
    except OSError as exc:
        raise CIBaselineError(f"{noun}合并报告无法读取：{merged_path}: {exc}") from exc
    actual_sha = hashlib.sha256(merged_raw).hexdigest()
    if actual_sha != merged_record.get("sha256"):
        raise CIBaselineError(
            f"{noun}合并报告 SHA-256 不一致：{merged_rel}（期望 {merged_record.get('sha256')}，"
            f"实际 {actual_sha}）"
        )
    try:
        merged_report = ScanReport.from_dict(json.loads(merged_raw.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, KeyError, TypeError) as exc:
        raise CIBaselineError(f"{noun}合并报告无法解析：{merged_rel}: {exc}") from exc

    manifest_merged = manifest.get("merged")
    manifest_summary = (
        manifest_merged.get("summary") if isinstance(manifest_merged, dict) else None
    )
    if isinstance(manifest_summary, dict):
        for field in ("total", "vulnerable", "blocked", "error", "skipped"):
            expected_value = manifest_summary.get(field)
            if expected_value is not None and expected_value != getattr(merged_report.summary, field):
                raise CIBaselineError(
                    f"{noun} CI manifest 的 merged.summary.{field} 与合并报告不一致："
                    f"{expected_value!r} != {getattr(merged_report.summary, field)!r}"
                )

    signature = report.get("signature") if isinstance(report.get("signature"), dict) else {}
    signature_present = bool(signature.get("present"))
    signature_verified = signature.get("verified")
    signature_key_id = signature.get("key_id")
    if signature_present and not (isinstance(signature_key_id, str) and signature_key_id.strip()):
        raise CIBaselineError(f"{noun} CI manifest 签名缺少合法 key_id")
    if not signature_present:
        signature_key_id = None
        signature_verified = None
    if signature_verified is False:
        raise CIBaselineError(f"{noun} CI manifest 签名校验未通过")

    provenance: dict[str, Any] = {
        "manifest": str(path),
        "manifest_sha256": report["manifest_sha256"],
        "run_id": run_id,
        "status": status,
        "exit_code": exit_code,
        "merged_report": merged_rel,
        "merged_sha256": merged_record["sha256"],
        "signature_present": signature_present,
        "signature_required": bool(require_signature or pinned_key_id is not None),
        "signature_verified": signature_verified,
        "signature_key_id": signature_key_id,
    }
    if pinning is not None:
        provenance["manifest_pinning"] = {
            "expected_manifest_sha256": pinning.get("expected_manifest_sha256"),
            "expected_manifest_key_id": pinning.get("expected_key_id"),
            "sha256_matches": pinning.get("sha256_matches"),
            "key_id_matches": pinning.get("key_id_matches"),
        }
    return merged_report, provenance, merged_raw, lineage


def load_baseline_scan_from_manifest(
    path: str | Path,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
) -> tuple[ScanReport, dict[str, Any]]:
    """Verify *path* as a full CI run manifest and load its merged report.

    Accepted baseline manifests: ``status == "passed"`` with ``exit_code == 0``
    or ``status == "failed"`` with ``exit_code == 1`` (a gate failure still
    contains a complete merged report).  ``running`` / ``interrupted`` /
    ``failed`` with exit code 2 and selective-retest manifests are rejected.
    """
    merged_report, provenance, _raw, _lineage = _load_manifest_scan(
        path,
        signing_key=signing_key,
        require_signature=require_signature,
        role="baseline",
        check_lineage=check_lineage,
        lineage_root=lineage_root,
        require_lineage_signature=require_lineage_signature,
        lineage_max_depth=lineage_max_depth,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_manifest_key_id=expected_manifest_key_id,
        expected_lineage_pins=expected_lineage_pins,
    )
    return merged_report, provenance


def load_baseline_scan_from_manifest_with_lineage(
    path: str | Path,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
) -> tuple[ScanReport, dict[str, Any], dict[str, Any] | None]:
    """Same as :func:`load_baseline_scan_from_manifest` plus the lineage report."""
    merged_report, provenance, _raw, lineage = _load_manifest_scan(
        path,
        signing_key=signing_key,
        require_signature=require_signature,
        role="baseline",
        check_lineage=check_lineage,
        lineage_root=lineage_root,
        require_lineage_signature=require_lineage_signature,
        lineage_max_depth=lineage_max_depth,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_manifest_key_id=expected_manifest_key_id,
        expected_lineage_pins=expected_lineage_pins,
    )
    return merged_report, provenance, lineage


def load_retest_scan_from_manifest(
    path: str | Path,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
) -> tuple[ScanReport, dict[str, Any], bytes]:
    """Verify *path* as a completed CI manifest (full or partial retest) for retesting.

    Returns ``(merged_report, provenance, merged_raw_bytes)``.  The raw bytes
    are the exact verified merged report content (their SHA-256 equals
    ``provenance["merged_sha256"]``) and can be fed to a retest scan snapshot.
    """
    merged_report, provenance, merged_raw, _lineage = _load_manifest_scan(
        path,
        signing_key=signing_key,
        require_signature=require_signature,
        role="retest",
        check_lineage=check_lineage,
        lineage_root=lineage_root,
        require_lineage_signature=require_lineage_signature,
        lineage_max_depth=lineage_max_depth,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_manifest_key_id=expected_manifest_key_id,
        expected_lineage_pins=expected_lineage_pins,
    )
    return merged_report, provenance, merged_raw


def load_retest_scan_from_manifest_with_lineage(
    path: str | Path,
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    check_lineage: bool = False,
    lineage_root: str | Path | None = None,
    require_lineage_signature: bool = False,
    lineage_max_depth: int = DEFAULT_LINEAGE_MAX_DEPTH,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
    expected_lineage_pins: list[str] | tuple[str, ...] | None = None,
) -> tuple[ScanReport, dict[str, Any], bytes, dict[str, Any] | None]:
    """Same as :func:`load_retest_scan_from_manifest` plus the lineage report."""
    merged_report, provenance, merged_raw, lineage = _load_manifest_scan(
        path,
        signing_key=signing_key,
        require_signature=require_signature,
        role="retest",
        check_lineage=check_lineage,
        lineage_root=lineage_root,
        require_lineage_signature=require_lineage_signature,
        lineage_max_depth=lineage_max_depth,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_manifest_key_id=expected_manifest_key_id,
        expected_lineage_pins=expected_lineage_pins,
    )
    return merged_report, provenance, merged_raw, lineage