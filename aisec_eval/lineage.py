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
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

DEFAULT_LINEAGE_MAX_DEPTH = 16
LINEAGE_MAX_DEPTH_LIMIT = 32
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def new_lineage_context(
    root: Path | None,
    max_depth: int,
    *,
    source_index: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Create the mutable state shared by one verification invocation.

    ``source_index`` maps a provenance ``manifest_sha256`` to a verified local
    manifest path.  Bundles with an embedded lineage snapshot use it to resolve
    source manifests whose original external paths are unavailable.
    """
    return {
        "root": root,
        "root_display": str(root) if root is not None else None,
        "max_depth": max_depth,
        "sources": [],
        "errors": [],
        "warnings": [],
        "stack": [],
        "source_index": dict(source_index) if source_index is not None else None,
    }


def lineage_report(ctx: dict[str, Any]) -> dict[str, Any]:
    """Return the JSON-serializable lineage section for the root report."""
    sources = ctx["sources"]
    return {
        "enabled": True,
        "root": ctx["root_display"],
        "max_depth": ctx["max_depth"],
        "checked": len(sources),
        "verified": sum(1 for entry in sources if entry.get("ok") is True),
        "errors": list(ctx["errors"]),
        "sources": sources,
    }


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
            _record_entry(
                ctx,
                entry,
                location=location,
                entry_errors=[
                    "内嵌来源链快照缺少来源清单"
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