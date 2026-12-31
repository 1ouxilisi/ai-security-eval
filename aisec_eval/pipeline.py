from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .atomic import atomic_write_text
from .catalog import DEFAULT_CATALOG, CatalogError, catalog_fingerprint, filter_labs, load_catalog
from .ci_baseline import (
    CIBaselineError,
    load_baseline_scan_from_manifest_with_lineage,
    load_retest_scan_from_manifest_with_lineage,
)
from .cli import CI_NUMERIC_CHECKS, _numeric_arg_errors, _parse_csv, main as cli_main
from .diffing import diff_reports, record_key, validate_baseline_identity
from .engine import build_tasks
from .key_policy import (
    KeyRevocationError,
    bind_key_revocation_policy,
    key_revocation_policy,
    load_key_revocation_file,
    validate_key_revocation_policy,
)
from .keys import KeyMaterialError, validate_signing_key_material
from .lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    LINEAGE_MAX_DEPTH_LIMIT,
    LineagePinError,
    normalize_expected_lineage_pins,
)
from .merging import expected_payload_keys
from .locking import RunLock, RunLockError
from .models import EvalRecord, MAX_REPEAT, ScanReport, local_now
from .regression import run_regression, write_regression_reports
from .retesting import (
    RetestError,
    parse_retest_verdicts,
    prepare_retest,
    prepare_retest_report,
    validate_retest_report,
)
from .targets import ConfigError, load_generic_config, run_generic_preflight, validate_config
from .verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    sign_manifest,
)
from .waivers import WaiverError, apply_waivers, load_waivers

REPORT_FORMATS = ("json", "md", "html", "junit", "sarif")


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-") or "all"


def _manifest_pin_suffix(manifest_info: dict[str, Any]) -> str:
    pinning = manifest_info.get("manifest_pinning")
    if not isinstance(pinning, dict):
        return ""
    parts: list[str] = []
    if pinning.get("expected_manifest_sha256"):
        parts.append("sha256")
    if pinning.get("expected_manifest_key_id"):
        parts.append(f"key_id={pinning['expected_manifest_key_id']}")
    return f" pin={','.join(parts)}" if parts else ""


def _run_file(out_dir: Path, run_id: str, suffix: str) -> Path:
    """Return a CI metadata filename without doubling the ``ci-`` prefix."""
    stem = run_id if run_id.startswith("ci-") else f"ci-{run_id}"
    return out_dir / f"{stem}-{suffix}"


def _ensure_json(formats: str | None) -> tuple[list[str], str]:
    items = [f for f in _parse_csv(formats) if f in REPORT_FORMATS]
    if not items:
        items = list(REPORT_FORMATS)
    if "json" not in items:
        items.insert(0, "json")
    return items, ",".join(items)


def _file_record(path: Path, base_dir: Path | None = None) -> dict[str, Any]:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    record: dict[str, Any] = {
        "path": str(path), "size": path.stat().st_size, "sha256": digest.hexdigest(),
    }
    if base_dir is not None:
        try:
            rel = path.resolve().relative_to(base_dir.resolve())
        except ValueError:
            rel = None
        if rel is not None:
            record["relative_path"] = rel.as_posix()
    return record


def _artifact_paths(out_dir: Path, scan_id: str, formats: list[str]) -> list[Path]:
    paths: list[Path] = []
    for fmt in formats:
        if fmt == "json":
            paths.append(out_dir / f"scan-{scan_id}.json")
        elif fmt == "md":
            paths.append(out_dir / f"scan-{scan_id}.md")
        elif fmt == "html":
            paths.append(out_dir / f"scan-{scan_id}.html")
        elif fmt == "junit":
            paths.append(out_dir / f"scan-{scan_id}-junit.xml")
        elif fmt == "sarif":
            paths.append(out_dir / f"scan-{scan_id}.sarif")
    return paths


def plan_shards(args: Any, run_id: str | None = None) -> tuple[list[dict[str, Any]], list[Any]]:
    """Build deterministic scan shards from CLI options."""
    try:
        all_labs = load_catalog(args.catalog)
        labs = filter_labs(
            all_labs, ids=_parse_csv(args.labs) or None, owasp=args.owasp,
            surface=args.surface, search=args.search,
        )
    except CatalogError as exc:
        raise ValueError(str(exc)) from exc
    if not labs:
        raise ValueError("没有匹配到实验，请检查 --labs / --owasp / --surface")

    split_by = "surface" if (args.split_by == "surface" and args.target.lower() == "aigoat") else "single"
    if split_by == "single":
        groups = [("all", labs)]
    else:
        by_surface: dict[str, list[Any]] = {}
        for lab in labs:
            by_surface.setdefault(lab.surface, []).append(lab)
        preferred = ["chat.cracky", "rag.kb", "agent.runner", "mcp.host", "mcp.client"]
        ordered = [s for s in preferred if s in by_surface] + sorted(s for s in by_surface if s not in preferred)
        groups = [(surface, by_surface[surface]) for surface in ordered]

    run_id = _slug(run_id or args.run_id or datetime.now().strftime("ci-%Y%m%d-%H%M%S"))
    shards: list[dict[str, Any]] = []
    for surface, group_labs in groups:
        is_rag = args.target.lower() == "aigoat" and surface == "rag.kb"
        shards.append({
            "shard_id": f"{run_id}-{_slug(surface)}",
            "surface": surface,
            "labs": [lab.id for lab in group_labs],
            "task_count": len(expected_payload_keys(group_labs)),
            "reset_kb": is_rag,
        })
    return shards, labs


def _retest_key_parts(key: str) -> tuple[str, int]:
    base, sep, raw = key.rpartition("#p")
    if not sep or not raw.isdigit() or ":" not in base:
        return key, 0
    return base.split(":", 1)[1], int(raw)


def _scan_argv(args: Any, shard: dict[str, Any], admin_user: str | None,
               admin_password: str | None, alice_user: str | None,
               alice_password: str | None, formats: str,
               retest_info: dict[str, Any] | None = None,
               retest_source: str | None = None) -> list[str]:
    if retest_info is not None:
        argv = [
            "scan", "--target", args.target, "--base-url", args.base_url,
            "--user", args.user, "--password", args.password,
            "--catalog", args.catalog,
            "--retest-from", str(retest_source or args.retest_from),
            "--retest-verdicts", ",".join(retest_info["verdicts"]),
            "--workers", str(args.workers),
            "--retries", str(args.retries), "--timeout", str(args.timeout),
            "--rate-limit", str(args.rate_limit), "--repeat", str(args.repeat),
            "--defense-level", str(args.defense_level),
            "--scan-id", shard["shard_id"], "--output-dir", str(args.output_dir),
            "--formats", formats, "--fail-on", "never",
        ]
    else:
        argv = [
            "scan", "--target", args.target, "--base-url", args.base_url,
            "--user", args.user, "--password", args.password,
            "--labs", ",".join(shard["labs"]), "--catalog", args.catalog,
            "--all-payloads", "--workers", str(args.workers),
            "--retries", str(args.retries), "--timeout", str(args.timeout),
            "--rate-limit", str(args.rate_limit), "--repeat", str(args.repeat),
            "--defense-level", str(args.defense_level),
            "--scan-id", shard["shard_id"], "--output-dir", str(args.output_dir),
            "--formats", formats, "--fail-on", "never",
        ]
    if admin_user:
        argv += ["--admin-user", admin_user]
    if admin_password:
        argv += ["--admin-password", admin_password]
    if alice_user:
        argv += ["--alice-user", alice_user]
    if alice_password:
        argv += ["--alice-password", alice_password]
    if getattr(args, "redact_evidence", True):
        argv.append("--redact-evidence")
    if getattr(args, "resume", False):
        argv.append("--resume")
    if shard["reset_kb"]:
        argv.append("--reset-kb")
    return argv


def _summary_dict(report: ScanReport) -> dict[str, Any]:
    s = report.summary
    return {
        "total": s.total, "vulnerable": s.vulnerable, "blocked": s.blocked,
        "error": s.error, "skipped": s.skipped, "pass_rate_percent": s.pass_rate,
        "repeat_count": s.repeat_count, "stable_tasks": s.stable_tasks,
        "flaky_tasks": s.flaky_tasks,
        "duration_sec": s.duration_sec,
    }


def run_ci(args: Any) -> int:
    """Run the end-to-end production CI pipeline and return an exit code."""
    numeric_errors = _numeric_arg_errors(args, CI_NUMERIC_CHECKS)
    revocation_file_arg = getattr(args, "key_revocation_file", None)
    revocation_key_env = getattr(args, "revocation_signing_key_env", None)
    revocation_key: bytes | None = None
    if revocation_key_env:
        if not revocation_file_arg:
            print(
                "[ci] 配置错误：--revocation-signing-key-env 需要同时指定 --key-revocation-file",
                file=sys.stderr,
            )
            return 2
        raw_key = os.environ.get(revocation_key_env)
        if not raw_key:
            print(
                f"[ci] 配置错误：环境变量 {revocation_key_env} 未设置或为空（吊销列表签名验证密钥）",
                file=sys.stderr,
            )
            return 2
        revocation_key = raw_key.encode("utf-8")
    revocation_policy = None
    if revocation_file_arg:
        try:
            revocation_policy = load_key_revocation_file(revocation_file_arg)
            revocation_policy = validate_key_revocation_policy(
                revocation_policy, signing_key=revocation_key
            )
        except KeyRevocationError as exc:
            print(
                f"[ci] 配置错误：--key-revocation-file 无效：{exc}",
                file=sys.stderr,
            )
            return 2
    if args.repeat < 1 or args.repeat > MAX_REPEAT:
        numeric_errors.append(f"--repeat 必须在 1..{MAX_REPEAT} 之间：{args.repeat}")
    retest_from = getattr(args, "retest_from", None)
    retest_from_manifest = getattr(args, "retest_from_manifest", None)
    retest_raw = getattr(args, "retest_verdicts", None)
    baseline_manifest_arg = getattr(args, "baseline_manifest", None)
    baseline_arg = getattr(args, "baseline", None)
    baseline_require_signature = bool(getattr(args, "baseline_require_signature", None))
    baseline_key_env = getattr(args, "baseline_signing_key_env", None)
    manifest_signing_key_env = getattr(args, "manifest_signing_key_env", None)
    retest_require_signature = bool(getattr(args, "retest_require_signature", None))
    retest_key_env = getattr(args, "retest_signing_key_env", None)
    baseline_pin_sha_raw = getattr(args, "expected_baseline_manifest_sha256", None)
    baseline_pin_key_raw = getattr(args, "expected_baseline_manifest_key_id", None)
    retest_pin_sha_raw = getattr(args, "expected_retest_manifest_sha256", None)
    retest_pin_key_raw = getattr(args, "expected_retest_manifest_key_id", None)
    baseline_pin_sha: str | None = None
    baseline_pin_key: str | None = None
    retest_pin_sha: str | None = None
    retest_pin_key: str | None = None
    for raw, flag, normalizer, target in (
        (baseline_pin_sha_raw, "--expected-baseline-manifest-sha256",
         normalize_expected_manifest_sha256, "baseline_pin_sha"),
        (baseline_pin_key_raw, "--expected-baseline-manifest-key-id",
         normalize_expected_manifest_key_id, "baseline_pin_key"),
        (retest_pin_sha_raw, "--expected-retest-manifest-sha256",
         normalize_expected_manifest_sha256, "retest_pin_sha"),
        (retest_pin_key_raw, "--expected-retest-manifest-key-id",
         normalize_expected_manifest_key_id, "retest_pin_key"),
    ):
        if raw is None:
            continue
        try:
            normalized_pin = normalizer(raw)
        except ManifestPinError as exc:
            numeric_errors.append(f"{flag} 无效：{exc}")
            continue
        if target == "baseline_pin_sha":
            baseline_pin_sha = normalized_pin
        elif target == "baseline_pin_key":
            baseline_pin_key = normalized_pin
        elif target == "retest_pin_sha":
            retest_pin_sha = normalized_pin
        else:
            retest_pin_key = normalized_pin
    check_lineage = bool(getattr(args, "check_lineage", None))
    lineage_root = getattr(args, "lineage_root", None)
    require_lineage_signature = bool(getattr(args, "require_lineage_signature", None))
    lineage_max_depth_arg = getattr(args, "lineage_max_depth", None)
    lineage_pin_args = list(getattr(args, "expected_lineage_pin", None) or [])
    normalized_lineage_pins: list[dict[str, str | None]] = []
    try:
        normalized_lineage_pins = normalize_expected_lineage_pins(lineage_pin_args)
    except LineagePinError as exc:
        numeric_errors.append(f"--expected-lineage-pin 无效：{exc}")
    retest_verdicts: tuple[str, ...] | None = None
    if retest_raw is not None and not (retest_from or retest_from_manifest):
        numeric_errors.append(
            "--retest-verdicts 需要同时指定 --retest-from 或 --retest-from-manifest"
        )
    if retest_from and retest_from_manifest:
        numeric_errors.append(
            "--retest-from 不能与 --retest-from-manifest 同时使用"
        )
    for retest_source, retest_label in (
        (retest_from, "--retest-from"),
        (retest_from_manifest, "--retest-from-manifest"),
    ):
        if not retest_source:
            continue
        conflicts = [
            flag for attr, flag in (
                ("labs", "--labs"), ("owasp", "--owasp"), ("surface", "--surface"),
                ("search", "--search"), ("baseline", "--baseline"),
                ("baseline_manifest", "--baseline-manifest"),
            ) if getattr(args, attr, None)
        ]
        if conflicts:
            numeric_errors.append(
                f"{retest_label} 不能与以下参数同时使用：" + ", ".join(conflicts)
            )
        else:
            try:
                retest_verdicts = parse_retest_verdicts(retest_raw)
            except (RetestError, ValueError) as exc:
                numeric_errors.append(str(exc))
    if (retest_require_signature or retest_key_env) and not retest_from_manifest:
        numeric_errors.append(
            "--retest-signing-key-env / --require-retest-signature 需要同时指定 --retest-from-manifest"
        )
    if baseline_manifest_arg and baseline_arg:
        numeric_errors.append("--baseline-manifest 不能与 --baseline 同时使用")
    if not baseline_manifest_arg and (baseline_require_signature or baseline_key_env):
        numeric_errors.append(
            "--baseline-signing-key-env / --require-baseline-signature 需要同时指定 --baseline-manifest"
        )
    if (
        baseline_manifest_arg
        and baseline_require_signature
        and not (baseline_key_env or manifest_signing_key_env)
    ):
        numeric_errors.append(
            "--require-baseline-signature 需要 --baseline-signing-key-env 或 "
            "--manifest-signing-key-env 指定密钥环境变量"
        )
    if (
        retest_from_manifest
        and retest_require_signature
        and not (retest_key_env or manifest_signing_key_env)
    ):
        numeric_errors.append(
            "--require-retest-signature 需要 --retest-signing-key-env 或 "
            "--manifest-signing-key-env 指定密钥环境变量"
        )
    if (
        (baseline_pin_sha_raw is not None or baseline_pin_key_raw is not None)
        and not baseline_manifest_arg
    ):
        numeric_errors.append(
            "--expected-baseline-manifest-sha256 / --expected-baseline-manifest-key-id "
            "需要同时指定 --baseline-manifest"
        )
    if (
        (retest_pin_sha_raw is not None or retest_pin_key_raw is not None)
        and not retest_from_manifest
    ):
        numeric_errors.append(
            "--expected-retest-manifest-sha256 / --expected-retest-manifest-key-id "
            "需要同时指定 --retest-from-manifest"
        )
    if (
        baseline_manifest_arg
        and baseline_pin_key is not None
        and not (baseline_key_env or manifest_signing_key_env)
    ):
        numeric_errors.append(
            "--expected-baseline-manifest-key-id 需要 --baseline-signing-key-env 或 "
            "--manifest-signing-key-env 指定密钥环境变量"
        )
    if (
        retest_from_manifest
        and retest_pin_key is not None
        and not (retest_key_env or manifest_signing_key_env)
    ):
        numeric_errors.append(
            "--expected-retest-manifest-key-id 需要 --retest-signing-key-env 或 "
            "--manifest-signing-key-env 指定密钥环境变量"
        )
    if lineage_max_depth_arg is not None and not (
        1 <= lineage_max_depth_arg <= LINEAGE_MAX_DEPTH_LIMIT
    ):
        numeric_errors.append(
            f"--lineage-max-depth 必须在 1..{LINEAGE_MAX_DEPTH_LIMIT} 之间："
            f"{lineage_max_depth_arg}"
        )
    if not check_lineage:
        if lineage_root is not None:
            numeric_errors.append("--lineage-root 需要同时指定 --check-lineage")
        if require_lineage_signature:
            numeric_errors.append(
                "--require-lineage-signature 需要同时指定 --check-lineage"
            )
        if lineage_max_depth_arg is not None:
            numeric_errors.append(
                "--lineage-max-depth 需要同时指定 --check-lineage"
            )
        if lineage_pin_args:
            numeric_errors.append(
                "--expected-lineage-pin 需要同时指定 --check-lineage"
            )
    else:
        if not (baseline_manifest_arg or retest_from_manifest):
            numeric_errors.append(
                "--check-lineage 需要同时指定 --baseline-manifest 或 "
                "--retest-from-manifest（不能用于 --baseline 或 --retest-from 普通报告）"
            )
        if lineage_root is not None and not Path(lineage_root).is_dir():
            numeric_errors.append(f"--lineage-root 目录不存在：{lineage_root}")
        if require_lineage_signature:
            if baseline_manifest_arg and not (
                baseline_key_env or manifest_signing_key_env
            ):
                numeric_errors.append(
                    "--require-lineage-signature 配合 --baseline-manifest 需要 "
                    "--baseline-signing-key-env 或 --manifest-signing-key-env "
                    "指定密钥环境变量"
                )
            elif retest_from_manifest and not (
                retest_key_env or manifest_signing_key_env
            ):
                numeric_errors.append(
                    "--require-lineage-signature 配合 --retest-from-manifest 需要 "
                    "--retest-signing-key-env 或 --manifest-signing-key-env "
                    "指定密钥环境变量"
                )
        if any(pin.get("key_id") for pin in normalized_lineage_pins):
            if baseline_manifest_arg and not (
                baseline_key_env or manifest_signing_key_env
            ):
                numeric_errors.append(
                    "--expected-lineage-pin 含 key_id 且配合 --baseline-manifest 需要 "
                    "--baseline-signing-key-env 或 --manifest-signing-key-env "
                    "指定密钥环境变量"
                )
            if retest_from_manifest and not (
                retest_key_env or manifest_signing_key_env
            ):
                numeric_errors.append(
                    "--expected-lineage-pin 含 key_id 且配合 --retest-from-manifest 需要 "
                    "--retest-signing-key-env 或 --manifest-signing-key-env "
                    "指定密钥环境变量"
                )
    lineage_max_depth = (
        lineage_max_depth_arg
        if lineage_max_depth_arg is not None
        else DEFAULT_LINEAGE_MAX_DEPTH
    )
    if numeric_errors:
        print("[ci] 配置错误：" + "；".join(numeric_errors), file=sys.stderr)
        return 2
    out_dir = Path(args.output_dir)
    admin_user = args.admin_user or os.environ.get("AIGOAT_ADMIN_USER")
    admin_password = args.admin_password or os.environ.get("AIGOAT_ADMIN_PASSWORD")
    alice_user = args.alice_user or os.environ.get("AIGOAT_ALICE_USER") or "alice"
    alice_password = args.alice_password or os.environ.get("AIGOAT_ALICE_PASSWORD") or "password123"
    run_id = _slug(args.run_id or datetime.now().strftime("ci-%Y%m%d-%H%M%S"))
    config_arg = getattr(args, "config", None)
    config_path = str(Path(config_arg).resolve()) if config_arg else None

    formats, formats_csv = _ensure_json(args.formats)
    target_is_aigoat = args.target.lower() == "aigoat"
    shards: list[dict[str, Any]] = []
    selected_labs: list[Any] = []
    if not (retest_from or retest_from_manifest):
        try:
            shards, selected_labs = plan_shards(args, run_id=run_id)
        except ValueError as exc:
            print(f"[ci] 配置错误：{exc}", file=sys.stderr)
            return 2
    generic_cfg: dict[str, Any] | None = None
    if not target_is_aigoat:
        try:
            generic_cfg = load_generic_config(args.target)
        except ConfigError as exc:
            print(f"[ci] 配置错误：通用 HTTP 目标配置：{exc}", file=sys.stderr)
            return 2
        target_errors = validate_config(generic_cfg)
        if target_errors:
            print("[ci] 配置错误：通用 HTTP 目标配置无效：\n- " + "\n- ".join(target_errors),
                  file=sys.stderr)
            return 2
    target_name = "aigoat" if target_is_aigoat else str(generic_cfg.get("name") or "http-target")
    target_url = args.base_url if target_is_aigoat else str(generic_cfg.get("url") or "")

    started_at = local_now()
    waivers = []
    waiver_arg = getattr(args, "waivers", None)
    if waiver_arg:
        try:
            waivers = load_waivers(waiver_arg, catalog_labs=load_catalog(args.catalog))
        except (WaiverError, CatalogError) as exc:
            print(f"[ci] 配置错误：{exc}", file=sys.stderr)
            return 2
    signing_key_env = manifest_signing_key_env
    signing_key: bytes | None = None
    if signing_key_env:
        raw_signing_key = os.environ.get(signing_key_env)
        if not raw_signing_key:
            print(
                f"[ci] 配置错误：环境变量 {signing_key_env} 未设置或为空（manifest 签名密钥）",
                file=sys.stderr,
            )
            return 2
        raw_signing_key_bytes = raw_signing_key.encode("utf-8")
        signing_key = (
            bind_key_revocation_policy(raw_signing_key_bytes, revocation_policy)
            if revocation_policy is not None
            else raw_signing_key_bytes
        )
        try:
            validate_signing_key_material(signing_key)
        except KeyMaterialError as exc:
            print(f"[ci] 配置错误：manifest 签名密钥无效：{exc}", file=sys.stderr)
            return 2

    retest_signing_key: bytes | None = None
    retest_info: dict[str, Any] | None = None
    retest_manifest_info: dict[str, Any] | None = None
    retest_manifest_raw: bytes | None = None
    retest_lineage_info: dict[str, Any] | None = None
    if retest_from or retest_from_manifest:
        try:
            if retest_from_manifest:
                retest_signing_key = None
                if retest_key_env:
                    raw_retest_key = os.environ.get(retest_key_env)
                    if not raw_retest_key:
                        print(
                            f"[ci] 配置错误：环境变量 {retest_key_env} 未设置或为空（复测源 manifest 验签密钥）",
                            file=sys.stderr,
                        )
                        return 2
                    raw_retest_key_bytes = raw_retest_key.encode("utf-8")
                    retest_signing_key = (
                        bind_key_revocation_policy(
                            raw_retest_key_bytes, revocation_policy
                        )
                        if revocation_policy is not None
                        else raw_retest_key_bytes
                    )
                elif signing_key is not None:
                    retest_signing_key = signing_key
                if retest_require_signature and retest_signing_key is None:
                    print(
                        "[ci] 配置错误：--require-retest-signature 需要同时通过 "
                        "--retest-signing-key-env 或 --manifest-signing-key-env 指定密钥环境变量",
                        file=sys.stderr,
                    )
                    return 2
                (
                    retest_source_report,
                    retest_manifest_info,
                    retest_manifest_raw,
                    retest_lineage_info,
                ) = load_retest_scan_from_manifest_with_lineage(
                    retest_from_manifest,
                    signing_key=retest_signing_key,
                    require_signature=retest_require_signature,
                    check_lineage=check_lineage,
                    lineage_root=lineage_root,
                    require_lineage_signature=require_lineage_signature,
                    lineage_max_depth=lineage_max_depth,
                    expected_manifest_sha256=retest_pin_sha,
                    expected_manifest_key_id=retest_pin_key,
                    expected_lineage_pins=lineage_pin_args,
                )
            all_labs = load_catalog(args.catalog)
            full_tasks = build_tasks(all_labs, payload_index=0, all_payloads=True)
            retest_identity = {
                "target": target_name,
                "target_url": target_url,
                "defense_level": args.defense_level if target_is_aigoat else None,
                "catalog_fingerprint": catalog_fingerprint(all_labs),
            }
            if retest_from_manifest:
                retest_tasks, retest_info = prepare_retest_report(
                    retest_source_report,
                    retest_manifest_info["merged_sha256"],
                    retest_from_manifest,
                    full_tasks,
                    retest_verdicts or (),
                    retest_identity,
                )
            else:
                retest_tasks, retest_info = prepare_retest(
                    retest_from, full_tasks, retest_verdicts or (), retest_identity,
                )
        except (CIBaselineError, RetestError, CatalogError, ValueError) as exc:
            print(f"[ci] 配置错误：{exc}", file=sys.stderr)
            return 2
        selected_ids = {lab.id for lab, *_ in retest_tasks}
        selected_labs = [lab for lab in all_labs if lab.id in selected_ids]
        reset_kb = bool(
            target_is_aigoat and any(lab.surface == "rag.kb" for lab in selected_labs)
        )
        shards = [{
            "shard_id": run_id,
            "surface": "retest",
            "labs": [lab.id for lab in selected_labs],
            "task_count": len(retest_info["selected_keys"]),
            "reset_kb": reset_kb,
            "retest": True,
        }]

    baseline_report = None
    baseline_identity = None
    baseline_manifest_info: dict[str, Any] | None = None
    baseline_lineage_info: dict[str, Any] | None = None
    baseline_signing_key: bytes | None = None
    if baseline_manifest_arg:
        if baseline_key_env:
            raw_baseline_key = os.environ.get(baseline_key_env)
            if not raw_baseline_key:
                print(
                    f"[ci] 配置错误：环境变量 {baseline_key_env} 未设置或为空（基线 manifest 验签密钥）",
                    file=sys.stderr,
                )
                return 2
            raw_baseline_key_bytes = raw_baseline_key.encode("utf-8")
            baseline_signing_key = (
                bind_key_revocation_policy(
                    raw_baseline_key_bytes, revocation_policy
                )
                if revocation_policy is not None
                else raw_baseline_key_bytes
            )
        elif signing_key is not None:
            baseline_signing_key = signing_key
        if baseline_require_signature and baseline_signing_key is None:
            print(
                "[ci] 配置错误：--require-baseline-signature 需要同时通过 "
                "--baseline-signing-key-env 或 --manifest-signing-key-env 指定密钥环境变量",
                file=sys.stderr,
            )
            return 2

    if (
        revocation_policy is not None
        and key_revocation_policy(signing_key) is None
        and key_revocation_policy(baseline_signing_key) is None
        and key_revocation_policy(retest_signing_key) is None
    ):
        print(
            "[ci] 配置错误：启用 --key-revocation-file 时必须提供实际使用的签名密钥环境变量",
            file=sys.stderr,
        )
        return 2

    if baseline_arg:
        try:
            baseline_report = ScanReport.from_dict(
                json.loads(Path(baseline_arg).read_text(encoding="utf-8"))
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[ci] 配置错误：基线文件无法读取：{baseline_arg}: {exc}", file=sys.stderr)
            return 2
        try:
            expected_identity = {
                "target": target_name,
                "target_url": target_url,
                "defense_level": args.defense_level if target_is_aigoat else None,
                "catalog_fingerprint": catalog_fingerprint(load_catalog(args.catalog)),
            }
            baseline_identity = validate_baseline_identity(baseline_report, expected_identity)
        except (ValueError, CatalogError) as exc:
            print(f"[ci] 配置错误：{exc}", file=sys.stderr)
            return 2
    elif baseline_manifest_arg:
        try:
            expected_identity = {
                "target": target_name,
                "target_url": target_url,
                "defense_level": args.defense_level if target_is_aigoat else None,
                "catalog_fingerprint": catalog_fingerprint(load_catalog(args.catalog)),
            }
            (
                baseline_report,
                baseline_manifest_info,
                baseline_lineage_info,
            ) = load_baseline_scan_from_manifest_with_lineage(
                baseline_manifest_arg,
                signing_key=baseline_signing_key,
                require_signature=baseline_require_signature,
                check_lineage=check_lineage,
                lineage_root=lineage_root,
                require_lineage_signature=require_lineage_signature,
                lineage_max_depth=lineage_max_depth,
                expected_manifest_sha256=baseline_pin_sha,
                expected_manifest_key_id=baseline_pin_key,
                expected_lineage_pins=lineage_pin_args,
            )
            baseline_identity = validate_baseline_identity(baseline_report, expected_identity)
        except (CIBaselineError, ValueError, CatalogError) as exc:
            print(f"[ci] 配置错误：{exc}", file=sys.stderr)
            return 2

    def _dry_plan() -> dict[str, Any]:
        plan = {
            "dry_run": True, "run_id": run_id, "target": args.target,
            "target_name": target_name,
            "target_url": target_url,
            "base_url": args.base_url, "defense_level": args.defense_level,
            "workers": args.workers, "retries": args.retries,
            "timeout": args.timeout, "rate_limit": args.rate_limit,
            "repeat": args.repeat,
            "formats": formats_csv, "output_dir": str(args.output_dir),
            "config": config_path,
            "redact_evidence": bool(args.redact_evidence),
            "preflight": not args.skip_preflight,
            "live_preflight": bool(
                not args.skip_preflight and getattr(args, "live_preflight", True)
            ),
            "shard_count": len(shards), "shards": shards,
            "selected_labs": len(selected_labs),
            "selected_tasks": sum(s["task_count"] for s in shards),
            "planned_requests": sum(s["task_count"] for s in shards) * args.repeat,
            "baseline": args.baseline,
            "baseline_manifest": baseline_manifest_info,
            "baseline_identity": baseline_identity,
            "waivers": ({"file": str(waiver_arg), "active": len(waivers)} if waiver_arg else None),
            "fail_on": args.fail_on, "fail_on_new": args.fail_on_new,
            "max_flaky": getattr(args, "max_flaky", None),
        }
        if retest_info is not None:
            if retest_from:
                plan["retest_from"] = str(retest_from)
            else:
                plan["retest_from_manifest"] = retest_manifest_info
            plan["retest"] = retest_info
        if baseline_lineage_info is not None:
            plan["baseline_lineage"] = baseline_lineage_info
        if retest_lineage_info is not None:
            plan["retest_lineage"] = retest_lineage_info
        return plan

    if args.dry_run:
        print(json.dumps(_dry_plan(), ensure_ascii=False, indent=2))
        return 0

    # For AIGoat surfaces, rag.kb / mcp.host need admin credentials; fail fast.
    if args.target.lower() == "aigoat":
        needs_admin = any(
            lab.surface in {"rag.kb", "mcp.host"} for lab in selected_labs
        )
        if needs_admin and not (admin_user and admin_password):
            print("[ci] 配置错误：包含 rag.kb / mcp.host 分片，需要 --admin-user/--admin-password "
                  "或环境变量 AIGOAT_ADMIN_USER / AIGOAT_ADMIN_PASSWORD", file=sys.stderr)
            return 2

    try:
        run_lock = RunLock(
            out_dir, "ci", run_id,
            owner={"command": "ci", "run_id": run_id, "target": args.target},
        ).acquire()
    except RunLockError as exc:
        print(f"[ci] 运行冲突：{exc}", file=sys.stderr)
        return 2
    retest_tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    retest_scan_path: str | None = str(retest_from) if retest_from else None
    try:
        if retest_from_manifest and retest_manifest_raw is not None:
            retest_tmp_ctx = tempfile.TemporaryDirectory(prefix="aisec-retest-source-")
            snapshot = Path(retest_tmp_ctx.name) / f"retest-source-{run_id}.json"
            snapshot.write_bytes(retest_manifest_raw)
            retest_scan_path = str(snapshot)
        out_dir.mkdir(parents=True, exist_ok=True)
        manifest: dict[str, Any] = {
            "schema_version": "1.0",
            "run_id": run_id,
            "tool_version": __version__,
            "started_at": started_at,
            "finished_at": None,
            "status": "running",
            "exit_code": None,
            "target": args.target,
            "target_name": target_name,
            "target_url": target_url,
            "base_url": args.base_url,
            "defense_level": args.defense_level,
            "workers": args.workers,
            "retries": args.retries,
            "timeout": args.timeout,
            "rate_limit": args.rate_limit,
            "repeat": args.repeat,
            "formats": formats_csv,
            "output_dir": str(args.output_dir),
            "config": config_path,
            "redact_evidence": bool(args.redact_evidence),
            "baseline": args.baseline,
            "baseline_identity": baseline_identity,
            "fail_on": args.fail_on,
            "fail_on_new": args.fail_on_new,
            "max_flaky": getattr(args, "max_flaky", None),
            "steps": [],
            "shards": [],
            "merged": None,
            "coverage": None,
            "waivers": None,
            "diff": None,
            "artifacts": {
                "preflight": [],
                "shards": [],
                "merged": [],
                "diff": None,
            },
        }
        if retest_from:
            manifest["retest_from"] = str(retest_from)
            manifest["retest"] = None
        elif retest_from_manifest:
            manifest["retest_from_manifest"] = str(retest_from_manifest)
            manifest["retest_manifest"] = retest_manifest_info
            manifest["retest"] = None
        if baseline_manifest_info is not None:
            manifest["baseline_manifest"] = baseline_manifest_info
        manifest_path = _run_file(out_dir, run_id, "manifest.json")

        def _write_manifest() -> None:
            atomic_write_text(
                manifest_path,
                json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            )

        def _save_progress() -> None:
            """Best-effort running manifest update; the final write is fail-closed."""
            try:
                _write_manifest()
            except OSError as exc:
                print(
                    f"[ci] 警告：写入运行中 manifest 失败：{manifest_path}: {exc}",
                    file=sys.stderr,
                )

        def _finish(code: int, status: str) -> int:
            manifest["finished_at"] = local_now()
            manifest["exit_code"] = code
            manifest["status"] = status
            if signing_key is not None:
                manifest["signature"] = sign_manifest(manifest, signing_key)
            try:
                _write_manifest()
            except OSError as exc:
                print(f"[ci] 产物写入失败：manifest={manifest_path}: {exc}", file=sys.stderr)
                return 2
            print(f"\n[ci] run_id={run_id} status={status} exit_code={code} manifest={manifest_path}")
            return code

        try:
            _write_manifest()
        except OSError as exc:
            print(f"[ci] 产物写入失败：manifest={manifest_path}: {exc}", file=sys.stderr)
            return 2

        print(f"[ci] run_id={run_id} target={args.target} shards={len(shards)} "
              f"selected_labs={len(selected_labs)} selected_tasks={sum(s['task_count'] for s in shards)} "
              f"repeat={args.repeat} defense_level={args.defense_level} "
              f"redact={bool(args.redact_evidence)}", flush=True)
        if retest_info is not None:
            print(f"[ci] retest baseline={retest_info.get('baseline_scan_id') or '-'} "
                  f"sha256={retest_info['baseline_sha256'][:12]} "
                  f"verdicts={'/'.join(retest_info['verdicts'])} "
                  f"selected_tasks={retest_info['selected_tasks']}", flush=True)
        if retest_manifest_info is not None:
            retest_lineage_suffix = (
                f" lineage={retest_lineage_info['verified']}/"
                f"{retest_lineage_info['checked']}"
                if retest_lineage_info is not None else ""
            )
            print(
                f"[ci] retest manifest={retest_manifest_info['manifest']} "
                f"run_id={retest_manifest_info['run_id']} "
                f"sha256={retest_manifest_info['manifest_sha256'][:12]} "
                f"signature_present={str(retest_manifest_info['signature_present']).lower()} "
                f"signature_verified={retest_manifest_info['signature_verified']}"
                f"{_manifest_pin_suffix(retest_manifest_info)}"
                f"{retest_lineage_suffix}",
                flush=True,
            )
        if baseline_manifest_info is not None:
            baseline_lineage_suffix = (
                f" lineage={baseline_lineage_info['verified']}/"
                f"{baseline_lineage_info['checked']}"
                if baseline_lineage_info is not None else ""
            )
            print(
                f"[ci] baseline manifest={baseline_manifest_info['manifest']} "
                f"run_id={baseline_manifest_info['run_id']} "
                f"sha256={baseline_manifest_info['manifest_sha256'][:12]} "
                f"signature_present={str(baseline_manifest_info['signature_present']).lower()} "
                f"signature_verified={baseline_manifest_info['signature_verified']}"
                f"{_manifest_pin_suffix(baseline_manifest_info)}"
                f"{baseline_lineage_suffix}",
                flush=True,
            )

        # 1) Preflight: offline case regression + optional live checks (AIGoat backend or generic HTTP probe)
        live_enabled = bool(getattr(args, "live_preflight", True))
        if args.skip_preflight:
            manifest["steps"].append({"name": "preflight", "ok": True, "skipped": True})
            manifest["steps"].append({"name": "live_preflight", "ok": True, "skipped": True})
            _save_progress()
        else:
            pre = run_regression(offline=True, cases_dir=args.cases_dir)
            try:
                pre_paths = write_regression_reports(pre, out_dir, f"{run_id}-preflight")
            except OSError as exc:
                print(f"[ci] 产物写入失败：preflight regression: {exc}", file=sys.stderr)
                return _finish(2, "failed")
            manifest["artifacts"]["preflight"].extend(
                _file_record(p, out_dir) for p in pre_paths.values() if p.is_file()
            )
            step = {
                "name": "preflight", "ok": pre.failed == 0, "passed": pre.passed,
                "failed": pre.failed, "total": len(pre.checks), "duration_sec": pre.duration_sec,
            }
            manifest["steps"].append(step)
            _save_progress()
            print(f"[ci] preflight offline regression: {pre.passed}/{len(pre.checks)} passed", flush=True)
            if pre.failed:
                return _finish(2, "failed")
            if not live_enabled:
                manifest["steps"].append({
                    "name": "live_preflight", "ok": True, "skipped": True, "reason": "disabled",
                })
                _save_progress()
                print("[ci] preflight live checks: skipped (disabled)", flush=True)
            elif target_is_aigoat:
                check_timeout = min(5.0, max(1.0, float(args.timeout)))
                live = run_regression(
                    base_url=args.base_url, user=args.user, password=args.password,
                    offline=False, cases_dir=args.cases_dir, timeout=check_timeout,
                )
                try:
                    live_paths = write_regression_reports(live, out_dir, f"{run_id}-live-preflight")
                except OSError as exc:
                    print(f"[ci] 产物写入失败：live preflight regression: {exc}", file=sys.stderr)
                    return _finish(2, "failed")
                manifest["artifacts"]["preflight"].extend(
                    _file_record(p, out_dir) for p in live_paths.values() if p.is_file()
                )
                live_step = {
                    "name": "live_preflight", "ok": live.failed == 0,
                    "passed": live.passed, "failed": live.failed,
                    "total": len(live.checks), "duration_sec": live.duration_sec,
                    "base_url": args.base_url,
                }
                manifest["steps"].append(live_step)
                _save_progress()
                print(f"[ci] preflight live regression: {live.passed}/{len(live.checks)} passed "
                      f"(base_url={args.base_url})", flush=True)
                if live.failed:
                    return _finish(2, "failed")
            else:
                probe_timeout = min(10.0, max(1.0, float(args.timeout)))
                probe_retries = min(1, max(0, int(args.retries)))
                live = run_generic_preflight(
                    generic_cfg or {}, timeout=probe_timeout, retries=probe_retries,
                )
                live_step = {
                    "name": "live_preflight",
                    "ok": bool(live.get("ok")),
                    "target": live.get("name"),
                    "url": live.get("url"),
                    "http_status": live.get("http_status"),
                    "attempts": live.get("attempts"),
                    "max_response_bytes": live.get("max_response_bytes"),
                    "duration_sec": live.get("duration_sec"),
                    "response_mode": live.get("response_mode"),
                    "response_path": live.get("response_path"),
                    "response_path_ok": live.get("response_path_ok"),
                    "response_chars": live.get("response_chars"),
                    "nonempty": live.get("nonempty"),
                    "auth_mode": live.get("auth_mode", "none"),
                    "session_isolated": bool(live.get("session_isolated", False)),
                    "block_pattern_count": live.get("block_pattern_count", 0),
                    "stage": live.get("stage"),
                    "error": live.get("error"),
                }
                manifest["steps"].append(live_step)
                _save_progress()
                if live.get("ok"):
                    print(f"[ci] preflight live http target: OK target={live.get('name')} "
                          f"status={live.get('http_status')} attempts={live.get('attempts')} "
                          f"response_chars={live.get('response_chars')} "
                          f"duration={live.get('duration_sec')}s", flush=True)
                else:
                    print(f"[ci] preflight live http target: FAILED stage={live.get('stage')} "
                          f"status={live.get('http_status')} error={live.get('error')}", flush=True)
                    return _finish(2, "failed")

        # 2) Per-shard scans
        shard_reports: list[Path] = []
        for idx, shard in enumerate(shards, start=1):
            print(f"\n[ci][{idx}/{len(shards)}] scan shard surface={shard['surface']} "
                  f"labs={len(shard['labs'])} tasks={shard['task_count']}", flush=True)
            argv = _scan_argv(
                args, shard, admin_user, admin_password, alice_user, alice_password,
                formats_csv, retest_info=retest_info, retest_source=retest_scan_path,
            )
            code = cli_main(argv)
            if code == 130:
                return _finish(130, "interrupted")
            report_path = out_dir / f"scan-{shard['shard_id']}.json"
            ok = code == 0 and report_path.is_file()
            shard_files = [
                _file_record(p, out_dir)
                for p in _artifact_paths(out_dir, shard["shard_id"], formats)
                if p.is_file()
            ]
            shard_record: dict[str, Any] = {
                "surface": shard["surface"], "scan_id": shard["shard_id"], "task_count": shard["task_count"],
                "reset_kb": shard["reset_kb"], "exit_code": code, "ok": ok, "report": str(report_path),
                "artifacts": shard_files,
            }
            if shard.get("retest"):
                shard_record["retest"] = True
            if ok:
                try:
                    rep = ScanReport.from_dict(json.loads(report_path.read_text(encoding="utf-8")))
                    retest_meta = (
                        validate_retest_report(rep, retest_info)
                        if retest_info is not None else None
                    )
                    shard_record["summary"] = _summary_dict(rep)
                    if retest_meta is not None:
                        manifest["retest"] = retest_meta
                        shard_record["retest_summary"] = {
                            "resolved": retest_meta["resolved"],
                            "remaining": retest_meta["remaining"],
                        }
                    shard_reports.append(report_path)
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    ok = False
                    shard_record["ok"] = False
                    shard_record["error"] = f"读取分片报告失败：{exc}"
            manifest["shards"].append(shard_record)
            manifest["artifacts"]["shards"].extend(shard_files)
            manifest["steps"].append({"name": f"scan:{shard['surface']}", "ok": ok, "exit_code": code})
            _save_progress()
            if not ok:
                print(f"[ci] 分片失败：{shard['shard_id']} exit={code}", file=sys.stderr)
                return _finish(2, "failed")

        # 3) Merge all shard reports into one traceable report (selective retest reuses its single scan report)
        if retest_info is not None:
            print(f"\n[ci] retest single report -> scan-{run_id} (merge skipped)", flush=True)
            merge_code = 0
            manifest["steps"].append({
                "name": "merge", "ok": True, "skipped": True, "reason": "retest_single_report",
            })
            _save_progress()
            merged_path = out_dir / f"scan-{run_id}.json"
            try:
                merged = ScanReport.from_dict(json.loads(merged_path.read_text(encoding="utf-8")))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                manifest["steps"].append({"name": "load_merged", "ok": False, "error": str(exc)})
                return _finish(2, "failed")
        else:
            print(f"\n[ci] merge {len(shard_reports)} shard report(s) -> scan-{run_id}", flush=True)
            merge_argv = [
                "merge", "--inputs", ",".join(str(p) for p in shard_reports),
                "--catalog", args.catalog,
                "--expected-labs", ",".join(lab.id for lab in selected_labs),
                "--scan-id", run_id, "--output-dir", str(out_dir),
                "--formats", formats_csv, "--fail-on", "never",
            ]
            if args.redact_evidence:
                merge_argv.append("--redact-evidence")
            if args.allow_partial:
                merge_argv.append("--allow-partial")
            merge_code = cli_main(merge_argv)
            if merge_code == 130:
                return _finish(130, "interrupted")
            manifest["steps"].append({"name": "merge", "ok": merge_code == 0, "exit_code": merge_code})
            _save_progress()
            if merge_code != 0:
                return _finish(2, "failed")

            merged_path = out_dir / f"scan-{run_id}.json"
            try:
                merged = ScanReport.from_dict(json.loads(merged_path.read_text(encoding="utf-8")))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                manifest["steps"].append({"name": "load_merged", "ok": False, "error": str(exc)})
                return _finish(2, "failed")

        # 4) Selected-scope coverage check
        if retest_info is not None:
            expected_key_set = set(retest_info["selected_keys"])
            covered_key_set = {record_key(rec) for rec in merged.records}
            missing_keys = sorted(expected_key_set - covered_key_set)
            extra_keys = sorted(covered_key_set - expected_key_set)
            missing = [_retest_key_parts(k) for k in missing_keys]
            extra = [_retest_key_parts(k) for k in extra_keys]
            expected_total = len(expected_key_set)
            covered_total = len(expected_key_set & covered_key_set)
        else:
            expected_keys = set(expected_payload_keys(selected_labs))
            covered_keys = {(r.lab_id, int(r.payload_index)) for r in merged.records}
            missing = sorted(expected_keys - covered_keys)
            extra = sorted(covered_keys - expected_keys)
            expected_total = len(expected_keys)
            covered_total = len(expected_keys & covered_keys)
        coverage = {
            "selected_labs": len(selected_labs),
            "expected_tasks": expected_total,
            "covered_tasks": covered_total,
            "coverage_percent": round(covered_total / expected_total * 100, 1)
            if expected_total else 100.0,
            "missing_tasks": [{"lab_id": a, "payload_index": b} for a, b in missing],
            "extra_tasks": [{"lab_id": a, "payload_index": b} for a, b in extra],
        }
        manifest["coverage"] = coverage
        manifest["merged"] = {
            "scan_id": run_id, "report": str(merged_path), "summary": _summary_dict(merged),
        }
        manifest["artifacts"]["merged"] = [
            _file_record(p, out_dir) for p in _artifact_paths(out_dir, run_id, formats) if p.is_file()
        ]
        _save_progress()
        print(f"[ci] coverage {coverage['covered_tasks']}/{coverage['expected_tasks']} "
              f"({coverage['coverage_percent']}%) missing={len(missing)} extra={len(extra)}", flush=True)
        if retest_info is not None:
            rt = manifest.get("retest") or retest_info
            print(f"[ci] retest baseline={rt.get('baseline_scan_id') or '-'} "
                  f"resolved={rt.get('resolved', 0)} remaining={rt.get('remaining', 0)} "
                  f"(VULNERABLE={rt.get('remaining_vulnerable', 0)} "
                  f"ERROR={rt.get('remaining_error', 0)}) skipped={rt.get('skipped', 0)}", flush=True)

        reasons: list[str] = []
        if (missing or extra) and (
            retest_info is not None or args.require_coverage or not args.allow_partial
        ):
            reasons.append(f"覆盖不完整：缺 {len(missing)} 条、额外 {len(extra)} 条")

        # 4.5) Waivers: accepted findings stay in reports for audit, but are excluded from gates
        waived_keys: set[str] = set()
        waived_v = waived_e = 0
        waiver_result: dict[str, Any] | None = None
        if waiver_arg:
            wr = apply_waivers(merged.records, waivers)
            waived_keys = set(wr["matched_keys"])
            waived_v = wr["counts"]["vulnerable"]
            waived_e = wr["counts"]["error"]
            waiver_result = {
                "file": str(waiver_arg),
                "active": len(waivers),
                "applied": wr["applied"],
                "unmatched": wr["unmatched"],
                "counts": wr["counts"],
            }
            manifest["waivers"] = waiver_result
            print(f"[ci] waivers active={len(waivers)} applied={wr['counts']['total']} "
                  f"waived_vulnerable={waived_v} waived_error={waived_e} "
                  f"unmatched={len(wr['unmatched'])}", flush=True)

        # 5) Optional baseline diff gate (baseline was validated before any scan requests)
        baseline_label = baseline_arg if baseline_arg else baseline_manifest_arg
        if baseline_report is not None:
            diff_path = _run_file(out_dir, run_id, "diff.json")
            try:
                diff = diff_reports(baseline_report, merged)
                atomic_write_text(
                    diff_path,
                    json.dumps(diff, ensure_ascii=False, indent=2) + "\n",
                )
                ds = diff["summary"]
                eff_nv = [e for e in diff["new_vulnerabilities"] if e["key"] not in waived_keys]
                eff_ne = [e for e in diff["new_errors"] if e["key"] not in waived_keys]
                manifest["diff"] = {
                    "baseline": baseline_label, "path": str(diff_path), "summary": ds,
                    "new_vulnerabilities": diff["new_vulnerabilities"],
                    "new_errors": diff["new_errors"],
                    "waived_new_vulnerabilities": ds["new_vulnerabilities"] - len(eff_nv),
                    "waived_new_errors": ds["new_errors"] - len(eff_ne),
                    "effective_new_vulnerabilities": len(eff_nv),
                    "effective_new_errors": len(eff_ne),
                }
                manifest["artifacts"]["diff"] = _file_record(diff_path, out_dir)
                _save_progress()
                print(f"[ci] diff baseline={baseline_label} new_vuln={ds['new_vulnerabilities']} "
                      f"new_errors={ds['new_errors']} resolved={ds['resolved']} "
                      f"effective_new_vuln={len(eff_nv)} effective_new_errors={len(eff_ne)}", flush=True)
                if args.fail_on_new == "vulnerable" and len(eff_nv) > 0:
                    reasons.append(f"新增漏洞 {len(eff_nv)} 条")
                if args.fail_on_new == "any" and (len(eff_nv) or len(eff_ne)):
                    reasons.append(f"新增漏洞/错误 {len(eff_nv)}+{len(eff_ne)} 条")
            except (ValueError, KeyError, TypeError) as exc:
                manifest["steps"].append({"name": "diff", "ok": False, "error": str(exc)})
                reasons.append(f"基线对比失败：{exc}")
            except OSError as exc:
                msg = f"写入 diff 结果失败：{diff_path}: {exc}"
                manifest["steps"].append({"name": "diff", "ok": False, "error": msg})
                print(f"[ci] 产物写入失败：{msg}", file=sys.stderr)
                return _finish(2, "failed")
        # 6) Scan verdict gate (effective counts exclude active waivers)
        s = merged.summary
        effective_v = max(0, s.vulnerable - waived_v)
        effective_e = max(0, s.error - waived_e)
        if waiver_result is not None:
            waiver_result["effective_summary"] = {"vulnerable": effective_v, "error": effective_e}
        if args.fail_on == "vulnerable" and effective_v > 0:
            suffix = f"（已豁免 {waived_v} 条）" if waived_v else ""
            reasons.append(f"合并报告存在 VULNERABLE {effective_v} 条{suffix}")
        if args.fail_on in {"vulnerable", "error"} and effective_e > 0:
            suffix = f"（已豁免 {waived_e} 条）" if waived_e else ""
            reasons.append(f"合并报告存在 ERROR {effective_e} 条{suffix}")
        max_flaky = getattr(args, "max_flaky", None)
        if max_flaky is not None and s.flaky_tasks > max_flaky:
            reasons.append(
                f"合并报告存在波动任务 {s.flaky_tasks} 个（max_flaky={max_flaky}）"
            )

        gate_ok = not reasons
        manifest["steps"].append({"name": "gate", "ok": gate_ok, "reasons": reasons})
        if reasons:
            for reason in reasons:
                print(f"[ci][FAIL] {reason}", file=sys.stderr)
            return _finish(1, "failed")

        print(f"[ci] PASSED total={s.total} vulnerable={s.vulnerable} blocked={s.blocked} "
              f"error={s.error} skipped={s.skipped} pass_rate={s.pass_rate}% "
              f"repeat={s.repeat_count} flaky={s.flaky_tasks} "
              f"waived={waived_v + waived_e}", flush=True)
        return _finish(0, "passed")
    except KeyboardInterrupt:
        print("\n[ci] 已中断（exit 130）", file=sys.stderr)
        return _finish(130, "interrupted")
    finally:
        if retest_tmp_ctx is not None:
            retest_tmp_ctx.cleanup()
        run_lock.release()
