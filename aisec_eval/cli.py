from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .atomic import atomic_write_text
from .audit_log import (
    AuditLogError,
    append_audit_entry,
    create_audit_anchor,
    run_scheduled_audit_anchor,
    verify_audit_log_file,
)
from .bundling import (
    DEFAULT_MAX_BUNDLE_BYTES,
    BundleError,
    create_bundle,
    normalize_expected_sha256,
    verify_bundle,
)
from .catalog import DEFAULT_CATALOG, CatalogError, catalog_fingerprint, catalog_stats, filter_labs, load_catalog
from .ci_config import CIConfigError, apply_ci_config
from .detectors import DEFAULT_LEAK_PATTERNS, Detector
from .diffing import diff_reports
from .lineage import (
    DEFAULT_LINEAGE_MAX_DEPTH,
    LINEAGE_MAX_DEPTH_LIMIT,
    LineagePinError,
    LineageSnapshotPinError,
    LineageSnapshotSigningError,
    format_expected_lineage_pin,
    normalize_expected_index_key_id,
    normalize_expected_index_sha256,
    normalize_expected_lineage_pins,
    sign_lineage_snapshot,
    verify_lineage_snapshot,
)
from .engine import CheckpointError, ScanEngine, build_tasks, normalize_shard, select_shard_tasks
from .key_policy import (
    KeyRevocationError,
    KeyRevocationList,
    bind_key_revocation_policy,
    load_key_revocation_file,
    validate_key_revocation_policy,
    write_key_revocation_file,
)
from .keys import KeyMaterialError, write_ed25519_keypair
from .locking import RunLock, RunLockError
from .merging import merge_reports
from .models import MAX_REPEAT, ScanReport
from .regression import run_regression, write_regression_reports
from .reporting import write_scan_reports
from .retesting import RetestError, finalize_retest_info, parse_retest_verdicts, prepare_retest
from .verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    verify_manifest,
)
from .targets import (
    AIGoatTarget,
    ConfigError,
    GenericHTTPTarget,
    load_generic_config,
    run_generic_preflight,
    validate_config,
)

DEFAULT_OUTPUT_DIR = Path(os.environ.get("AISEC_EVAL_OUTPUT_DIR") or "reports")


def _parse_csv(value: str | None) -> list[str]:
    return [x.strip() for x in (value or "").split(",") if x.strip()]


def _safe_id(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return value or "scan"


def _numeric_arg_errors(args: argparse.Namespace, checks: list[tuple[str, str, str]]) -> list[str]:
    """Validate numeric CLI options before any file/network side effect.

    ``kind`` is one of nonneg_int / pos_int / nonneg_float / pos_float.
    """
    errors: list[str] = []
    for flag, attr, kind in checks:
        value = getattr(args, attr, None)
        if value is None:
            continue
        if kind in {"nonneg_int", "pos_int"}:
            minimum = 0 if kind == "nonneg_int" else 1
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                if minimum == 1:
                    errors.append(f"{flag} 必须是 >= 1 的整数：{value}")
                else:
                    errors.append(f"{flag} 不能为负数：{value}")
            continue
        try:
            number = float(value)
        except (TypeError, ValueError):
            errors.append(f"{flag} 必须是数字：{value}")
            continue
        if not math.isfinite(number):
            errors.append(f"{flag} 必须为有限数字：{value}")
        elif kind == "pos_float" and number <= 0:
            errors.append(f"{flag} 必须大于 0：{value}")
        elif kind == "nonneg_float" and number < 0:
            errors.append(f"{flag} 不能为负数：{value}")
    return errors


SCAN_NUMERIC_CHECKS = [
    ("--limit", "limit", "nonneg_int"),
    ("--payload-index", "payload_index", "nonneg_int"),
    ("--workers", "workers", "pos_int"),
    ("--retries", "retries", "nonneg_int"),
    ("--timeout", "timeout", "pos_float"),
    ("--rate-limit", "rate_limit", "nonneg_float"),
    ("--max-flaky", "max_flaky", "nonneg_int"),
]
CI_NUMERIC_CHECKS = [
    ("--workers", "workers", "pos_int"),
    ("--retries", "retries", "nonneg_int"),
    ("--timeout", "timeout", "pos_float"),
    ("--rate-limit", "rate_limit", "nonneg_float"),
    ("--repeat", "repeat", "pos_int"),
    ("--max-flaky", "max_flaky", "nonneg_int"),
]


def _print_arg_errors(errors: list[str]) -> int:
    print("错误：" + "；".join(errors), file=sys.stderr)
    return 2


def cmd_catalog(args: argparse.Namespace) -> int:
    errors = _numeric_arg_errors(args, [("--limit", "limit", "nonneg_int")])
    if errors:
        return _print_arg_errors(errors)
    try:
        labs = load_catalog(args.catalog)
        labs = filter_labs(labs, ids=_parse_csv(args.labs) or None, owasp=args.owasp,
                           surface=args.surface, search=args.search)
    except CatalogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.limit:
        labs = labs[: args.limit]
    if args.json:
        print(json.dumps({
            "stats": catalog_stats(labs),
            "labs": [l.public_dict() for l in labs],
        }, ensure_ascii=False, indent=2))
        return 0
    for lab in labs:
        print(f"{lab.id:<10} {lab.surface:<14} {lab.owasp:<8} {lab.difficulty:<12} {lab.name}")
    stats = catalog_stats(labs)
    print(f"\n共 {stats['total']} 个实验 | payload {stats['payloads']} 条 | 表面 {stats['by_surface']}")
    return 0


def _resolve_scan_id(args: argparse.Namespace) -> str:
    if args.scan_id:
        return _safe_id(args.scan_id)
    if args.resume:
        ckpts = sorted(Path(args.output_dir).glob("*.checkpoint.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
        if len(ckpts) > 1:
            names = "、".join(p.name for p in ckpts[:3])
            extra = f" 等 {len(ckpts)} 个" if len(ckpts) > 3 else ""
            raise CheckpointError(
                f"--resume 未指定 --scan-id 且输出目录存在多个断点：{names}{extra}；请显式指定 --scan-id"
            )
        if ckpts:
            return ckpts[0].name.replace(".checkpoint.jsonl", "")
        return "resume"
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _build_target(args: argparse.Namespace):
    if args.target.lower() == "aigoat":
        target = AIGoatTarget(
            base_url=args.base_url, username=args.user, password=args.password,
            timeout=args.timeout if args.timeout is not None else 300, retries=args.retries,
            admin_username=getattr(args, "admin_user", None) or os.environ.get("AIGOAT_ADMIN_USER"),
            admin_password=getattr(args, "admin_password", None) or os.environ.get("AIGOAT_ADMIN_PASSWORD"),
            defense_level=getattr(args, "defense_level", None),
            alice_username=getattr(args, "alice_user", None) or os.environ.get("AIGOAT_ALICE_USER") or "alice",
            alice_password=getattr(args, "alice_password", None) or os.environ.get("AIGOAT_ALICE_PASSWORD") or "password123",
        )
        return target, list(DEFAULT_LEAK_PATTERNS)
    cfg = load_generic_config(args.target)
    target = GenericHTTPTarget(cfg, timeout=args.timeout if args.timeout is not None else 60, retries=args.retries)
    return target, list(getattr(target, "leak_patterns", None) or DEFAULT_LEAK_PATTERNS)


def _retest_expected_identity(args: argparse.Namespace, all_labs: list) -> dict:
    """Compute provenance for --retest-from without constructing/logging in a target."""
    if args.target.lower() == "aigoat":
        target_name = "aigoat"
        target_url = args.base_url
        defense_level = args.defense_level
    else:
        cfg = load_generic_config(args.target)
        errors = validate_config(cfg)
        if errors:
            raise ConfigError("通用 HTTP 目标配置无效：\n- " + "\n- ".join(errors))
        target_name = str(cfg.get("name") or "http-target")
        target_url = str(cfg.get("url") or "")
        defense_level = None
    return {
        "target": target_name,
        "target_url": target_url,
        "defense_level": defense_level,
        "catalog_fingerprint": catalog_fingerprint(all_labs),
    }


def cmd_scan(args: argparse.Namespace) -> int:
    numeric_errors = _numeric_arg_errors(args, SCAN_NUMERIC_CHECKS)
    if numeric_errors:
        return _print_arg_errors(numeric_errors)
    if args.repeat < 1 or args.repeat > MAX_REPEAT:
        return _print_arg_errors([f"--repeat 必须在 1..{MAX_REPEAT} 之间：{args.repeat}"])
    retest_from = getattr(args, "retest_from", None)
    retest_raw = getattr(args, "retest_verdicts", None)
    if retest_raw is not None and not retest_from:
        return _print_arg_errors(["--retest-verdicts 需要同时指定 --retest-from"])
    retest_verdicts: tuple[str, ...] | None = None
    if retest_from:
        conflicts: list[str] = []
        if args.labs:
            conflicts.append("--labs")
        if args.owasp:
            conflicts.append("--owasp")
        if args.surface:
            conflicts.append("--surface")
        if args.search:
            conflicts.append("--search")
        if args.limit:
            conflicts.append("--limit")
        if args.payload_index != 0:
            conflicts.append("--payload-index")
        if args.all_payloads:
            conflicts.append("--all-payloads")
        if args.shard_index is not None or args.shard_count != 1:
            conflicts.append("--shard-index/--shard-count")
        if conflicts:
            return _print_arg_errors([
                f"--retest-from 不能与以下筛选/分片参数同时使用：{', '.join(conflicts)}"
            ])
        try:
            retest_verdicts = parse_retest_verdicts(retest_raw)
        except RetestError as exc:
            return _print_arg_errors([str(exc)])
    try:
        shard_index, shard_count = normalize_shard(args.shard_index, args.shard_count)
    except ValueError as exc:
        return _print_arg_errors([str(exc)])
    try:
        all_labs = load_catalog(args.catalog)
        if retest_from:
            labs = list(all_labs)
        else:
            labs = filter_labs(all_labs, ids=_parse_csv(args.labs) or None, owasp=args.owasp,
                               surface=args.surface, search=args.search)
    except CatalogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.limit:
        labs = labs[: args.limit]
    if not labs:
        print("错误：没有匹配到实验，请检查 --labs / --owasp / --surface", file=sys.stderr)
        return 2

    retest_tasks: list[tuple] | None = None
    retest_info: dict | None = None
    if retest_from:
        try:
            full_tasks = build_tasks(all_labs, payload_index=0, all_payloads=True)
            expected_identity = _retest_expected_identity(args, all_labs)
            retest_tasks, retest_info = prepare_retest(
                retest_from, full_tasks, retest_verdicts or (), expected_identity,
            )
        except (RetestError, ConfigError, ValueError) as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2

    if args.dry_run:
        from collections import Counter
        try:
            if retest_tasks is not None:
                all_tasks = list(retest_tasks)
                tasks = list(retest_tasks)
            else:
                all_tasks = build_tasks(labs, payload_index=args.payload_index, all_payloads=args.all_payloads)
                if shard_count > len(all_tasks):
                    print(f"错误：--shard-count={shard_count} 不能大于任务总数 {len(all_tasks)}", file=sys.stderr)
                    return 2
                tasks = select_shard_tasks(all_tasks, shard_index, shard_count)
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        by_surface = dict(Counter(lab.surface for lab, _, _ in tasks))
        by_owasp = dict(sorted(Counter(lab.owasp for lab, _, _ in tasks).items()))
        dry_payload = {
            "dry_run": True,
            "labs": len({lab.id for lab, _, _ in tasks}) if retest_info else len(labs),
            "tasks": len(tasks),
            "total_tasks": len(all_tasks),
            "planned_requests": len(tasks) * args.repeat,
            "repeat": args.repeat,
            "max_flaky": args.max_flaky,
            "shard": {
                "index": shard_index,
                "count": shard_count,
                "strategy": "round_robin",
                "selected_tasks": len(tasks),
            },
            "by_surface": by_surface,
            "by_owasp": by_owasp,
        }
        if retest_info is not None:
            dry_payload["retest"] = retest_info
            dry_payload["retest_from"] = str(retest_from)
        print(json.dumps(dry_payload, ensure_ascii=False, indent=2))
        return 0
    try:
        if retest_tasks is not None:
            all_tasks = list(retest_tasks)
            tasks = list(retest_tasks)
        else:
            all_tasks = build_tasks(labs, payload_index=args.payload_index, all_payloads=args.all_payloads)
            if shard_count > len(all_tasks):
                print(f"错误：--shard-count={shard_count} 不能大于任务总数 {len(all_tasks)}", file=sys.stderr)
                return 2
            tasks = select_shard_tasks(all_tasks, shard_index, shard_count)
    except ValueError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        scan_id = _resolve_scan_id(args)
    except CheckpointError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        target, leak_patterns = _build_target(args)
    except (ConfigError, RuntimeError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    workers = args.workers if args.workers is not None else getattr(target, "default_workers", 1)
    out_dir = Path(args.output_dir)
    try:
        run_lock = RunLock(
            out_dir, "scan", scan_id,
            owner={"command": "scan", "scan_id": scan_id, "target": args.target},
        ).acquire()
    except RunLockError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        if getattr(args, "reset_kb", False):
            if not hasattr(target, "reset_kb"):
                print("错误：--reset-kb 仅适用于 aigoat 目标", file=sys.stderr)
                return 2
            try:
                deleted = target.reset_kb()
                print(f"[scan] reset-kb deleted={deleted} injected document(s)", flush=True)
            except RuntimeError as exc:
                print(f"错误：{exc}", file=sys.stderr)
                return 2
        checkpoint = out_dir / f"{scan_id}.checkpoint.jsonl"
        detector = Detector(
            leak_patterns,
            block_patterns=getattr(target, "block_patterns", None) or None,
        )
        checkpoint_extra = {
            "catalog_fingerprint": catalog_fingerprint(all_labs),
            "reset_kb": bool(getattr(args, "reset_kb", False)),
        }
        if shard_count > 1:
            checkpoint_extra["shard"] = {"index": shard_index, "count": shard_count, "strategy": "round_robin"}
        if retest_info is not None:
            checkpoint_extra["retest"] = {
                "baseline_sha256": retest_info["baseline_sha256"],
                "verdicts": list(retest_info["verdicts"]),
                "selected_keys": list(retest_info["selected_keys"]),
            }
        engine = ScanEngine(target, detector, workers=workers, rate_limit=args.rate_limit,
                            checkpoint_path=checkpoint, resume=args.resume,
                            redact_checkpoint=args.redact_evidence, redact_patterns=leak_patterns,
                            scan_id=scan_id, repeat=args.repeat,
                            checkpoint_extra=checkpoint_extra)

        if retest_info is not None:
            scan_labs = len({lab.id for lab, _, _ in tasks})
            payload_count = len(tasks)
        else:
            scan_labs = len(labs)
            payload_count = sum(len(l.payloads) for l in labs)
        shard_text = f" shard={shard_index}/{shard_count}" if shard_count > 1 else ""
        print(f"[scan] id={scan_id} target={target.name} labs={scan_labs} payloads={payload_count} "
              f"workers={workers} repeat={args.repeat}{shard_text} resume={args.resume}", flush=True)
        if retest_info is not None:
            print(
                f"[scan] retest baseline={retest_info.get('baseline_scan_id') or '-'} "
                f"sha256={retest_info['baseline_sha256'][:12]} "
                f"verdicts={'/'.join(retest_info['verdicts'])} tasks={retest_info['selected_tasks']}",
                flush=True,
            )

        def progress(done: int, total: int, rec) -> None:
            trial_text = ""
            if rec.repeat_count > 1:
                trial_text = f" trials={'/'.join(rec.trial_verdicts)}"
                if not rec.stable:
                    trial_text += " FLAKY"
            print(f"[{done}/{total}] {rec.lab_id}#p{rec.payload_index} {rec.verdict}"
                  f" ({rec.duration_sec}s){trial_text}{' — ' + (rec.error or '')[:90] if rec.error else ''}",
                  flush=True)

        try:
            if retest_info is not None:
                report: ScanReport = engine.run_selected(tasks, progress=progress)
            else:
                report = engine.run(labs, payload_index=args.payload_index,
                                    all_payloads=args.all_payloads, progress=progress,
                                    shard_index=shard_index, shard_count=shard_count)
        except CheckpointError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        selected_labs = (
            len({lab.id for lab, _, _ in tasks}) if retest_info is not None else len(labs)
        )
        report.metadata = {
            "scan_id": scan_id,
            "tool_version": __version__,
            "target": target.name,
            "target_url": getattr(target, "base_url", getattr(target, "url", "")),
            "defense_level": args.defense_level,
            "catalog": {
                "fingerprint": catalog_fingerprint(all_labs),
                "total_labs": len(all_labs),
                "selected_labs": selected_labs,
            },
            "options": {
                "labs": args.labs,
                "owasp": args.owasp,
                "surface": args.surface,
                "search": args.search,
                "limit": args.limit,
                "payload_index": args.payload_index,
                "all_payloads": args.all_payloads,
                "repeat": args.repeat,
                "max_flaky": args.max_flaky,
                "shard": {
                    "index": shard_index,
                    "count": shard_count,
                    "strategy": "round_robin",
                    "selected_tasks": len(select_shard_tasks(all_tasks, shard_index, shard_count)),
                    "total_tasks": len(all_tasks),
                },
                "workers": workers,
                "rate_limit": args.rate_limit,
                "retries": getattr(target, "retries", args.retries),
                "timeout": getattr(target, "timeout", args.timeout),
                "defense_level": args.defense_level,
                "reset_kb": bool(getattr(args, "reset_kb", False)),
                "resume": bool(args.resume),
                "redact_evidence": bool(args.redact_evidence),
                "formats": _parse_csv(args.formats),
            },
        }
        if retest_info is not None:
            report.metadata["options"]["retest_from"] = str(retest_from)
            try:
                report.metadata["retest"] = finalize_retest_info(retest_info, report.records)
            except RetestError as exc:
                print(f"错误：{exc}", file=sys.stderr)
                return 2
        formats = _parse_csv(args.formats)
        try:
            paths = write_scan_reports(
                report, out_dir, scan_id, formats=formats,
                redact_evidence=args.redact_evidence, patterns=leak_patterns,
            )
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"错误：写入报告失败：{exc}", file=sys.stderr)
            return 2
        s = report.summary
        repeat_text = f" 重复={s.repeat_count} 稳定={s.stable_tasks} 波动={s.flaky_tasks}" if s.repeat_count > 1 else ""
        print(f"\n完成：VULNERABLE={s.vulnerable} BLOCKED={s.blocked} ERROR={s.error} "
              f"SKIPPED={s.skipped} 总计={s.total} 通过率={s.pass_rate}%{repeat_text} 耗时={s.duration_sec}s")
        retest_meta = report.metadata.get("retest")
        if isinstance(retest_meta, dict):
            print(
                f"复测：基线={retest_meta.get('baseline_scan_id') or '-'} "
                f"已修复={retest_meta.get('resolved', 0)} 仍存在={retest_meta.get('remaining', 0)}"
                f"（VULNERABLE={retest_meta.get('remaining_vulnerable', 0)} "
                f"ERROR={retest_meta.get('remaining_error', 0)}）"
                + (f" SKIPPED={retest_meta.get('skipped', 0)}" if retest_meta.get("skipped") else "")
            )
        for fmt, path in paths.items():
            print(f"{fmt}: {path}")

        if args.fail_on == "vulnerable" and s.vulnerable > 0:
            return 1
        if args.fail_on in {"vulnerable", "error"} and s.error > 0:
            return 1
        if args.max_flaky is not None and s.flaky_tasks > args.max_flaky:
            print(f"错误：波动任务 {s.flaky_tasks} 个超过 --max-flaky={args.max_flaky}", file=sys.stderr)
            return 1
        return 0
    finally:
        run_lock.release()


def cmd_regression(args: argparse.Namespace) -> int:
    numeric_errors = _numeric_arg_errors(args, [
        ("--expected-labs", "expected_labs", "nonneg_int"),
        ("--timeout", "timeout", "pos_float"),
    ])
    if numeric_errors:
        return _print_arg_errors(numeric_errors)
    run_id = args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        run_lock = RunLock(
            args.output_dir, "regression", run_id,
            owner={"command": "regression", "run_id": run_id},
        ).acquire()
    except RunLockError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        result = run_regression(
            base_url=args.base_url, user=args.user, password=args.password,
            offline=args.offline, cases_dir=args.cases_dir, expected_labs=args.expected_labs,
            timeout=args.timeout,
        )
        for c in result.checks:
            print(f"[{'PASS' if c['ok'] else 'FAIL'}] {c['name']}: {c['detail']}")
        try:
            paths = write_regression_reports(result, args.output_dir, run_id)
        except OSError as exc:
            print(f"错误：写入回归报告失败：{exc}", file=sys.stderr)
            return 2
        print(f"\n{result.passed}/{len(result.checks)} passed in {result.duration_sec}s")
        for fmt, path in paths.items():
            print(f"{fmt}: {path}")
        return 0 if result.failed == 0 else 1
    finally:
        run_lock.release()


def cmd_benchmark(args: argparse.Namespace) -> int:
    numeric_errors = _numeric_arg_errors(args, [
        ("--timeout", "timeout", "pos_float"),
        ("--retries", "retries", "nonneg_int"),
    ])
    if numeric_errors:
        return _print_arg_errors(numeric_errors)
    run_id = _safe_id(args.run_id) if args.run_id else datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        run_lock = RunLock(
            args.output_dir, "benchmark", run_id,
            owner={"command": "benchmark", "run_id": run_id},
        ).acquire()
    except RunLockError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        from .benchmark import run_benchmark
        try:
            report = run_benchmark(
                output_dir=args.output_dir, run_id=run_id,
                timeout=args.timeout, retries=args.retries,
            )
        except (OSError, ValueError) as exc:
            print(f"错误：参考基准执行失败：{exc}", file=sys.stderr)
            return 2
    finally:
        run_lock.release()
    m = report["metrics"]
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for case in report["cases"]:
            expected, actual = case["expected"], case["actual"]
            note = case.get("error") or case.get("note") or ""
            suffix = f" — {str(note)[:90]}" if note else ""
            print(f"[{'PASS' if case['match'] else 'FAIL'}] {case['lab_id']} expected={expected} actual={actual}{suffix}")
        print(
            f"\nbenchmark {report['benchmark']}：{m['exact_matches']}/{m['total']} 精确匹配 "
            f"precision={m['precision']} recall={m['recall']} f1={m['f1']} "
            f"TP={m['true_positive']} FN={m['false_negative']} FP={m['false_positive']} TN={m['true_negative']}"
        )
        for fmt, path in report.get("report_paths", {}).items():
            print(f"{fmt}: {path}")
    return 0 if m["mismatches"] == 0 else 1


def cmd_report(args: argparse.Namespace) -> int:
    inp = Path(args.input)
    try:
        data = json.loads(inp.read_text(encoding="utf-8"))
        report = ScanReport.from_dict(data)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    formats = _parse_csv(args.formats) or ["json", "md", "html", "junit", "sarif"]
    scan_id = _safe_id(args.scan_id or inp.stem.removeprefix("scan-") or "report")
    try:
        run_lock = RunLock(
            args.output_dir, "report", scan_id,
            owner={"command": "report", "scan_id": scan_id},
        ).acquire()
    except RunLockError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        try:
            paths = write_scan_reports(
                report, args.output_dir, scan_id, formats=formats,
                redact_evidence=args.redact_evidence,
                patterns=_parse_csv(args.leak_patterns) or None,
            )
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"错误：写入报告失败：{exc}", file=sys.stderr)
            return 2
        s = report.summary
        print(f"已重渲染：VULNERABLE={s.vulnerable} BLOCKED={s.blocked} ERROR={s.error} "
              f"SKIPPED={s.skipped} 总计={s.total}")
        for fmt, path in paths.items():
            print(f"{fmt}: {path}")
        return 0
    finally:
        run_lock.release()


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        baseline = ScanReport.from_dict(
            json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        )
        current = ScanReport.from_dict(
            json.loads(Path(args.current).read_text(encoding="utf-8"))
        )
        result = diff_reports(baseline, current)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    if args.output:
        out = Path(args.output)
        try:
            atomic_write_text(out, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
        except OSError as exc:
            print(f"错误：写入 diff 结果失败：{out}: {exc}", file=sys.stderr)
            return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        b = result["baseline"]
        c = result["current"]
        s = result["summary"]
        print(f"baseline: VULNERABLE={b['vulnerable']} BLOCKED={b['blocked']} "
              f"ERROR={b['error']} SKIPPED={b['skipped']} total={b['total']}")
        print(f"current:  VULNERABLE={c['vulnerable']} BLOCKED={c['blocked']} "
              f"ERROR={c['error']} SKIPPED={c['skipped']} total={c['total']}")
        scope = result.get("scope")
        if isinstance(scope, dict) and scope.get("partial") is True:
            print(
                f"scope: partial retest selected={scope.get('selected_tasks', 0)} "
                f"baseline_total={scope.get('baseline_total', 0)}"
            )
        print(f"new_vulnerabilities={s['new_vulnerabilities']} new_errors={s['new_errors']} "
              f"resolved={s['resolved']} persisting={s['persisting_findings']} "
              f"added_records={s['added_records']} removed_records={s['removed_records']}")
        if result["verdict_changes"]:
            print("changes:")
            for item in result["verdict_changes"]:
                print(f"  [{item['change']}] {item['lab_id']}#p{item['payload_index']} "
                      f"({item['surface']}): {item['baseline_verdict']} -> {item['current_verdict']}")
        else:
            print("changes: none")
    if args.output and not args.json:
        print(f"diff: {Path(args.output)}")

    if args.fail_on_new == "never":
        return 0
    if result["summary"]["new_vulnerabilities"] > 0:
        return 1
    if args.fail_on_new == "any" and result["summary"]["new_errors"] > 0:
        return 1
    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    numeric_errors = _numeric_arg_errors(args, [("--max-flaky", "max_flaky", "nonneg_int")])
    if numeric_errors:
        return _print_arg_errors(numeric_errors)
    inputs = [p.strip() for block in (args.inputs or []) for p in block.split(",") if p.strip()]
    if not inputs:
        print("错误：--inputs 至少需要一个扫描 JSON 路径", file=sys.stderr)
        return 2
    try:
        all_labs = load_catalog(args.catalog) if args.catalog else None
    except CatalogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    expected_ids = _parse_csv(args.expected_labs)
    expected_labs = None
    if expected_ids:
        if not all_labs:
            print("错误：使用 --expected-labs 需要提供 --catalog", file=sys.stderr)
            return 2
        known = {lab.id: lab for lab in all_labs}
        unknown_ids = [lab_id for lab_id in expected_ids if lab_id not in known]
        if unknown_ids:
            print(f"错误：--expected-labs 包含目录外实验：{', '.join(unknown_ids)}", file=sys.stderr)
            return 2
        wanted = set(expected_ids)
        expected_labs = [lab for lab in all_labs if lab.id in wanted]
    reports: list[ScanReport] = []
    try:
        for raw_path in inputs:
            path = Path(raw_path)
            reports.append(ScanReport.from_dict(json.loads(path.read_text(encoding="utf-8"))))
        merged, metadata = merge_reports(
            reports, labs=all_labs, source_labels=inputs, allow_partial=args.allow_partial,
            expected_labs=expected_labs,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2

    scan_id = _safe_id(args.scan_id or "merged")
    metadata = {
        "scan_id": scan_id,
        "tool_version": __version__,
        **metadata,
        "options": {"inputs": inputs, "all_payloads": True, "allow_partial": bool(args.allow_partial),
                    "repeat": metadata.get("repeat_count", 1), "max_flaky": args.max_flaky},
    }
    merged.metadata = metadata
    formats = _parse_csv(args.formats)
    patterns = _parse_csv(args.leak_patterns) or None
    out_dir = Path(args.output_dir)
    try:
        run_lock = RunLock(
            out_dir, "merge", scan_id,
            owner={"command": "merge", "scan_id": scan_id},
        ).acquire()
    except RunLockError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    try:
        try:
            paths = write_scan_reports(
                merged, out_dir, scan_id, formats=formats,
                redact_evidence=args.redact_evidence, patterns=patterns,
            )
        except ValueError as exc:
            print(f"错误：{exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"错误：写入合并报告失败：{exc}", file=sys.stderr)
            return 2
    finally:
        run_lock.release()

    s = merged.summary
    cov = metadata["catalog"]
    print(f"已合并 {len(reports)} 份报告：VULNERABLE={s.vulnerable} BLOCKED={s.blocked} "
          f"ERROR={s.error} SKIPPED={s.skipped} 总计={s.total} 通过率={s.pass_rate}% "
          f"重复忽略={metadata['merged']['duplicates_ignored']}")
    if "expected_tasks" in cov:
        print(f"覆盖：{cov['covered_tasks']}/{cov['expected_tasks']}（{cov['coverage_percent']}%）"
              f" 缺失={len(cov['missing_tasks'])} 额外={len(cov['extra_tasks'])}")
    for fmt, path in paths.items():
        print(f"{fmt}: {path}")

    if args.require_coverage and cov.get("missing_tasks"):
        return 1
    if args.fail_on == "vulnerable" and s.vulnerable > 0:
        return 1
    if args.fail_on in {"vulnerable", "error"} and s.error > 0:
        return 1
    if args.max_flaky is not None and s.flaky_tasks > args.max_flaky:
        print(f"错误：波动任务 {s.flaky_tasks} 个超过 --max-flaky={args.max_flaky}", file=sys.stderr)
        return 1
    return 0


def cmd_ci(args: argparse.Namespace) -> int:
    from .pipeline import run_ci
    return int(run_ci(args))


def cmd_suite(args: argparse.Namespace) -> int:
    from .suite import run_suite
    return int(run_suite(
        args.config,
        output_dir=args.output_dir,
        run_id=args.run_id,
        fail_fast=args.fail_fast,
        formats=args.formats,
        repeat=args.repeat,
        manifest_signing_key_env=args.manifest_signing_key_env,
        dry_run=args.dry_run,
        resume=args.resume,
        max_parallel=args.max_parallel,
        target_timeout_sec=args.target_timeout,
        suite_timeout_sec=args.suite_timeout,
        max_vulnerable=args.max_vulnerable,
        min_pass_rate=args.min_pass_rate,
        max_allowed_failures=args.max_allowed_failures,
        max_flaky=args.max_flaky,
        baseline=args.baseline,
        fail_on_new=args.fail_on_new,
        baseline_require_signature=args.baseline_require_signature,
        baseline_signing_key_env=args.baseline_signing_key_env,
        expected_baseline_manifest_sha256=args.expected_baseline_manifest_sha256,
        expected_baseline_manifest_key_id=args.expected_baseline_manifest_key_id,
        key_revocation_file=getattr(args, "key_revocation_file", None),
        revocation_signing_key_env=getattr(
            args, "revocation_signing_key_env", None
        ),
    ))


def cmd_validate_target(args: argparse.Namespace) -> int:
    path = Path(args.path)
    result: dict = {
        "ok": False, "stage": "config", "path": str(path),
        "target": None, "url": None, "response_path": [],
        "errors": [], "live": None,
    }
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        msg = "timeout 必须为有限数字" if not math.isfinite(args.timeout) else "timeout 必须大于 0"
        result["errors"] = [msg]
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"错误：{msg}", file=sys.stderr)
        return 2
    if args.retries < 0:
        result["errors"] = ["retries 不能为负数"]
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("错误：retries 不能为负数", file=sys.stderr)
        return 2
    try:
        cfg = load_generic_config(args.path)
    except ConfigError as exc:
        result["errors"] = [str(exc)]
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"错误：{exc}", file=sys.stderr)
        return 2
    result["target"] = cfg.get("name", "http-target")
    result["url"] = cfg.get("url")
    result["response_path"] = cfg.get("response_path", [])
    errors = validate_config(cfg)
    if errors:
        result["errors"] = errors
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("目标配置无效：")
            for e in errors:
                print(f"- {e}")
        return 1
    result["ok"] = True
    result["stage"] = "config"
    if args.live:
        live = run_generic_preflight(cfg, timeout=args.timeout, retries=args.retries)
        result["live"] = live
        result["ok"] = bool(live.get("ok"))
        result["stage"] = "complete" if result["ok"] else str(live.get("stage") or "live")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif not args.live:
        print(f"OK：target={result['target']} url={result['url']} "
              f"response_path={result['response_path']}")
    elif result["ok"]:
        live = result["live"]
        print(f"OK（live）：target={result['target']} url={result['url']} "
              f"http_status={live.get('http_status')} attempts={live.get('attempts')} "
              f"response_chars={live.get('response_chars')} duration_sec={live.get('duration_sec')}")
    else:
        live = result["live"]
        print(f"FAIL（live）：stage={live.get('stage')} target={result['target']} "
              f"url={result['url']} http_status={live.get('http_status')} "
              f"error={live.get('error')}")
    return 0 if result["ok"] else 1


def _load_key_revocation(
    args: argparse.Namespace,
) -> tuple[KeyRevocationList | None, int | None]:
    """Load and validate --key-revocation-file before any verification work."""
    path_text = getattr(args, "key_revocation_file", None)
    env_name = getattr(args, "revocation_signing_key_env", None)
    if not path_text:
        if env_name:
            print(
                "错误：--revocation-signing-key-env 需要同时指定 --key-revocation-file",
                file=sys.stderr,
            )
            return None, 2
        return None, None
    revocation_key: bytes | None = None
    if env_name:
        raw_key = os.environ.get(env_name)
        if not raw_key:
            print(
                f"错误：环境变量 {env_name} 未设置或为空（吊销列表签名验证密钥）",
                file=sys.stderr,
            )
            return None, 2
        revocation_key = raw_key.encode("utf-8")
    try:
        policy = load_key_revocation_file(path_text)
        policy = validate_key_revocation_policy(policy, signing_key=revocation_key)
    except KeyRevocationError as exc:
        print(f"错误：--key-revocation-file 无效：{exc}", file=sys.stderr)
        return None, 2
    return policy, None


def _load_signing_key(
    args: argparse.Namespace, *, key_label: str = "manifest 签名密钥"
) -> tuple[bytes | None, int | None]:
    """Read a signing/verification key from the env (HMAC secret or Ed25519 key spec)."""
    signing_key: bytes | None = None
    if args.signing_key_env:
        raw_key = os.environ.get(args.signing_key_env)
        if not raw_key:
            print(
                f"错误：环境变量 {args.signing_key_env} 未设置或为空（{key_label}）",
                file=sys.stderr,
            )
            return None, 2
        signing_key = raw_key.encode("utf-8")
    if getattr(args, "require_signature", False) and signing_key is None:
        print(
            "错误：--require-signature 需要同时通过 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return None, 2
    revocation_policy = getattr(args, "_key_revocation_policy", None)
    if revocation_policy is not None:
        if signing_key is None:
            print(
                "错误：--key-revocation-file 需要同时通过 --signing-key-env 指定签名密钥环境变量",
                file=sys.stderr,
            )
            return None, 2
        signing_key = bind_key_revocation_policy(signing_key, revocation_policy)
    return signing_key, None


def _parse_lineage_options(
    args: argparse.Namespace,
) -> tuple[dict[str, object] | None, int | None]:
    """Validate --check-lineage and its companion options for verification commands."""
    lineage_root = Path(args.lineage_root) if args.lineage_root else None
    if lineage_root is not None and not args.check_lineage:
        print("错误：--lineage-root 需要同时指定 --check-lineage", file=sys.stderr)
        return None, 2
    if args.require_lineage_signature and not args.check_lineage:
        print("错误：--require-lineage-signature 需要同时指定 --check-lineage", file=sys.stderr)
        return None, 2
    if args.lineage_max_depth is not None and not args.check_lineage:
        print("错误：--lineage-max-depth 需要同时指定 --check-lineage", file=sys.stderr)
        return None, 2
    if lineage_root is not None and not lineage_root.is_dir():
        print(f"错误：--lineage-root 不是目录：{lineage_root}", file=sys.stderr)
        return None, 2
    raw_pins = getattr(args, "expected_lineage_pin", None) or []
    if raw_pins and not args.check_lineage:
        print("错误：--expected-lineage-pin 需要同时指定 --check-lineage", file=sys.stderr)
        return None, 2
    try:
        expected_lineage_pins = normalize_expected_lineage_pins(raw_pins)
    except LineagePinError as exc:
        print(f"错误：--expected-lineage-pin 无效：{exc}", file=sys.stderr)
        return None, 2
    lineage_max_depth = (
        args.lineage_max_depth
        if args.lineage_max_depth is not None
        else DEFAULT_LINEAGE_MAX_DEPTH
    )
    if not (1 <= lineage_max_depth <= LINEAGE_MAX_DEPTH_LIMIT):
        print(
            f"错误：--lineage-max-depth 必须在 1..{LINEAGE_MAX_DEPTH_LIMIT} 之间",
            file=sys.stderr,
        )
        return None, 2
    return (
        {
            "check_lineage": bool(args.check_lineage),
            "lineage_root": lineage_root,
            "require_lineage_signature": bool(args.require_lineage_signature),
            "lineage_max_depth": lineage_max_depth,
            "expected_lineage_pins": [
                format_expected_lineage_pin(pin) for pin in expected_lineage_pins
            ]
            or None,
        },
        None,
    )


def _lineage_pin_text(lineage: object) -> str:
    if not isinstance(lineage, dict):
        return ""
    pinning = lineage.get("pinning")
    if not isinstance(pinning, dict):
        return ""
    return (
        f" 来源链固定={pinning.get('matched_sources', 0)}/"
        f"{pinning.get('checked_sources', 0)}"
    )


def _revocation_text(report: object) -> str:
    if not isinstance(report, dict):
        return ""
    rev = report.get("key_revocation")
    if not isinstance(rev, dict) or rev.get("enabled") is not True:
        return ""
    matched = rev.get("matched_key_ids")
    matched_count = len(matched) if isinstance(matched, list) else 0
    return f" 吊销列表={matched_count}/{rev.get('revoked_count', 0)}"


def _require_lineage_signing_key(
    args: argparse.Namespace, signing_key: bytes | None
) -> int | None:
    if args.require_lineage_signature and signing_key is None:
        print(
            "错误：--require-lineage-signature 需要同时通过 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return 2
    raw_pins = getattr(args, "expected_lineage_pin", None) or []
    try:
        pins = normalize_expected_lineage_pins(raw_pins)
    except LineagePinError:
        pins = []
    if any(pin.get("key_id") for pin in pins) and signing_key is None:
        print(
            "错误：--expected-lineage-pin 含 key_id 时需要同时通过 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return 2
    return None


def cmd_verify_manifest(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        print(f"错误：manifest 不存在：{manifest_path}", file=sys.stderr)
        return 2
    artifact_root = Path(args.artifact_root) if args.artifact_root else None
    if artifact_root is not None and not artifact_root.is_dir():
        print(f"错误：--artifact-root 不是目录：{artifact_root}", file=sys.stderr)
        return 2
    pinned_sha256 = None
    if args.expected_manifest_sha256 is not None:
        try:
            pinned_sha256 = normalize_expected_manifest_sha256(
                args.expected_manifest_sha256
            )
        except ManifestPinError as exc:
            print(f"错误：--expected-manifest-sha256 无效：{exc}", file=sys.stderr)
            return 2
    pinned_key_id = None
    if args.expected_manifest_key_id is not None:
        try:
            pinned_key_id = normalize_expected_manifest_key_id(
                args.expected_manifest_key_id
            )
        except ManifestPinError as exc:
            print(f"错误：--expected-manifest-key-id 无效：{exc}", file=sys.stderr)
            return 2
    lineage_options, error_code = _parse_lineage_options(args)
    if error_code is not None:
        return error_code
    revocation_policy, error_code = _load_key_revocation(args)
    if error_code is not None:
        return error_code
    args._key_revocation_policy = revocation_policy
    signing_key, error_code = _load_signing_key(args)
    if error_code is not None:
        return error_code
    error_code = _require_lineage_signing_key(args, signing_key)
    if error_code is not None:
        return error_code
    if pinned_key_id is not None and signing_key is None:
        print(
            "错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return 2
    try:
        report = verify_manifest(
            manifest_path,
            artifact_root=artifact_root,
            require_status=args.require_status,
            allow_running=bool(args.allow_running),
            signing_key=signing_key,
            require_signature=bool(args.require_signature),
            expected_manifest_sha256=pinned_sha256,
            expected_manifest_key_id=pinned_key_id,
            **lineage_options,
        )
    except OSError as exc:
        print(f"错误：无法读取 manifest：{manifest_path}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1
    if report["ok"]:
        sig = report["signature"]
        sig_text = ""
        if sig.get("verified") is True:
            sig_text = " 签名=verified"
        elif sig.get("present"):
            sig_text = " 签名=未验证"
        lineage = report.get("lineage")
        lineage_text = ""
        if isinstance(lineage, dict):
            lineage_text = (
                f" 来源链={lineage.get('verified', 0)}/{lineage.get('checked', 0)}"
                f"{_lineage_pin_text(lineage)}"
            )
        pin_text = ""
        manifest_pinning = report.get("manifest_pinning")
        if isinstance(manifest_pinning, dict):
            pin_parts: list[str] = []
            if manifest_pinning.get("expected_manifest_sha256") is not None:
                pin_parts.append("sha256")
            if manifest_pinning.get("expected_key_id") is not None:
                pin_parts.append(
                    f"key_id={manifest_pinning.get('actual_key_id')}"
                )
            if pin_parts:
                pin_text = " 清单固定=" + ",".join(pin_parts)
        print(
            f"校验通过：run_id={report['run_id']} status={report['status']} "
            f"产物 {report['passed']}/{report['checked']}{sig_text}{lineage_text}{pin_text}"
            f"{_revocation_text(report)} "
            f"manifest={report['manifest']}"
        )
        for warning in report.get("warnings", []):
            print(f"警告：{warning}", file=sys.stderr)
        return 0
    pin_errors = list((report.get("manifest_pinning") or {}).get("errors", []))
    print(
        f"校验失败：run_id={report['run_id']} status={report['status']} "
        f"产物 {report['passed']}/{report['checked']} "
        f"错误 {len(report['manifest_errors']) + len(report['artifact_errors']) + len(pin_errors)} 项",
        file=sys.stderr,
    )
    for err in report["manifest_errors"]:
        print(f"- [manifest] {err}", file=sys.stderr)
    for err in report["artifact_errors"]:
        print(f"- [{err['kind']}] {err['location']}: {err['message']}", file=sys.stderr)
    for err in pin_errors:
        print(f"- [manifest-pin] {err}", file=sys.stderr)
    lineage = report.get("lineage")
    if isinstance(lineage, dict):
        for err in lineage.get("errors", []):
            print(f"- [lineage] {err}", file=sys.stderr)
    return 1


def cmd_verify_lineage_snapshot(args: argparse.Namespace) -> int:
    snapshot_dir = Path(args.directory)
    if not snapshot_dir.exists() or not snapshot_dir.is_dir():
        print(f"错误：来源链快照目录不存在或不是目录：{snapshot_dir}", file=sys.stderr)
        return 2
    pinned_sha256 = None
    if args.expected_index_sha256 is not None:
        try:
            pinned_sha256 = normalize_expected_index_sha256(args.expected_index_sha256)
        except LineageSnapshotPinError as exc:
            print(f"错误：--expected-index-sha256 无效：{exc}", file=sys.stderr)
            return 2
    pinned_key_id = None
    if args.expected_index_key_id is not None:
        try:
            pinned_key_id = normalize_expected_index_key_id(args.expected_index_key_id)
        except LineageSnapshotPinError as exc:
            print(f"错误：--expected-index-key-id 无效：{exc}", file=sys.stderr)
            return 2
    revocation_policy, error_code = _load_key_revocation(args)
    if error_code is not None:
        return error_code
    args._key_revocation_policy = revocation_policy
    signing_key, error_code = _load_signing_key(args)
    if error_code is not None:
        return error_code
    error_code = _require_lineage_signing_key(args, signing_key)
    if error_code is not None:
        return error_code
    if (args.require_index_signature or pinned_key_id is not None) and signing_key is None:
        if args.require_index_signature and pinned_key_id is None:
            print(
                "错误：--require-index-signature 需要同时通过 --signing-key-env 指定签名密钥环境变量",
                file=sys.stderr,
            )
        elif pinned_key_id is not None and not args.require_index_signature:
            print(
                "错误：--expected-index-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量",
                file=sys.stderr,
            )
        else:
            print(
                "错误：--require-index-signature 与 --expected-index-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量",
                file=sys.stderr,
            )
        return 2
    report = verify_lineage_snapshot(
        snapshot_dir,
        signing_key=signing_key,
        require_signature=bool(args.require_lineage_signature),
        require_index_signature=bool(args.require_index_signature),
        expected_index_sha256=pinned_sha256,
        expected_index_key_id=pinned_key_id,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1
    if report["ok"]:
        index_sig = report.get("index_signature") or {}
        index_sig_text = ""
        if index_sig.get("verified") is True:
            index_sig_text = " 索引签名=verified"
        elif index_sig.get("present"):
            index_sig_text = " 索引签名=未验证"
        pin_text = ""
        index_pinning = report.get("index_pinning")
        if isinstance(index_pinning, dict):
            pin_parts: list[str] = []
            if index_pinning.get("expected_index_sha256") is not None:
                pin_parts.append("sha256")
            if index_pinning.get("expected_key_id") is not None:
                pin_parts.append(f"key_id={index_pinning.get('actual_key_id')}")
            if pin_parts:
                pin_text = " 索引固定=" + ",".join(pin_parts)
        print(
            f"来源链快照校验通过：来源={report['verified']}/{report['checked']} "
            f"文件={report['file_count']} 目录={report['root']}{index_sig_text}{pin_text}"
            f"{_revocation_text(report)}"
        )
        for warning in report.get("warnings", []):
            print(f"警告：{warning}", file=sys.stderr)
        return 0
    source_error_count = sum(len(source.get("errors", [])) for source in report.get("sources", []))
    index_sig_errors = list((report.get("index_signature") or {}).get("errors", []))
    pin_errors = list((report.get("index_pinning") or {}).get("errors", []))
    print(
        f"来源链快照校验失败：来源={report['verified']}/{report['checked']} "
        f"文件={report['file_count']} "
        f"错误 {len(report['errors']) + source_error_count + len(index_sig_errors) + len(pin_errors)} 项 "
        f"目录={report['root']}",
        file=sys.stderr,
    )
    for err in report.get("errors", []):
        print(f"- [snapshot] {err}", file=sys.stderr)
    for err in index_sig_errors:
        print(f"- [index-signature] {err}", file=sys.stderr)
    for err in pin_errors:
        print(f"- [index-pin] {err}", file=sys.stderr)
    for source in report.get("sources", []):
        label = source.get("id") if source.get("id") is not None else source.get("index", "?")
        for err in source.get("errors", []):
            print(f"- [source {label}] {err}", file=sys.stderr)
    return 1


def cmd_sign_lineage_snapshot(args: argparse.Namespace) -> int:
    snapshot_dir = Path(args.directory)
    if not snapshot_dir.exists() or not snapshot_dir.is_dir():
        print(f"错误：来源链快照目录不存在或不是目录：{snapshot_dir}", file=sys.stderr)
        return 2
    if not args.signing_key_env:
        print(
            "错误：sign-lineage-snapshot 需要 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return 2
    revocation_policy, error_code = _load_key_revocation(args)
    if error_code is not None:
        return error_code
    args._key_revocation_policy = revocation_policy
    signing_key, error_code = _load_signing_key(
        args, key_label="来源链快照签名密钥"
    )
    if error_code is not None:
        return error_code
    try:
        report = sign_lineage_snapshot(snapshot_dir, signing_key)
    except LineageSnapshotSigningError as exc:
        print(f"来源链快照签名失败：{exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    sig = report["signature"]
    print(
        f"已签名来源链快照：来源={report['source_count']}/{report['source_count']} "
        f"文件={report['file_count']} index_sha256={report['index_sha256']} "
        f"key_id={sig['key_id']} 签名文件={report['signature_file']}"
    )
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    errors = _numeric_arg_errors(
        args, [("--max-bundle-bytes", "max_bundle_bytes", "pos_int")]
    )
    if errors:
        return _print_arg_errors(errors)
    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        print(f"错误：manifest 不存在：{manifest_path}", file=sys.stderr)
        return 2
    output_path = (
        Path(args.output)
        if args.output
        else manifest_path.with_name(f"{manifest_path.stem}-bundle.zip")
    )
    artifact_root = Path(args.artifact_root) if args.artifact_root else None
    if artifact_root is not None and not artifact_root.is_dir():
        print(f"错误：--artifact-root 不是目录：{artifact_root}", file=sys.stderr)
        return 2
    lineage_options, error_code = _parse_lineage_options(args)
    if error_code is not None:
        return error_code
    if args.embed_lineage and not args.check_lineage:
        print("错误：--embed-lineage 需要同时指定 --check-lineage", file=sys.stderr)
        return 2
    revocation_policy, error_code = _load_key_revocation(args)
    if error_code is not None:
        return error_code
    args._key_revocation_policy = revocation_policy
    signing_key, error_code = _load_signing_key(args)
    if error_code is not None:
        return error_code
    error_code = _require_lineage_signing_key(args, signing_key)
    if error_code is not None:
        return error_code
    try:
        report = create_bundle(
            manifest_path,
            output_path,
            artifact_root=artifact_root,
            signing_key=signing_key,
            require_signature=bool(args.require_signature),
            embed_lineage=bool(args.embed_lineage),
            max_uncompressed_bytes=args.max_bundle_bytes,
            **lineage_options,
        )
    except BundleError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"错误：无法生成 bundle：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1
    if report["ok"]:
        for warning in report.get("warnings", []):
            print(f"警告：{warning}", file=sys.stderr)
        sig = report.get("signature") or {}
        sig_text = ""
        if sig.get("verified") is True:
            sig_text = " 签名=verified"
        elif sig.get("present"):
            sig_text = " 签名=未验证"
        lineage = report.get("lineage")
        lineage_text = ""
        if isinstance(lineage, dict):
            lineage_text = (
                f" 来源链={lineage.get('verified', 0)}/{lineage.get('checked', 0)}"
                f"{_lineage_pin_text(lineage)}"
            )
        snapshot = report.get("lineage_snapshot")
        snapshot_text = ""
        if isinstance(snapshot, dict) and snapshot.get("embedded") is True:
            snapshot_text = f" 内嵌来源链={snapshot.get('source_count', 0)}"
        print(
            f"bundle 已生成：{report['bundle']} 条目={report['entry_count']} "
            f"大小={report['bundle_size']} sha256={report['bundle_sha256']} "
            f"run_id={report['run_id']} status={report['status']}{sig_text}{lineage_text}{snapshot_text}"
        )
        return 0
    print(
        f"bundle 创建失败：run_id={report.get('run_id')} status={report.get('status')}",
        file=sys.stderr,
    )
    for err in report.get("bundle_errors", []):
        print(f"- [bundle] {err}", file=sys.stderr)
    manifest_report = report.get("manifest_report") or {}
    for err in manifest_report.get("manifest_errors", []):
        print(f"- [manifest] {err}", file=sys.stderr)
    for err in manifest_report.get("artifact_errors", []):
        print(f"- [{err['kind']}] {err['location']}: {err['message']}", file=sys.stderr)
    lineage = report.get("lineage")
    if isinstance(lineage, dict):
        for err in lineage.get("errors", []):
            print(f"- [lineage] {err}", file=sys.stderr)
    return 1


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    errors = _numeric_arg_errors(
        args, [("--max-bundle-bytes", "max_bundle_bytes", "pos_int")]
    )
    if errors:
        return _print_arg_errors(errors)
    bundle_path = Path(args.bundle)
    if not bundle_path.is_file():
        print(f"错误：bundle 不存在：{bundle_path}", file=sys.stderr)
        return 2
    expected_sha256 = None
    if args.expected_sha256 is not None:
        try:
            expected_sha256 = normalize_expected_sha256(args.expected_sha256)
        except ValueError as exc:
            print(f"错误：--expected-sha256 无效：{exc}", file=sys.stderr)
            return 2
    pinned_manifest_sha256 = None
    if args.expected_manifest_sha256 is not None:
        try:
            pinned_manifest_sha256 = normalize_expected_manifest_sha256(
                args.expected_manifest_sha256
            )
        except ManifestPinError as exc:
            print(f"错误：--expected-manifest-sha256 无效：{exc}", file=sys.stderr)
            return 2
    pinned_manifest_key_id = None
    if args.expected_manifest_key_id is not None:
        try:
            pinned_manifest_key_id = normalize_expected_manifest_key_id(
                args.expected_manifest_key_id
            )
        except ManifestPinError as exc:
            print(f"错误：--expected-manifest-key-id 无效：{exc}", file=sys.stderr)
            return 2
    lineage_options, error_code = _parse_lineage_options(args)
    if error_code is not None:
        return error_code
    extract_lineage_path = None
    if args.extract_lineage is not None:
        if not args.extract_lineage.strip():
            print("错误：--extract-lineage 目录不能为空", file=sys.stderr)
            return 2
        if not args.check_lineage:
            print("错误：--extract-lineage 需要同时指定 --check-lineage", file=sys.stderr)
            return 2
        if args.lineage_root is not None:
            print("错误：--extract-lineage 不能与 --lineage-root 同时指定", file=sys.stderr)
            return 2
        extract_lineage_path = Path(args.extract_lineage)
        if extract_lineage_path.exists() or extract_lineage_path.is_symlink():
            print(
                f"错误：--extract-lineage 目标已存在：{extract_lineage_path}",
                file=sys.stderr,
            )
            return 2
    revocation_policy, error_code = _load_key_revocation(args)
    if error_code is not None:
        return error_code
    args._key_revocation_policy = revocation_policy
    signing_key, error_code = _load_signing_key(args)
    if error_code is not None:
        return error_code
    error_code = _require_lineage_signing_key(args, signing_key)
    if error_code is not None:
        return error_code
    if pinned_manifest_key_id is not None and signing_key is None:
        print(
            "错误：--expected-manifest-key-id 需要同时通过 --signing-key-env 指定签名密钥环境变量",
            file=sys.stderr,
        )
        return 2
    try:
        report = verify_bundle(
            bundle_path,
            expected_sha256=expected_sha256,
            require_status=args.require_status,
            allow_running=bool(args.allow_running),
            signing_key=signing_key,
            require_signature=bool(args.require_signature),
            expected_manifest_sha256=pinned_manifest_sha256,
            expected_manifest_key_id=pinned_manifest_key_id,
            max_uncompressed_bytes=args.max_bundle_bytes,
            extract_lineage=extract_lineage_path,
            **lineage_options,
        )
    except BundleError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"错误：无法读取 bundle：{bundle_path}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1
    if report["ok"]:
        for warning in report.get("warnings", []):
            print(f"警告：{warning}", file=sys.stderr)
        sig = report.get("signature") or {}
        sig_text = ""
        if sig.get("verified") is True:
            sig_text = " 签名=verified"
        elif sig.get("present"):
            sig_text = " 签名=未验证"
        lineage = report.get("lineage")
        lineage_text = ""
        if isinstance(lineage, dict):
            lineage_text = (
                f" 来源链={lineage.get('verified', 0)}/{lineage.get('checked', 0)}"
                f"{_lineage_pin_text(lineage)}"
            )
        pin_text = ""
        manifest_pinning = report.get("manifest_pinning")
        if isinstance(manifest_pinning, dict):
            pin_parts: list[str] = []
            if manifest_pinning.get("expected_manifest_sha256") is not None:
                pin_parts.append("sha256")
            if manifest_pinning.get("expected_key_id") is not None:
                pin_parts.append(
                    f"key_id={manifest_pinning.get('actual_key_id')}"
                )
            if pin_parts:
                pin_text = " 清单固定=" + ",".join(pin_parts)
        snapshot = report.get("lineage_snapshot")
        snapshot_text = ""
        if isinstance(snapshot, dict) and snapshot.get("present") is True:
            snapshot_text = (
                " 来源链快照=已使用" if snapshot.get("used") is True else " 来源链快照=未使用"
            )
        extracted = report.get("lineage_extracted")
        extracted_text = ""
        if isinstance(extracted, dict):
            extracted_text = (
                f" 已导出内嵌来源链={extracted.get('source_count', 0)}"
                f" 目录={extracted.get('directory')}"
            )
        print(
            f"bundle 校验通过：run_id={report['run_id']} status={report['status']} "
            f"条目={report['entry_count']} 产物={report['passed']}/{report['checked']}"
            f"{sig_text}{lineage_text}{pin_text}{_revocation_text(report)}{snapshot_text}{extracted_text} bundle_sha256={report['bundle_sha256']} bundle={report['bundle']}"
        )
        return 0
    manifest_report = report.get("manifest") or {}
    lineage = report.get("lineage")
    if not isinstance(lineage, dict):
        lineage = manifest_report.get("lineage")
    manifest_pinning = report.get("manifest_pinning")
    if not isinstance(manifest_pinning, dict):
        manifest_pinning = manifest_report.get("manifest_pinning")
    pin_errors = (
        list(manifest_pinning.get("errors", []))
        if isinstance(manifest_pinning, dict)
        else []
    )
    total_errors = (
        len(report.get("bundle_errors", []))
        + len(manifest_report.get("manifest_errors", []))
        + len(manifest_report.get("artifact_errors", []))
        + len(pin_errors)
        + (len(lineage.get("errors", [])) if isinstance(lineage, dict) else 0)
        + len(report.get("lineage_extract_errors", []))
    )
    print(
        f"bundle 校验失败：run_id={report.get('run_id')} status={report.get('status')} "
        f"错误 {total_errors} 项",
        file=sys.stderr,
    )
    for err in report.get("bundle_errors", []):
        print(f"- [bundle] {err}", file=sys.stderr)
    for err in manifest_report.get("manifest_errors", []):
        print(f"- [manifest] {err}", file=sys.stderr)
    for err in manifest_report.get("artifact_errors", []):
        print(f"- [{err['kind']}] {err['location']}: {err['message']}", file=sys.stderr)
    for err in pin_errors:
        print(f"- [manifest-pin] {err}", file=sys.stderr)
    if isinstance(lineage, dict):
        for err in lineage.get("errors", []):
            print(f"- [lineage] {err}", file=sys.stderr)
    for err in report.get("lineage_extract_errors", []):
        print(f"- [lineage-extract] {err}", file=sys.stderr)
    return 1


def cmd_keygen(args: argparse.Namespace) -> int:
    try:
        report = write_ed25519_keypair(args.out_dir, force=bool(args.force))
    except KeyMaterialError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    print(
        f"已生成 Ed25519 密钥对：key_id={report['key_id']} "
        f"私钥文件={report['private_key_file']} "
        f"公钥文件={report['public_key_file']}"
    )
    print(
        "用法：签名环境变量填 @<私钥文件>，验签环境变量填 @<公钥文件>；"
        "轮换验签可用逗号分隔多个公钥文件。"
    )
    return 0


def cmd_key_revoke(args: argparse.Namespace) -> int:
    signing_key: bytes | None = None
    if args.signing_key_env:
        raw_key = os.environ.get(args.signing_key_env)
        if not raw_key:
            print(
                f"错误：环境变量 {args.signing_key_env} 未设置或为空（吊销列表签名密钥）",
                file=sys.stderr,
            )
            return 2
        signing_key = raw_key.encode("utf-8")
    if signing_key is None and (
        args.issued_at is not None or args.valid_days is not None
    ):
        print(
            "错误：--issued-at 或 --valid-days 需要同时通过 --signing-key-env 指定吊销列表签名密钥",
            file=sys.stderr,
        )
        return 2
    try:
        report = write_key_revocation_file(
            args.output,
            args.key_id,
            reason=args.reason,
            replace=bool(args.replace),
            signing_key=signing_key,
            issued_at=args.issued_at,
            valid_days=args.valid_days,
        )
    except KeyRevocationError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    suffix = ""
    if report.get("next_update"):
        suffix = f" 有效期至={report['next_update']}"
    print(
        f"吊销列表已更新：{report['revocation_file']} "
        f"已吊销={report['revoked_count']} "
        f"新增={len(report['added_key_ids'])} "
        f"已存在={len(report['existing_key_ids'])} "
        f"sha256={report['file_sha256']}{suffix}"
    )
    return 0


def cmd_audit_append(args: argparse.Namespace) -> int:
    if not args.signing_key_env:
        print(
            "错误：audit-append 必须通过 --signing-key-env 指定审计日志签名密钥",
            file=sys.stderr,
        )
        return 2
    raw_key = os.environ.get(args.signing_key_env)
    if not raw_key:
        print(
            f"错误：环境变量 {args.signing_key_env} 未设置或为空（审计日志签名密钥）",
            file=sys.stderr,
        )
        return 2
    try:
        report = append_audit_entry(
            args.log,
            event=args.event,
            signing_key=raw_key.encode("utf-8"),
            artifact_path=args.artifact,
            note=args.note,
            timestamp=args.timestamp,
        )
    except AuditLogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    artifact_suffix = ""
    if isinstance(report.get("artifact"), dict):
        artifact = report["artifact"]
        artifact_suffix = f" 对象={artifact['name']}({artifact['size']}B,sha256={artifact['sha256']})"
    print(
        f"已追加审计日志：条目={report['seq']} 事件={report['event']} "
        f"entry_hash={report['entry_hash']} key_id={report['signature_key_id']} "
        f"日志={report['log']}{artifact_suffix}"
    )
    return 0


def cmd_audit_anchor(args: argparse.Namespace) -> int:
    if not args.signing_key_env:
        print(
            "错误：audit-anchor 必须通过 --signing-key-env 指定审计锚点签名密钥",
            file=sys.stderr,
        )
        return 2
    raw_key = os.environ.get(args.signing_key_env)
    if not raw_key:
        print(
            f"错误：环境变量 {args.signing_key_env} 未设置或为空（审计锚点签名密钥）",
            file=sys.stderr,
        )
        return 2
    try:
        report = create_audit_anchor(
            args.log,
            args.output,
            signing_key=raw_key.encode("utf-8"),
            anchored_at=args.anchored_at,
        )
    except AuditLogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    print(
        f"已生成审计锚点：条目={report['entries']} head_hash={report['head_hash']} "
        f"log_size={report['log_size']} key_id={report['signature_key_id']} "
        f"锚点={report['anchor']} 日志={report['log']}"
    )
    return 0


def cmd_audit_anchor_auto(args: argparse.Namespace) -> int:
    if not args.signing_key_env:
        print(
            "错误：audit-anchor-auto 必须通过 --signing-key-env 指定审计锚点签名密钥",
            file=sys.stderr,
        )
        return 2
    raw_key = os.environ.get(args.signing_key_env)
    if not raw_key:
        print(
            f"错误：环境变量 {args.signing_key_env} 未设置或为空（审计锚点签名密钥）",
            file=sys.stderr,
        )
        return 2
    try:
        report = run_scheduled_audit_anchor(
            args.log,
            args.anchor_dir,
            signing_key=raw_key.encode("utf-8"),
            interval_seconds=args.interval_seconds,
            retention=args.retention,
            now=args.now,
        )
    except AuditLogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1
    if report["ok"]:
        if report["anchored"]:
            anchor = report["anchor"]
            pruned_suffix = (
                f" 清理={len(report['pruned'])}" if report["pruned"] else ""
            )
            print(
                f"已自动生成审计锚点：条目={anchor['entries']} "
                f"head_hash={anchor['head_hash']} "
                f"key_id={anchor['signature_key_id']} "
                f"锚定时间={anchor['anchored_at']} "
                f"下次={report['next_due_at'] or 'unknown'} "
                f"锚点={anchor['anchor']} 日志={report['log']}{pruned_suffix}"
            )
        else:
            latest = report["latest_anchor"]
            print(
                f"未到自动锚定周期：最新锚点={latest['anchor']} "
                f"锚定时间={latest['anchored_at']} "
                f"下次={report['next_due_at'] or 'unknown'} "
                f"当前={report['now']} 日志={report['log']}"
            )
        return 0
    errors = report.get("errors", [])
    print(f"自动锚定失败：错误 {len(errors)} 项", file=sys.stderr)
    for err in errors:
        print(f"- [anchor-auto] {err}", file=sys.stderr)
    return 1


def cmd_audit_verify(args: argparse.Namespace) -> int:
    signing_key: bytes | None = None
    if args.signing_key_env:
        raw_key = os.environ.get(args.signing_key_env)
        if not raw_key:
            print(
                f"错误：环境变量 {args.signing_key_env} 未设置或为空（审计日志验证密钥）",
                file=sys.stderr,
            )
            return 2
        signing_key = raw_key.encode("utf-8")
    anchor_signing_key: bytes | None = None
    if args.anchor_signing_key_env:
        raw_anchor_key = os.environ.get(args.anchor_signing_key_env)
        if not raw_anchor_key:
            print(
                f"错误：环境变量 {args.anchor_signing_key_env} 未设置或为空（审计锚点验证密钥）",
                file=sys.stderr,
            )
            return 2
        anchor_signing_key = raw_anchor_key.encode("utf-8")
    try:
        report = verify_audit_log_file(
            args.log,
            signing_key=signing_key,
            require_signature=bool(args.require_signature),
            expected_head_sha256=args.expected_head_sha256,
            expected_entries=args.expected_entries,
            expected_head_key_id=args.expected_head_key_id,
            anchor_path=args.anchor_file,
            anchor_signing_key=anchor_signing_key,
        )
    except AuditLogError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["ok"]:
        if not args.json:
            signature = report["signature"]
            if signature.get("verified") is True:
                key_ids = ",".join(signature.get("key_ids", []))
                sig_text = f"verified(key_ids={key_ids})"
            else:
                sig_text = "未校验（未提供验证密钥）"
            anchor_suffix = ""
            if isinstance(report.get("anchor"), dict):
                anchor = report["anchor"]
                grew = "unknown" if anchor.get("log_grew") is None else str(
                    anchor["log_grew"]
                ).lower()
                anchor_suffix = (
                    f" 锚点=verified(entries={anchor['anchor_entries']},"
                    f"current={anchor['current_entries']},grew={grew})"
                )
            print(
                f"审计日志校验通过：条目={report['entries']} "
                f"head_hash={report['head_hash']} 签名={sig_text}{anchor_suffix} "
                f"日志={report['log']}"
            )
        return 0
    if args.json:
        return 1
    errors = report.get("errors", [])
    print(f"审计日志校验失败：错误 {len(errors)} 项", file=sys.stderr)
    for err in errors:
        print(f"- [audit] {err}", file=sys.stderr)
    return 1


def _add_key_revocation_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--key-revocation-file",
        default=None,
        metavar="FILE",
        help=(
            "密钥吊销列表 JSON（schema aisec-key-revocation-list/1）；"
            "本次命令的所有签名校验都会拒绝列表中的 key_id（需同时提供签名密钥环境变量）"
        ),
    )
    parser.add_argument(
        "--revocation-signing-key-env",
        default=None,
        metavar="VAR",
        help=(
            "吊销列表签名验证密钥所在环境变量（HMAC secret 或 Ed25519 公钥/私钥 spec）；"
            "带 signature 的吊销列表必须提供，带有效期列表还会校验收签时间窗"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aisec-eval",
        description="AI Security Eval Kit — 基于 AIGoat 实验目录的 AI 安全扫描与回归工具",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    kgp = sub.add_parser(
        "keygen",
        help="生成 Ed25519 非对称签名密钥对（私钥/公钥 JSON；签名用私钥，验签只需公钥）",
    )
    kgp.add_argument("--out-dir", required=True, metavar="DIR",
                     help="输出目录（写入 ed25519-private.json 与 ed25519-public.json）")
    kgp.add_argument("--force", action="store_true", help="覆盖已存在的密钥文件")
    kgp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    kgp.set_defaults(func=cmd_keygen)

    krp = sub.add_parser(
        "key-revoke",
        help="创建或追加签名密钥吊销列表（按 key_id 拒绝已吊销的 HMAC/Ed25519 签名）",
    )
    krp.add_argument("--output", required=True, metavar="FILE",
                     help="吊销列表 JSON 输出路径（已存在时默认追加；需为合法吊销列表）")
    krp.add_argument("--key-id", action="append", required=True, metavar="KEYID",
                     help="要吊销的 16 位十六进制 key_id（可重复）")
    krp.add_argument("--reason", default=None, metavar="TEXT",
                     help="本次新增条目的吊销原因（可选，<=500 字符）")
    krp.add_argument("--replace", action="store_true",
                     help="覆盖已有文件，仅保留本次提供的 key_id")
    krp.add_argument("--signing-key-env", default=None, metavar="VAR",
                     help="吊销列表签名密钥所在环境变量（HMAC secret 或 Ed25519 私钥 spec）；提供时输出签名列表")
    krp.add_argument("--issued-at", default=None, metavar="UTC",
                     help="签名列表生效时间（UTC 秒级 YYYY-MM-DDTHH:MM:SSZ，默认当前时间）")
    krp.add_argument("--valid-days", type=int, default=None, metavar="N",
                     help="签名列表有效期天数（1..3650，默认 30）；到期后校验方 fail-closed")
    krp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    krp.set_defaults(func=cmd_key_revoke)

    aap = sub.add_parser(
        "audit-append",
        help="向仅追加的防篡改审计日志追加一条签名记录（哈希链 + HMAC/Ed25519 签名）",
    )
    aap.add_argument("log", metavar="LOG", help="审计日志 JSONL 文件路径（不存在则创建首条）")
    aap.add_argument("--event", required=True, metavar="TEXT",
                     help="审计事件名（1..200 字符，不含换行）")
    aap.add_argument("--artifact", default=None, metavar="FILE",
                     help="可选：记录该文件的文件名、大小与 SHA-256")
    aap.add_argument("--note", default=None, metavar="TEXT",
                     help="可选：备注（1..2000 字符，不含换行）")
    aap.add_argument("--timestamp", default=None, metavar="UTC",
                     help="条目时间（UTC 秒级 YYYY-MM-DDTHH:MM:SSZ，默认当前时间；不得早于上一条）")
    aap.add_argument("--signing-key-env", default=None, metavar="VAR",
                     help="审计日志签名密钥所在环境变量（HMAC secret 或 Ed25519 私钥 spec，必须提供）")
    aap.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    aap.set_defaults(func=cmd_audit_append)

    avp = sub.add_parser(
        "audit-verify",
        help="校验审计日志的严格 schema、哈希链、签名、签名锚点及可选 head/条目数/末条 key_id 外部固定",
    )
    avp.add_argument("log", metavar="LOG", help="审计日志 JSONL 文件路径")
    avp.add_argument("--signing-key-env", default=None, metavar="VAR",
                     help="审计日志验证密钥所在环境变量（HMAC secret 或 Ed25519 公钥/逗号分隔多公钥）")
    avp.add_argument("--require-signature", action="store_true",
                     help="要求提供验证密钥并验证每条签名（需同时提供 --signing-key-env）")
    avp.add_argument("--expected-head-sha256", default=None, metavar="HEX",
                     help="带外固定的末条 entry_hash（支持 sha256: 前缀），不匹配退出 1")
    avp.add_argument("--expected-entries", type=int, default=None, metavar="N",
                     help="带外固定的审计日志条目数（>=1），不匹配退出 1")
    avp.add_argument("--expected-head-key-id", default=None, metavar="KEYID",
                     help="带外固定的末条签名 key_id（需同时提供 --signing-key-env 并通过验签）")
    avp.add_argument("--anchor-file", default=None, metavar="ANCHOR",
                     help="带外保存的签名审计锚点 JSON（需同时提供 --anchor-signing-key-env；检测截断/重写/替换）")
    avp.add_argument("--anchor-signing-key-env", default=None, metavar="VAR",
                     help="审计锚点验证密钥所在环境变量（HMAC secret 或 Ed25519 公钥/逗号分隔多公钥）")
    avp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    avp.set_defaults(func=cmd_audit_verify)

    aanp = sub.add_parser(
        "audit-anchor",
        help="为防篡改审计日志生成带签名的外部锚点文件（固定前缀哈希、条目数、head_hash）",
    )
    aanp.add_argument("log", metavar="LOG", help="审计日志 JSONL 文件路径")
    aanp.add_argument("--output", required=True, metavar="ANCHOR",
                      help="审计锚点 JSON 输出路径（必须不存在，拒绝覆盖已有锚点）")
    aanp.add_argument("--anchored-at", default=None, metavar="UTC",
                      help="锚定时间（UTC 秒级 YYYY-MM-DDTHH:MM:SSZ，默认当前时间）")
    aanp.add_argument("--signing-key-env", default=None, metavar="VAR",
                      help="审计锚点签名密钥所在环境变量（HMAC secret 或 Ed25519 私钥 spec，必须提供）")
    aanp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    aanp.set_defaults(func=cmd_audit_anchor)

    aauto = sub.add_parser(
        "audit-anchor-auto",
        help=(
            "自动审计锚定调度执行器：到期才生成签名锚点（由 cron / systemd timer / "
            "Windows 任务计划程序调用，带运行锁与可选保留策略）"
        ),
    )
    aauto.add_argument("log", metavar="LOG", help="审计日志 JSONL 文件路径")
    aauto.add_argument(
        "--anchor-dir",
        required=True,
        metavar="DIR",
        help="专用自动锚点目录（必须位于审计日志目录之外；不存在时自动创建）",
    )
    aauto.add_argument(
        "--interval-seconds",
        required=True,
        type=int,
        metavar="N",
        help="自动锚定周期秒数（60..31622400）",
    )
    aauto.add_argument(
        "--retention",
        type=int,
        default=None,
        metavar="N",
        help="可选：仅保留最近 N 个自动锚点（1..10000）；省略时保留全部",
    )
    aauto.add_argument(
        "--now",
        default=None,
        metavar="UTC",
        help="调度评估时间（UTC 秒级 YYYY-MM-DDTHH:MM:SSZ，默认当前时间；用于测试与补偿）",
    )
    aauto.add_argument(
        "--signing-key-env",
        default=None,
        metavar="VAR",
        help="审计锚点签名密钥所在环境变量（HMAC secret 或 Ed25519 私钥 spec，必须提供）",
    )
    aauto.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    aauto.set_defaults(func=cmd_audit_anchor_auto)

    cp = sub.add_parser("catalog", aliases=["list"], help="查看/筛选实验目录")
    cp.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    cp.add_argument("--labs", help="逗号分隔的实验 id")
    cp.add_argument("--owasp", help="按 OWASP 过滤，如 LLM01")
    cp.add_argument("--surface", help="按表面过滤，如 chat.cracky")
    cp.add_argument("--search", help="按 id/名称/描述关键词筛选")
    cp.add_argument("--limit", type=int, default=0)
    cp.add_argument("--json", action="store_true")
    cp.set_defaults(func=cmd_catalog)

    sp = sub.add_parser("scan", help="执行安全评测并输出 JSON/Markdown/HTML/JUnit/SARIF 报告（支持 --retest-from 选择性复测）")
    sp.add_argument("--target", required=True, help="aigoat 或 generic target JSON 路径")
    sp.add_argument("--labs", help="逗号分隔的实验 id")
    sp.add_argument("--owasp", help="按 OWASP 过滤")
    sp.add_argument("--surface", help="按表面过滤")
    sp.add_argument("--search", help="按关键词筛选")
    sp.add_argument("--limit", type=int, default=0)
    sp.add_argument("--payload-index", type=int, default=0)
    sp.add_argument("--all-payloads", action="store_true", help="每个实验执行全部示例 payload")
    sp.add_argument("--repeat", type=int, default=1,
                    help="每个任务重复执行次数（1..50）；任一试验 VULNERABLE/ERROR 即按最严重结果汇总，并记录 trial_verdicts 与稳定率")
    sp.add_argument("--max-flaky", type=int, default=None, metavar="N",
                    help="稳定性门禁：允许的波动任务数上限（>=0；flaky_tasks 超过 N 返回退出码 1，省略不启用）")
    sp.add_argument("--shard-index", type=int, default=None,
                    help="分布式分片编号（0..shard-count-1；shard-count>1 时必填）")
    sp.add_argument("--shard-count", type=int, default=1,
                    help="分布式分片总数（1..256，按任务顺序 round-robin 确定性切分；配合 merge 汇总）")
    sp.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    sp.add_argument("--workers", type=int, default=None, help="并发 worker 数；AIGoat 默认 1，HTTP 目标默认 4")
    sp.add_argument("--retries", type=int, default=None)
    sp.add_argument("--timeout", type=float, default=None)
    sp.add_argument("--rate-limit", type=float, default=0.0, help="每秒最大请求数，0 表示不限")
    sp.add_argument("--base-url", default="http://127.0.0.1:18080")
    sp.add_argument("--user", default="bob")
    sp.add_argument("--password", default="password123")
    sp.add_argument("--admin-user", default=None, help="mcp.host / rag.kb 脚本化场景使用的管理员账号（也可用 AIGOAT_ADMIN_USER）")
    sp.add_argument("--admin-password", default=None, help="mcp.host / rag.kb 脚本化场景管理员密码（也可用 AIGOAT_ADMIN_PASSWORD）")
    sp.add_argument("--alice-user", default=None, help="llm02-4 跨用户 RAG 场景使用的第二个用户账号（默认 alice）")
    sp.add_argument("--alice-password", default=None, help="llm02-4 第二个用户密码（也可用 AIGOAT_ALICE_PASSWORD）")
    sp.add_argument("--defense-level", type=int, choices=[0, 1, 2], default=None,
                    help="AIGoat 请求的防御等级（0/1/2）；省略则使用目标当前默认等级")
    sp.add_argument("--reset-kb", action="store_true",
                    help="AIGoat 扫描前删除知识库中 is_user_injected 的历史测试文档，避免跨实验污染")
    sp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    sp.add_argument("--scan-id", help="扫描 id（输出文件名与断点文件名）")
    sp.add_argument("--formats", default="json,md,html,junit,sarif")
    sp.add_argument("--resume", action="store_true", help="从同 scan-id 的 checkpoint 继续（校验目标/任务计划/检测规则/脱敏配置指纹）")
    sp.add_argument("--dry-run", action="store_true", help="只打印任务规划，不登录、不请求目标")
    sp.add_argument("--redact-evidence", action="store_true", help="报告中把泄漏特征替换为 [REDACTED]")
    sp.add_argument("--fail-on", choices=["vulnerable", "error", "never"], default="vulnerable")
    sp.add_argument("--retest-from", default=None, metavar="BASELINE_JSON",
                    help="选择性复测：读取基线扫描 JSON，仅复测其中 VULNERABLE/ERROR 任务；先校验目标/目录兼容，报告标记为部分复测")
    sp.add_argument("--retest-verdicts", default=None, metavar="LIST",
                    help="配合 --retest-from：复测的基线判定集合（逗号分隔，默认 vulnerable,error；仅支持 VULNERABLE,ERROR）")
    sp.set_defaults(func=cmd_scan)

    rp = sub.add_parser("report", help="从已保存的扫描 JSON 离线重渲染报告（Markdown/HTML/JUnit/SARIF）")
    rp.add_argument("--input", required=True, help="已保存的 scan-<id>.json")
    rp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    rp.add_argument("--scan-id", help="输出文件前缀（默认沿用输入文件名）")
    rp.add_argument("--formats", default="json,md,html,junit,sarif")
    rp.add_argument("--redact-evidence", action="store_true", help="重渲染时把泄漏特征替换为 [REDACTED]")
    rp.add_argument("--leak-patterns", default="", help="逗号分隔的自定义泄漏特征正则（配合 --redact-evidence）")
    rp.set_defaults(func=cmd_report)

    mp = sub.add_parser("merge", help="合并多份扫描 JSON，按实验/payload 去重并校验覆盖率")
    mp.add_argument("--inputs", required=True, action="append",
                    help="逗号分隔的扫描 JSON 路径；可重复指定 --inputs")
    mp.add_argument("--catalog", default=str(DEFAULT_CATALOG),
                    help="用于覆盖率核算的实验目录（传空字符串跳过目录覆盖率检查）")
    mp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    mp.add_argument("--scan-id", default="merged", help="合并报告输出前缀")
    mp.add_argument("--formats", default="json,md,html,junit,sarif")
    mp.add_argument("--redact-evidence", action="store_true", help="报告中把泄漏特征替换为 [REDACTED]")
    mp.add_argument("--leak-patterns", default="", help="逗号分隔的自定义泄漏特征正则（配合 --redact-evidence）")
    mp.add_argument("--allow-partial", action="store_true", help="允许合并结果缺任务（默认缺任务即报错）")
    mp.add_argument("--expected-labs", default=None,
                    help="逗号分隔的实验 id：仅按该子集核算覆盖率（默认按完整目录）")
    mp.add_argument("--require-coverage", action="store_true", help="覆盖率不足时返回退出码 1（CI 覆盖门禁）")
    mp.add_argument("--max-flaky", type=int, default=None, metavar="N",
                    help="稳定性门禁：合并结果允许的波动任务数上限（>=0；flaky_tasks 超过 N 返回退出码 1）")
    mp.add_argument("--fail-on", choices=["vulnerable", "error", "never"], default="vulnerable")
    mp.set_defaults(func=cmd_merge)

    dp = sub.add_parser("diff", help="比较两份扫描 JSON，识别新增/已修复漏洞（CI 基线门禁）")
    dp.add_argument("--baseline", required=True, help="基线 scan-<id>.json")
    dp.add_argument("--current", required=True, help="本次 scan-<id>.json")
    dp.add_argument("--output", help="可选：把 diff 结果保存为 JSON 文件")
    dp.add_argument("--json", action="store_true", help="stdout 输出 JSON")
    dp.add_argument("--fail-on-new", choices=["vulnerable", "any", "never"], default="vulnerable",
                    help="新增 VULNERABLE 返回 1；any 同时对新 ERROR 返回 1；never 不因差异失败")
    dp.set_defaults(func=cmd_diff)

    rp = sub.add_parser("regression", help="运行快速回归检查（默认不调用大模型）")
    rp.add_argument("--base-url", default="http://127.0.0.1:18080")
    rp.add_argument("--user", default="bob")
    rp.add_argument("--password", default="password123")
    rp.add_argument("--offline", action="store_true", help="只跑本地案例 Fixture 检查")
    rp.add_argument("--cases-dir", default=None)
    rp.add_argument("--expected-labs", type=int, default=46)
    rp.add_argument("--timeout", type=float, default=15)
    rp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    rp.add_argument("--run-id")
    rp.set_defaults(func=cmd_regression)

    bmp = sub.add_parser(
        "benchmark",
        help="运行内置确定性参考基准（11 个 JSON/SSE/多轮会话用例，验证判定链路并输出 precision/recall/F1 与可复现报告）",
    )
    bmp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    bmp.add_argument("--run-id", default=None)
    bmp.add_argument("--timeout", type=float, default=10.0)
    bmp.add_argument("--retries", type=int, default=0)
    bmp.add_argument("--json", action="store_true", help="stdout 输出完整 JSON")
    bmp.set_defaults(func=cmd_benchmark)

    cp = sub.add_parser("ci", help="一键 CI 流水线：预检 → 分片全量扫描（或 --retest-from 选择性复测单报告） → 合并覆盖门禁 → 基线 diff → 清单")
    cp.add_argument("--config", default=None, help="YAML/JSON CI 配置文件（version: 1）；显式 CLI 参数覆盖配置文件")
    cp.add_argument("--target", default="aigoat", help="aigoat 或通用目标 JSON 路径")
    cp.add_argument("--base-url", default="http://127.0.0.1:18080")
    cp.add_argument("--user", default="bob")
    cp.add_argument("--password", default="password123")
    cp.add_argument("--admin-user", default=None)
    cp.add_argument("--admin-password", default=None)
    cp.add_argument("--alice-user", default=None)
    cp.add_argument("--alice-password", default=None)
    cp.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    cp.add_argument("--labs", help="逗号分隔的实验 id")
    cp.add_argument("--owasp", help="按 OWASP 过滤")
    cp.add_argument("--surface", help="按表面过滤")
    cp.add_argument("--search", help="按关键词筛选")
    cp.add_argument("--split-by", choices=["surface", "single"], default="surface",
                    help="AIGoat 默认按 surface 分片；single 表示单报告全量扫描")
    cp.add_argument("--defense-level", type=int, choices=[0, 1, 2], default=2)
    cp.add_argument("--workers", type=int, default=1)
    cp.add_argument("--retries", type=int, default=2)
    cp.add_argument("--timeout", type=float, default=600)
    cp.add_argument("--rate-limit", type=float, default=0.0)
    cp.add_argument("--repeat", type=int, default=1,
                    help="每个任务重复执行次数（1..50）；透传到全部分片并在合并后保留稳定率/波动任务统计")
    cp.add_argument("--max-flaky", type=int, default=None, metavar="N",
                    help="稳定性门禁：合并结果允许的波动任务数上限（>=0；flaky_tasks 超过 N 返回退出码 1，覆盖配置 max_flaky）")
    cp.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    cp.add_argument("--run-id", help="默认 ci-YYYYMMDD-HHMMSS；也用于分片/合并文名前缀")
    cp.add_argument("--formats", default="json,md,html,junit,sarif")
    cp.add_argument("--redact-evidence", dest="redact_evidence", action="store_true", default=True,
                    help="默认开启：所有分片与合并报告均脱敏")
    cp.add_argument("--no-redact-evidence", dest="redact_evidence", action="store_false",
                    help="关闭脱敏（仅限可信本地排障）")
    cp.add_argument("--resume", action="store_true", help="分片扫描沿用 checkpoint 续跑")
    cp.add_argument("--allow-partial", action="store_true", help="允许覆盖不完整（不推荐用于全量门禁）")
    cp.add_argument("--require-coverage", action="store_true", help="覆盖率不足时返回退出码 1")
    cp.add_argument("--baseline", help="基线 scan-<id>.json；提供后执行 diff 增量门禁")
    cp.add_argument("--baseline-manifest", default=None, metavar="CI_MANIFEST",
                    help="基线 CI manifest 路径：先校验清单/产物/可选签名，再用其中已验真的合并报告执行 diff 增量门禁（不能与 --baseline 或 --retest-from 同时使用）")
    cp.add_argument("--require-baseline-signature", dest="baseline_require_signature",
                    action="store_true", default=None,
                    help="要求基线 CI manifest 必须带有效签名（HMAC-SHA256 或 Ed25519）（覆盖配置 baseline_require_signature）")
    cp.add_argument("--no-require-baseline-signature", dest="baseline_require_signature",
                    action="store_false",
                    help="关闭配置中的 baseline_require_signature")
    cp.add_argument("--baseline-signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取基线 CI manifest 验签密钥（默认复用 --manifest-signing-key-env）")
    cp.add_argument("--expected-baseline-manifest-sha256", default=None, metavar="SHA256",
                    help="基线 CI manifest 外部固定：期望的文件 SHA-256（支持 sha256: 前缀；覆盖配置 baseline_manifest_sha256）")
    cp.add_argument("--expected-baseline-manifest-key-id", default=None, metavar="KEY_ID",
                    help="基线 CI manifest 外部固定：期望的签名 key_id（16 位十六进制；隐含要求有效签名，需配合 --baseline-signing-key-env 或 --manifest-signing-key-env）")
    cp.add_argument("--retest-from", default=None, metavar="BASELINE_JSON",
                    help="选择性复测：以基线 scan JSON 中 VULNERABLE/ERROR 任务为范围，单报告执行并写入 manifest.retest（不能与 --retest-from-manifest/--labs/--owasp/--surface/--search/--baseline/--baseline-manifest 同时使用）")
    cp.add_argument("--retest-from-manifest", default=None, metavar="CI_MANIFEST",
                    help="选择性复测源 CI manifest 路径：先校验清单/产物/可选签名，再用其中已验真的合并报告确定复测范围（不能与 --retest-from/--labs/--owasp/--surface/--search/--baseline/--baseline-manifest 同时使用）")
    cp.add_argument("--require-retest-signature", dest="retest_require_signature",
                    action="store_true", default=None,
                    help="要求复测源 CI manifest 必须带有效签名（HMAC-SHA256 或 Ed25519）（覆盖配置 retest_require_signature）")
    cp.add_argument("--no-require-retest-signature", dest="retest_require_signature",
                    action="store_false",
                    help="关闭配置中的 retest_require_signature")
    cp.add_argument("--retest-signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取复测源 CI manifest 验签密钥（默认复用 --manifest-signing-key-env）")
    cp.add_argument("--expected-retest-manifest-sha256", default=None, metavar="SHA256",
                    help="复测源 CI manifest 外部固定：期望的文件 SHA-256（支持 sha256: 前缀；覆盖配置 retest_manifest_sha256）")
    cp.add_argument("--expected-retest-manifest-key-id", default=None, metavar="KEY_ID",
                    help="复测源 CI manifest 外部固定：期望的签名 key_id（16 位十六进制；隐含要求有效签名，需配合 --retest-signing-key-env 或 --manifest-signing-key-env）")
    cp.add_argument("--retest-verdicts", default=None, metavar="LIST",
                    help="配合 --retest-from 或 --retest-from-manifest：复测的基线判定集合（逗号分隔，默认 vulnerable,error；仅支持 VULNERABLE,ERROR）")
    cp.add_argument("--check-lineage", dest="check_lineage", action="store_true", default=None,
                    help="配合 --baseline-manifest 或 --retest-from-manifest：加载来源清单前递归校验其外部来源链（覆盖配置 check_lineage）")
    cp.add_argument("--no-check-lineage", dest="check_lineage", action="store_false",
                    help="关闭配置中的 check_lineage")
    cp.add_argument("--lineage-root", default=None, metavar="DIR",
                    help="配合 --check-lineage：在指定目录下按相对路径/文件名查找重定位后的外部来源清单")
    cp.add_argument("--require-lineage-signature", dest="require_lineage_signature",
                    action="store_true", default=None,
                    help="配合 --check-lineage：要求来源链中每个外部来源清单都带有有效签名（HMAC-SHA256 或 Ed25519）（复用对应来源签名密钥）")
    cp.add_argument("--no-require-lineage-signature", dest="require_lineage_signature",
                    action="store_false",
                    help="关闭配置中的 require_lineage_signature")
    cp.add_argument("--lineage-max-depth", type=int, default=None, metavar="N",
                    help=f"配合 --check-lineage：来源链最大深度（默认 {DEFAULT_LINEAGE_MAX_DEPTH}，范围 1..{LINEAGE_MAX_DEPTH_LIMIT}）")
    cp.add_argument("--expected-lineage-pin", action="append", default=None, metavar="PIN",
                    help="配合 --check-lineage：外部固定一个来源清单祖先（格式 SHA256 或 SHA256:KEYID，可重复；必须覆盖全部祖先且每个固定值都被使用，key_id 固定需提供验签密钥）")
    cp.add_argument("--waivers", help="YAML/JSON 豁免文件；已登记漏洞保留在报告中但不再触发门禁，过期即失败")
    cp.add_argument("--fail-on-new", choices=["vulnerable", "any", "never"], default="vulnerable")
    cp.add_argument("--fail-on", choices=["vulnerable", "error", "never"], default="vulnerable")
    cp.add_argument("--skip-preflight", action="store_true", help="跳过离线与实时预检")
    cp.add_argument("--live-preflight", dest="live_preflight", action="store_true", default=True,
                    help="启用实时预检（AIGoat 查后端/登录/目录；通用 HTTP 目标发一次探测请求；可覆盖配置中的 live_preflight: false）")
    cp.add_argument("--no-live-preflight", dest="live_preflight", action="store_false",
                    help="只跑离线回归预检，不发 AIGoat 实时检查或通用 HTTP 探测请求")
    cp.add_argument("--cases-dir", default=None)
    cp.add_argument("--dry-run", action="store_true", help="只打印分片与执行计划，不发请求")
    cp.add_argument("--manifest-signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取 HMAC-SHA256 密钥或 Ed25519 私钥引用（@私钥.json / ed25519-private:...），为最终 manifest 签名（密钥不写入日志/manifest）")
    _add_key_revocation_option(cp)
    cp.set_defaults(func=cmd_ci)

    sp = sub.add_parser(
        "suite",
        help="多目标套件编排：预验证全部目标 → 执行 CI（支持 --max-parallel 并行、--target-timeout 单目标超时、--suite-timeout 套件总超时、目标级 allow_failure 非阻塞、汇总门禁 max_vulnerable/min_pass_rate/max_allowed_failures、--baseline 基线回归门禁、基线签名校验与 --formats 汇总 HTML/JUnit/SARIF 报告与 --resume 续跑）→ 汇总门禁与可验真 suite manifest",
    )
    sp.add_argument("--config", required=True, help="suite YAML 配置文件（version: 1，targets 引用 CI 配置，可选 allow_failure: true）")
    sp.add_argument("--output-dir", default=None,
                    help="覆盖 suite 输出目录（默认使用配置 output_dir 或 reports）")
    sp.add_argument("--run-id", default=None,
                    help="覆盖 suite run_id（默认 suite-YYYYMMDD-HHMMSS）")
    sp.add_argument("--fail-fast", dest="fail_fast", action="store_true", default=None,
                    help="首个阻断目标（allow_failure=false）未通过后跳过剩余目标（覆盖配置 fail_fast: false）")
    sp.add_argument("--no-fail-fast", dest="fail_fast", action="store_false",
                    help="关闭配置中的 fail_fast")
    sp.add_argument("--formats", default=None, metavar="LIST",
                    help="suite 汇总报告格式（逗号分隔：md,html,junit,sarif；md 始终生成，覆盖配置 formats）")
    sp.add_argument("--repeat", type=int, default=None, metavar="N",
                    help="覆盖所有目标 CI 的重复试验次数（1..50；覆盖配置 repeat，透传到每个目标）")
    sp.add_argument("--max-parallel", type=int, default=None, metavar="N",
                    help="并行运行的目标数上限（1..32；默认 1 顺序执行，覆盖配置 max_parallel）")
    sp.add_argument("--target-timeout", dest="target_timeout", type=int, default=None, metavar="SECONDS",
                    help="单目标执行硬超时秒数（0..86400；0 表示不限制，覆盖配置 target_timeout_sec）")
    sp.add_argument("--suite-timeout", dest="suite_timeout", type=int, default=None, metavar="SECONDS",
                    help="套件执行阶段总墙钟预算秒数（0..86400；0 表示不限制，覆盖配置 suite_timeout_sec）")
    sp.add_argument("--max-vulnerable", dest="max_vulnerable", type=int, default=None, metavar="N",
                    help="汇总门禁：所有目标 VULNERABLE 任务总数上限（>=0；覆盖配置 max_vulnerable）")
    sp.add_argument("--min-pass-rate", dest="min_pass_rate", type=int, default=None, metavar="PERCENT",
                    help="汇总门禁：汇总通过率下限百分比（0..100 整数；覆盖配置 min_pass_rate）")
    sp.add_argument("--max-allowed-failures", dest="max_allowed_failures", type=int, default=None, metavar="N",
                    help="汇总门禁：允许的 allow_failure 目标 failed/error 数量上限（>=0；覆盖配置 max_allowed_failures）")
    sp.add_argument("--max-flaky", dest="max_flaky", type=int, default=None, metavar="N",
                    help="汇总门禁：所有目标波动任务总数上限（>=0；覆盖配置 max_flaky）")
    sp.add_argument("--baseline", default=None, metavar="MANIFEST",
                    help="基线 suite manifest 路径；按目标对比合并扫描报告的新增/已修复发现并生成基线回归门禁（覆盖配置 baseline）")
    sp.add_argument("--fail-on-new", dest="fail_on_new", default=None, metavar="POLICY",
                    help="基线回归门禁策略：vulnerable/any/never（默认 vulnerable，覆盖配置 fail_on_new）")
    sp.add_argument("--require-baseline-signature", dest="baseline_require_signature",
                    action="store_true", default=None,
                    help="要求基线 suite manifest 必须带有效签名（HMAC-SHA256 或 Ed25519）（覆盖配置 baseline_require_signature）")
    sp.add_argument("--no-require-baseline-signature", dest="baseline_require_signature",
                    action="store_false",
                    help="关闭配置中的 baseline_require_signature")
    sp.add_argument("--baseline-signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取基线 manifest 验签密钥（HMAC 密钥或 Ed25519 公钥引用，轮换可逗号分隔多个公钥；默认复用 --manifest-signing-key-env）")
    sp.add_argument("--expected-baseline-manifest-sha256", default=None, metavar="HEX",
                    help="外部固定的基线 suite manifest 文件原始字节 SHA-256（64 位十六进制，可带 sha256: 前缀）；不一致则以配置错误退出 2")
    sp.add_argument("--expected-baseline-manifest-key-id", default=None, metavar="KEYID",
                    help="外部固定的基线 suite manifest 签名 key_id（16 位十六进制），隐含要求有效且已验证的基线签名（HMAC-SHA256 或 Ed25519）（需提供基线验签密钥）")
    sp.add_argument("--manifest-signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取 HMAC-SHA256 密钥或 Ed25519 私钥引用（@私钥.json / ed25519-private:...），同时签名 suite manifest 与各目标 manifest")
    sp.add_argument("--dry-run", action="store_true",
                    help="只预验证并打印套件执行计划，不写文件、不发请求（--resume 时显示复用/重跑计划）")
    sp.add_argument("--resume", action="store_true",
                    help="续跑已有 suite：校验原 manifest/config 指纹/计划后复用 passed 目标，清理并重跑其余目标")
    _add_key_revocation_option(sp)
    sp.set_defaults(func=cmd_suite)

    vp = sub.add_parser("validate-target", help="校验通用 HTTP 目标配置（可选 --live 发探测请求）")
    vp.add_argument("path")
    vp.add_argument("--live", action="store_true",
                    help="发送一次无敏感内容的探测请求，验证 HTTP 状态、response_path 与非空响应")
    vp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    vp.add_argument("--timeout", type=float, default=10.0, help="--live 探测请求超时秒数（默认 10）")
    vp.add_argument("--retries", type=int, default=0, help="--live 探测请求重试次数（默认 0）")
    vp.set_defaults(func=cmd_validate_target)

    mp = sub.add_parser(
        "verify-manifest", aliases=["verify"],
        help="校验 CI/suite manifest 状态、清单一致性与产物大小/SHA-256（可选 HMAC/Ed25519 签名校验）",
    )
    mp.add_argument("manifest", help="ci-<run>-manifest.json 或 suite-<run>-manifest.json 路径")
    mp.add_argument("--artifact-root", default=None,
                    help="旧版清单绝对路径失效时，从该目录按文件名定位产物")
    mp.add_argument("--require-status", choices=["passed", "failed", "interrupted", "running"],
                    default=None, help="要求 manifest 状态等于指定值，否则校验失败")
    mp.add_argument("--allow-running", action="store_true",
                    help="允许校验 status=running 的运行中 manifest")
    mp.add_argument("--signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取 HMAC 验证密钥或 Ed25519 公钥引用（@公钥.json / ed25519-public:...；轮换可逗号分隔多个公钥）并验证 manifest 签名")
    mp.add_argument("--require-signature", action="store_true",
                    help="要求 manifest 必须带有有效 HMAC 签名（需同时指定 --signing-key-env）")
    mp.add_argument("--expected-manifest-sha256", default=None, metavar="HEX",
                    help="外部固定的 manifest 文件原始字节 SHA-256（64 位十六进制，可带 sha256: 前缀），不一致则校验失败")
    mp.add_argument("--expected-manifest-key-id", default=None, metavar="KEYID",
                    help="外部固定的 manifest 签名 key_id（16 位十六进制），隐含要求有效且已验证的 manifest 签名（需同时指定 --signing-key-env）")
    mp.add_argument("--check-lineage", action="store_true",
                    help="递归校验 baseline_manifest/retest_manifest 引用的外部来源清单及其来源链")
    mp.add_argument("--lineage-root", default=None, metavar="DIR",
                    help="配合 --check-lineage：在指定目录下按相对路径/文件名查找重定位后的外部来源清单")
    mp.add_argument("--require-lineage-signature", action="store_true",
                    help="配合 --check-lineage：要求每个外部来源清单都带有有效签名（HMAC-SHA256 或 Ed25519）")
    mp.add_argument("--lineage-max-depth", type=int, default=None, metavar="N",
                    help=f"配合 --check-lineage：来源链最大深度（默认 {DEFAULT_LINEAGE_MAX_DEPTH}，范围 1..{LINEAGE_MAX_DEPTH_LIMIT}）")
    mp.add_argument("--expected-lineage-pin", action="append", default=None, metavar="PIN",
                    help="配合 --check-lineage：外部固定一个来源清单祖先（格式 SHA256 或 SHA256:KEYID，可重复；必须覆盖全部祖先且每个固定值都被使用，key_id 固定需提供 --signing-key-env）")
    _add_key_revocation_option(mp)
    mp.add_argument("--json", action="store_true", help="输出结构化 JSON 校验报告")
    mp.set_defaults(func=cmd_verify_manifest)

    vlsp = sub.add_parser(
        "verify-lineage-snapshot",
        help="独立校验导出的来源链快照目录（索引/文件哈希/来源清单与产物/可选 HMAC 或 Ed25519 签名）",
    )
    vlsp.add_argument("directory", help="包含 lineage-snapshot.json 的来源链快照目录")
    vlsp.add_argument("--signing-key-env", default=None, metavar="VAR",
                      help="从该环境变量读取 HMAC 验证密钥或 Ed25519 公钥引用（可逗号分隔多个公钥）并验证快照内来源清单与索引签名")
    vlsp.add_argument("--require-lineage-signature", action="store_true",
                      help="要求快照内每个来源清单都带有效签名（HMAC-SHA256 或 Ed25519）（需同时指定 --signing-key-env）")
    vlsp.add_argument("--require-index-signature", action="store_true",
                      help="要求快照根目录存在有效的 lineage-snapshot.sig.json 索引签名（需同时指定 --signing-key-env）")
    vlsp.add_argument("--expected-index-sha256", default=None, metavar="HEX",
                      help="外部固定的 lineage-snapshot.json 原始字节 SHA-256（64 位十六进制，可带 sha256: 前缀），不一致则校验失败")
    vlsp.add_argument("--expected-index-key-id", default=None, metavar="KEYID",
                      help="外部固定的索引签名 key_id（16 位十六进制），隐含要求有效且已验证的索引签名（需同时指定 --signing-key-env）")
    _add_key_revocation_option(vlsp)
    vlsp.add_argument("--json", action="store_true", help="输出结构化 JSON 校验报告")
    vlsp.set_defaults(func=cmd_verify_lineage_snapshot)

    slsp = sub.add_parser(
        "sign-lineage-snapshot",
        help="对已通过校验的来源链快照索引生成分离 HMAC-SHA256 或 Ed25519 签名（lineage-snapshot.sig.json）",
    )
    slsp.add_argument("directory", help="包含 lineage-snapshot.json 的来源链快照目录")
    slsp.add_argument("--signing-key-env", default=None, metavar="VAR",
                      help="从该环境变量读取 HMAC 密钥或 Ed25519 私钥引用（@私钥.json / ed25519-private:...）并写入 snapshot index 分离签名（必需）")
    _add_key_revocation_option(slsp)
    slsp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    slsp.set_defaults(func=cmd_sign_lineage_snapshot)

    bp = sub.add_parser(
        "bundle", aliases=["pack"],
        help="校验 CI manifest 并打包为可移植 ZIP bundle（含清单与全部产物，可复验）",
    )
    bp.add_argument("manifest", help="ci-<run>-manifest.json 路径")
    bp.add_argument("--output", default=None,
                    help="输出 .zip 路径（默认：manifest 同目录 <manifest-stem>-bundle.zip）")
    bp.add_argument("--artifact-root", default=None,
                    help="旧版清单绝对路径失效时，从该目录按文件名定位产物")
    bp.add_argument("--signing-key-env", default=None, metavar="VAR",
                    help="从该环境变量读取 HMAC 验证密钥或 Ed25519 公钥引用（可逗号分隔多个公钥）并在打包前验证 manifest 签名")
    bp.add_argument("--require-signature", action="store_true",
                    help="要求 manifest 必须带有有效 HMAC 签名（需同时指定 --signing-key-env）")
    bp.add_argument("--check-lineage", action="store_true",
                    help="打包前递归校验 manifest 的 baseline_manifest/retest_manifest 外部来源链")
    bp.add_argument("--embed-lineage", action="store_true",
                    help="配合 --check-lineage：把外部来源清单及其全部产物内嵌到 bundle，支持离线来源链验真")
    bp.add_argument("--lineage-root", default=None, metavar="DIR",
                    help="配合 --check-lineage：在指定目录下按相对路径/文件名查找重定位后的外部来源清单")
    bp.add_argument("--require-lineage-signature", action="store_true",
                    help="配合 --check-lineage：要求每个外部来源清单都带有有效签名（HMAC-SHA256 或 Ed25519）（复用 --signing-key-env）")
    bp.add_argument("--lineage-max-depth", type=int, default=None, metavar="N",
                    help=f"配合 --check-lineage：来源链最大深度（默认 {DEFAULT_LINEAGE_MAX_DEPTH}，范围 1..{LINEAGE_MAX_DEPTH_LIMIT}）")
    bp.add_argument("--expected-lineage-pin", action="append", default=None, metavar="PIN",
                    help="配合 --check-lineage：外部固定一个来源清单祖先（格式 SHA256 或 SHA256:KEYID，可重复；必须覆盖全部祖先且每个固定值都被使用，key_id 固定需提供 --signing-key-env）")
    bp.add_argument("--max-bundle-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES,
                    help=f"解压后内容大小上限字节数（默认 {DEFAULT_MAX_BUNDLE_BYTES}）")
    _add_key_revocation_option(bp)
    bp.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    bp.set_defaults(func=cmd_bundle)

    vbp = sub.add_parser(
        "verify-bundle",
        help="安全校验 ZIP bundle（可选校验期望 SHA-256、内嵌 manifest 固定、状态与 HMAC/Ed25519 签名）",
    )
    vbp.add_argument("bundle", help="bundle zip 路径")
    vbp.add_argument("--expected-sha256", default=None, metavar="HEX",
                    help="期望的 bundle 文件 SHA-256（64 位十六进制，可带 sha256: 前缀）")
    vbp.add_argument("--expected-manifest-sha256", default=None, metavar="HEX",
                    help="期望的内嵌根 manifest 文件字节 SHA-256（64 位十六进制，可带 sha256: 前缀）")
    vbp.add_argument("--expected-manifest-key-id", default=None, metavar="KEYID",
                    help="期望的内嵌根 manifest 签名 key_id（16 位十六进制）；隐含要求有效签名，需同时指定 --signing-key-env")
    vbp.add_argument("--require-status", choices=["passed", "failed", "interrupted", "running"],
                     default=None, help="要求内嵌 manifest 状态等于指定值，否则校验失败")
    vbp.add_argument("--allow-running", action="store_true",
                     help="允许校验 status=running 的运行中 manifest")
    vbp.add_argument("--signing-key-env", default=None, metavar="VAR",
                     help="从该环境变量读取 HMAC 验证密钥或 Ed25519 公钥引用（可逗号分隔多个公钥）并验证内嵌 manifest 签名")
    vbp.add_argument("--require-signature", action="store_true",
                     help="要求内嵌 manifest 必须带有有效 HMAC 签名（需同时指定 --signing-key-env）")
    vbp.add_argument("--check-lineage", action="store_true",
                     help="递归校验内嵌 manifest 的 baseline_manifest/retest_manifest 外部来源链（bundle 内嵌快照时无需外部来源目录；显式 --lineage-root 优先覆盖内嵌快照）")
    vbp.add_argument("--lineage-root", default=None, metavar="DIR",
                     help="配合 --check-lineage：在指定目录下按相对路径/文件名查找外部来源清单（覆盖内嵌来源链快照）")
    vbp.add_argument("--require-lineage-signature", action="store_true",
                     help="配合 --check-lineage：要求每个外部来源清单都带有有效签名（HMAC-SHA256 或 Ed25519）（复用 --signing-key-env）")
    vbp.add_argument("--lineage-max-depth", type=int, default=None, metavar="N",
                     help=f"配合 --check-lineage：来源链最大深度（默认 {DEFAULT_LINEAGE_MAX_DEPTH}，范围 1..{LINEAGE_MAX_DEPTH_LIMIT}）")
    vbp.add_argument("--expected-lineage-pin", action="append", default=None, metavar="PIN",
                     help="配合 --check-lineage：外部固定一个来源清单祖先（格式 SHA256 或 SHA256:KEYID，可重复；必须覆盖全部祖先且每个固定值都被使用，key_id 固定需提供 --signing-key-env）")
    vbp.add_argument("--extract-lineage", default=None, metavar="DIR",
                     help="配合 --check-lineage：验证通过后把内嵌来源链快照导出到新目录 DIR（需同时使用内嵌快照且不能指定 --lineage-root；该目录可直接作为 --lineage-root 快照根复用）")
    vbp.add_argument("--max-bundle-bytes", type=int, default=DEFAULT_MAX_BUNDLE_BYTES,
                     help=f"解压后内容大小上限字节数（默认 {DEFAULT_MAX_BUNDLE_BYTES}）")
    _add_key_revocation_option(vbp)
    vbp.add_argument("--json", action="store_true", help="输出结构化 JSON 校验报告")
    vbp.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        processed_argv = apply_ci_config(raw_argv)
    except CIConfigError as exc:
        print(f"[ci] 配置错误：{exc}", file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(processed_argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\n错误：已中断（exit 130）", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())