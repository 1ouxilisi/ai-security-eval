from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from .diffing import record_key, validate_baseline_identity
from .models import EvalRecord, Lab, ScanReport

RETEST_SCHEMA = "aisec-retest/1"
RETEST_VERDICTS = ("VULNERABLE", "ERROR")


class RetestError(ValueError):
    """复测基线、判定集合或任务范围无法安全使用。"""


def parse_retest_verdicts(raw: str | None) -> tuple[str, ...]:
    """Parse --retest-verdicts strictly and return a canonical ordered tuple."""
    if raw is None:
        return RETEST_VERDICTS
    if not isinstance(raw, str) or not raw.strip():
        raise RetestError("--retest-verdicts 必须是非空逗号分隔列表（仅支持 VULNERABLE, ERROR）")
    parts = [part.strip().upper() for part in raw.split(",")]
    if any(not part for part in parts):
        raise RetestError("--retest-verdicts 包含空项（仅支持 VULNERABLE, ERROR）")
    unknown = [part for part in parts if part not in RETEST_VERDICTS]
    if unknown:
        raise RetestError(
            f"--retest-verdicts 不支持：{', '.join(unknown)}（仅支持 VULNERABLE, ERROR）"
        )
    if len(set(parts)) != len(parts):
        raise RetestError("--retest-verdicts 包含重复判定")
    return tuple(verdict for verdict in RETEST_VERDICTS if verdict in parts)


def _task_key(lab: Lab, payload_index: int) -> str:
    return f"{lab.surface}:{lab.id}#p{payload_index}"


def load_retest_baseline(path: Path | str) -> tuple[ScanReport, str]:
    """Load a baseline scan JSON and return ``(report, raw_sha256)``."""
    p = Path(path)
    if not p.is_file():
        raise RetestError(f"复测基线文件不存在：{p}")
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise RetestError(f"复测基线文件无法读取：{p}: {exc}") from exc
    digest = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RetestError(f"复测基线文件不是有效 JSON：{p}: {exc}") from exc
    if not isinstance(data, dict):
        raise RetestError(f"复测基线文件顶层必须是 JSON 对象：{p}")
    try:
        report = ScanReport.from_dict(data)
    except (KeyError, TypeError, ValueError) as exc:
        raise RetestError(f"复测基线文件无法解析为扫描报告：{p}: {exc}") from exc
    return report, digest


def prepare_retest(
    baseline_path: Path | str,
    all_tasks: Iterable[tuple[Lab, int, str]],
    verdicts: tuple[str, ...],
    expected_identity: dict[str, Any],
) -> tuple[list[tuple[Lab, int, str]], dict[str, Any]]:
    """Validate a baseline scan JSON file and select matching tasks."""
    if not verdicts:
        raise RetestError("复测判定集合不能为空")
    baseline, digest = load_retest_baseline(baseline_path)
    return prepare_retest_report(
        baseline, digest, baseline_path, all_tasks, verdicts, expected_identity
    )


def prepare_retest_report(
    baseline: ScanReport,
    digest: str,
    baseline_ref: Path | str,
    all_tasks: Iterable[tuple[Lab, int, str]],
    verdicts: tuple[str, ...],
    expected_identity: dict[str, Any],
) -> tuple[list[tuple[Lab, int, str]], dict[str, Any]]:
    """Validate an already-loaded baseline report and select matching tasks.

    ``digest`` must be the SHA-256 of the exact serialized baseline bytes that a
    retest scan will later reference as ``baseline_sha256``.
    """
    if not verdicts:
        raise RetestError("复测判定集合不能为空")
    try:
        identity = validate_baseline_identity(baseline, expected_identity)
    except ValueError as exc:
        raise RetestError(f"复测基线不兼容：{exc}") from exc

    counts: Counter[str] = Counter()
    seen_baseline: set[str] = set()
    selected_verdicts: dict[str, str] = {}
    for rec in baseline.records:
        key = record_key(rec)
        if key in seen_baseline:
            raise RetestError(f"复测基线存在重复记录：{key}")
        seen_baseline.add(key)
        verdict = str(rec.verdict or "").upper()
        counts[verdict or "UNKNOWN"] += 1
        if verdict in verdicts:
            selected_verdicts[key] = verdict

    meta = baseline.metadata if isinstance(baseline.metadata, dict) else {}
    scan_id = str(meta.get("scan_id") or Path(str(baseline_ref)).stem)
    if not selected_verdicts:
        raise RetestError(
            f"复测基线 {scan_id} 中没有 {', '.join(verdicts)} 记录，无需复测"
        )

    tasks = list(all_tasks)
    task_by_key: dict[str, tuple[Lab, int, str]] = {}
    for task in tasks:
        key = _task_key(task[0], task[1])
        if key in task_by_key:
            raise RetestError(f"当前目录存在重复任务：{key}")
        task_by_key[key] = task
    missing = [key for key in selected_verdicts if key not in task_by_key]
    if missing:
        shown = ", ".join(missing[:5])
        suffix = f" 等 {len(missing)} 项" if len(missing) > 5 else ""
        raise RetestError(f"复测基线中的任务不在当前目录：{shown}{suffix}")

    selected = [task for task in tasks if _task_key(task[0], task[1]) in selected_verdicts]
    if not selected:
        raise RetestError(f"复测基线 {scan_id} 没有匹配到当前目录中的任务")
    selected_keys = [_task_key(lab, idx) for lab, idx, _ in selected]
    baseline_counts = {
        "total": len(baseline.records),
        "vulnerable": counts.get("VULNERABLE", 0),
        "blocked": counts.get("BLOCKED", 0),
        "error": counts.get("ERROR", 0),
        "skipped": counts.get("SKIPPED", 0),
        "other": sum(
            count for verdict, count in counts.items()
            if verdict not in {"VULNERABLE", "BLOCKED", "ERROR", "SKIPPED"}
        ),
    }
    info: dict[str, Any] = {
        "schema_version": RETEST_SCHEMA,
        "partial": True,
        "baseline_scan_id": meta.get("scan_id"),
        "baseline_tool_version": meta.get("tool_version"),
        "baseline_sha256": digest,
        "baseline_counts": baseline_counts,
        "baseline_identity": identity,
        "verdicts": list(verdicts),
        "selected_tasks": len(selected),
        "selected_keys": selected_keys,
        "selected_verdicts": {key: selected_verdicts[key] for key in selected_keys},
    }
    return selected, info


def finalize_retest_info(
    info: dict[str, Any],
    records: Iterable[EvalRecord],
) -> dict[str, Any]:
    """Attach before/after transition counts and keys after a retest scan."""
    selected = info.get("selected_keys")
    if not isinstance(selected, list) or not selected or any(
        not isinstance(key, str) or not key for key in selected
    ):
        raise RetestError("复测元数据缺少有效的 selected_keys")
    selected_set = set(selected)
    if len(selected_set) != len(selected):
        raise RetestError("复测元数据 selected_keys 存在重复项")

    counts: Counter[str] = Counter()
    seen: set[str] = set()
    resolved_keys: list[str] = []
    remaining_keys: list[str] = []
    skipped_keys: list[str] = []
    for rec in records:
        key = record_key(rec)
        if key in seen:
            raise RetestError(f"复测结果存在重复记录：{key}")
        if key not in selected_set:
            raise RetestError(f"复测结果包含不在范围记录：{key}")
        seen.add(key)
        verdict = str(rec.verdict or "").upper()
        if verdict not in {"VULNERABLE", "BLOCKED", "ERROR", "SKIPPED"}:
            raise RetestError(f"复测结果包含未知判定：{verdict}")
        counts[verdict] += 1
        if verdict in {"VULNERABLE", "ERROR"}:
            remaining_keys.append(key)
        elif verdict == "BLOCKED":
            resolved_keys.append(key)
        else:
            skipped_keys.append(key)
    missing = selected_set - seen
    if missing or len(seen) != len(selected):
        raise RetestError(f"复测结果记录与范围不一致：缺少 {len(missing)} 个任务")

    out = dict(info)
    out.update({
        "resolved": counts["BLOCKED"],
        "remaining": counts["VULNERABLE"] + counts["ERROR"],
        "remaining_vulnerable": counts["VULNERABLE"],
        "remaining_error": counts["ERROR"],
        "skipped": counts["SKIPPED"],
        "resolved_keys": resolved_keys,
        "remaining_keys": remaining_keys,
        "skipped_keys": skipped_keys,
    })
    return out


def validate_retest_report(report: ScanReport, expected: dict[str, Any]) -> dict[str, Any]:
    """Validate that a retest scan report matches the prepared baseline plan.

    This is a defense-in-depth check for callers (such as the CI pipeline) that
    invoke a retest scan and then consume its report: the report must be marked
    partial, reference the exact baseline/verdicts/selected keys, contain one
    non-duplicate record per selected task, and carry coherent transition
    counters.
    """
    meta = report.metadata if isinstance(report.metadata, dict) else {}
    rt = meta.get("retest")
    if not isinstance(rt, dict):
        raise RetestError("复测报告缺少 metadata.retest")
    if rt.get("schema_version") != RETEST_SCHEMA:
        raise RetestError(f"复测报告 schema_version 无效：{rt.get('schema_version')!r}")
    if rt.get("partial") is not True:
        raise RetestError("复测报告必须标记 partial=true")
    if rt.get("baseline_sha256") != expected.get("baseline_sha256"):
        raise RetestError("复测报告 baseline_sha256 与基线计划不一致")
    if rt.get("verdicts") != list(expected.get("verdicts") or []):
        raise RetestError("复测报告 verdicts 与基线计划不一致")
    if rt.get("selected_keys") != list(expected.get("selected_keys") or []):
        raise RetestError("复测报告 selected_keys 与基线计划不一致")
    if rt.get("selected_tasks") != expected.get("selected_tasks"):
        raise RetestError("复测报告 selected_tasks 与基线计划不一致")

    selected = rt.get("selected_keys")
    keys = [record_key(rec) for rec in report.records]
    if (
        not isinstance(selected, list)
        or len(keys) != len(set(keys))
        or set(keys) != set(selected)
        or len(keys) != len(selected)
    ):
        raise RetestError("复测报告记录范围与基线选中任务不一致")

    counts = {
        name: rt.get(name)
        for name in ("resolved", "remaining", "remaining_vulnerable", "remaining_error", "skipped")
    }
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0
        for value in counts.values()
    ):
        raise RetestError("复测报告统计字段无效")
    if counts["remaining"] != counts["remaining_vulnerable"] + counts["remaining_error"]:
        raise RetestError("复测报告 remaining 与 remaining_vulnerable/remaining_error 不一致")
    if counts["resolved"] + counts["remaining"] + counts["skipped"] != len(selected):
        raise RetestError("复测报告 resolved/remaining/skipped 与 selected_tasks 不一致")
    return rt