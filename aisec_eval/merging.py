from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .catalog import catalog_fingerprint
from .models import MAX_REPEAT, EvalRecord, Lab, ScanReport, ScanSummary


def expected_payload_keys(labs: Iterable[Lab]) -> list[tuple[str, int]]:
    """All task keys produced by ``scan --all-payloads`` for the given labs."""
    keys: list[tuple[str, int]] = []
    for lab in labs:
        count = max(1, len(lab.payloads))
        keys.extend((lab.id, idx) for idx in range(count))
    return keys


def _record_key(record: EvalRecord) -> tuple[str, int]:
    return (str(record.lab_id), int(record.payload_index))


def _key_dict(key: tuple[str, int]) -> dict[str, Any]:
    return {"lab_id": key[0], "payload_index": key[1]}


def _metadata_identity(report: ScanReport) -> dict[str, Any]:
    meta = report.metadata or {}
    catalog = meta.get("catalog") if isinstance(meta.get("catalog"), dict) else {}
    return {
        "target": meta.get("target") or report.summary.target or None,
        "target_url": meta.get("target_url") or None,
        "defense_level": meta.get("defense_level"),
        "catalog_fingerprint": catalog.get("fingerprint") or None,
    }


def _report_repeat_count(report: ScanReport, label: str) -> int:
    """Validate one report's repeat metadata and return its trial count."""
    summary_repeat = report.summary.repeat_count
    if (
        isinstance(summary_repeat, bool)
        or not isinstance(summary_repeat, int)
        or summary_repeat < 1
        or summary_repeat > MAX_REPEAT
    ):
        raise ValueError(f"{label} summary.repeat_count 无效：{summary_repeat!r}（应在 1..{MAX_REPEAT}）")
    meta = report.metadata or {}
    options = meta.get("options") if isinstance(meta.get("options"), dict) else {}
    meta_repeat = options.get("repeat")
    if meta_repeat is not None and meta_repeat != summary_repeat:
        raise ValueError(
            f"{label} metadata.options.repeat={meta_repeat!r} 与 summary.repeat_count={summary_repeat} 不一致"
        )
    for rec in report.records:
        if rec.repeat_count != summary_repeat:
            raise ValueError(
                f"{label} 记录 {rec.lab_id}#p{rec.payload_index} 的 repeat_count={rec.repeat_count} "
                f"与 summary.repeat_count={summary_repeat} 不一致"
            )
    return summary_repeat


def _check_compatible(reports: list[ScanReport], identities: list[dict[str, Any]]) -> dict[str, Any]:
    """Reject merging reports from different targets, defense levels or catalogs."""
    first = identities[0]
    for idx, ident in enumerate(identities[1:], start=2):
        for field in ("target", "target_url", "defense_level", "catalog_fingerprint"):
            a, b = first.get(field), ident.get(field)
            if a is None or b is None:
                continue
            if a != b:
                raise ValueError(
                    f"报告元数据不一致（第 1 份与第 {idx} 份）：{field} {a!r} != {b!r}，"
                    "请确认来自同一目标、同一防御等级与同一实验目录"
                )
    # If some reports are legacy (no metadata), fill from the first report that has values.
    merged: dict[str, Any] = {}
    for field in ("target", "target_url", "defense_level", "catalog_fingerprint"):
        merged[field] = next((i[field] for i in identities if i.get(field) is not None), None)
    return merged


def merge_reports(
    reports: list[ScanReport],
    labs: list[Lab] | None = None,
    source_labels: list[str] | None = None,
    allow_partial: bool = False,
    expected_labs: list[Lab] | None = None,
) -> tuple[ScanReport, dict[str, Any]]:
    """Merge shard/surface reports into one deduplicated report.

    ``labs`` is the full catalog used for fingerprint validation; ``expected_labs``
    optionally narrows coverage accounting to a filtered subset (e.g. CI shards
    for specific labs/surfaces). Duplicate task keys are only accepted when the
    verdict and prompt are identical; conflicting verdicts abort the merge.
    """
    if not reports:
        raise ValueError("至少需要一份扫描报告才能合并")
    if source_labels is not None and len(source_labels) != len(reports):
        raise ValueError("source_labels 数量必须与 reports 一致")
    scope = expected_labs if expected_labs is not None else labs
    if labs is not None and expected_labs is not None:
        catalog_ids = {lab.id for lab in labs}
        unknown = [lab.id for lab in expected_labs if lab.id not in catalog_ids]
        if unknown:
            raise ValueError(f"expected_labs 包含目录外实验：{', '.join(unknown)}")

    identities = [_metadata_identity(r) for r in reports]
    repeat_counts = [
        _report_repeat_count(report, f"第 {idx} 份报告")
        for idx, report in enumerate(reports, start=1)
    ]
    first_repeat = repeat_counts[0]
    for idx, count in enumerate(repeat_counts[1:], start=2):
        if count != first_repeat:
            raise ValueError(
                f"报告重复次数不一致：第 1 份 repeat={first_repeat}，第 {idx} 份 repeat={count}；"
                "请确认所有分片使用同一 --repeat / repeat 配置"
            )
    identity = _check_compatible(reports, identities)
    expected_fp = catalog_fingerprint(labs) if labs else None
    if labs and identity.get("catalog_fingerprint") and identity["catalog_fingerprint"] != expected_fp:
        raise ValueError(
            f"报告目录指纹 {identity['catalog_fingerprint']} 与当前目录 {expected_fp} 不一致"
        )
    if identity.get("catalog_fingerprint") is None and expected_fp:
        identity["catalog_fingerprint"] = expected_fp

    by_key: dict[tuple[str, int], EvalRecord] = {}
    duplicates = 0
    conflicts: list[str] = []
    for report in reports:
        for rec in report.records:
            key = _record_key(rec)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = rec
                continue
            same_trials = (
                existing.repeat_count == rec.repeat_count
                and list(existing.trial_verdicts or []) == list(rec.trial_verdicts or [])
                and existing.stable == rec.stable
            )
            if existing.verdict == rec.verdict and existing.prompt == rec.prompt and same_trials:
                duplicates += 1
                continue
            conflicts.append(
                f"{rec.lab_id}#p{rec.payload_index}: {existing.verdict} vs {rec.verdict}"
                + ("" if same_trials else f"（试验序列 {existing.trial_verdicts} vs {rec.trial_verdicts}）")
            )
    if conflicts:
        raise ValueError("合并发现冲突记录：" + "; ".join(conflicts[:10]))

    if scope is not None:
        order = {key: idx for idx, key in enumerate(expected_payload_keys(scope))}
        ordered_keys = sorted(by_key, key=lambda key: (order.get(key, len(order)), key))
    else:
        ordered_keys = sorted(by_key)
    records = [by_key[key] for key in ordered_keys]

    started_values = [r.summary.started_at for r in reports if r.summary.started_at]
    finished_values = [r.summary.finished_at for r in reports if r.summary.finished_at]
    duration = round(sum(float(r.summary.duration_sec or 0.0) for r in reports), 2)
    target = str(identity.get("target") or reports[0].summary.target or "unknown")
    summary = ScanSummary.from_records(
        target,
        records,
        min(started_values) if started_values else "",
        max(finished_values) if finished_values else "",
        duration,
    )

    coverage: dict[str, Any] | None = None
    if scope is not None:
        expected = expected_payload_keys(scope)
        expected_set = set(expected)
        covered_set = set(by_key)
        missing = [k for k in expected if k not in covered_set]
        extra = sorted(covered_set - expected_set)
        coverage = {
            "expected_tasks": len(expected),
            "covered_tasks": len(expected_set & covered_set),
            "coverage_percent": round(len(expected_set & covered_set) / len(expected) * 100, 1)
            if expected else 100.0,
            "missing_tasks": [_key_dict(k) for k in missing],
            "extra_tasks": [_key_dict(k) for k in extra],
        }
        if missing and not allow_partial:
            preview = ", ".join(f"{k[0]}#p{k[1]}" for k in missing[:8])
            suffix = " ..." if len(missing) > 8 else ""
            raise ValueError(
                f"合并覆盖不完整：缺 {len(missing)}/{len(expected)} 条（{preview}{suffix}）；"
                "如确实只合并部分分片请传 allow_partial=True 或 CLI --allow-partial"
            )
        fp = identity.get("catalog_fingerprint") or expected_fp
        total_labs = len(labs) if labs is not None else (len(scope) if scope is not None else None)
    else:
        fp = identity.get("catalog_fingerprint")
        total_labs = len(labs) if labs is not None else None

    sources = []
    for idx, report in enumerate(reports):
        meta = report.metadata or {}
        sources.append({
            "scan_id": meta.get("scan_id") or f"source-{idx + 1}",
            "path": source_labels[idx] if source_labels else None,
            "records": len(report.records),
            "repeat_count": repeat_counts[idx],
            "stable_tasks": report.summary.stable_tasks,
            "flaky_tasks": report.summary.flaky_tasks,
            "summary": {
                "vulnerable": report.summary.vulnerable,
                "blocked": report.summary.blocked,
                "error": report.summary.error,
                "skipped": report.summary.skipped,
            },
        })

    catalog_meta: dict[str, Any] = {"fingerprint": fp, "total_labs": total_labs}
    if scope is not None:
        catalog_meta["selected_labs"] = len(scope)
    if coverage is not None:
        catalog_meta.update(coverage)
    metadata: dict[str, Any] = {
        "target": identity.get("target"),
        "target_url": identity.get("target_url"),
        "defense_level": identity.get("defense_level"),
        "catalog": catalog_meta,
        "repeat_count": repeat_counts[0],
        "stable_tasks": summary.stable_tasks,
        "flaky_tasks": summary.flaky_tasks,
        "merged": {
            "source_count": len(reports),
            "sources": sources,
            "duplicates_ignored": duplicates,
        },
        "verdict_counts": dict(sorted(Counter(r.verdict for r in records).items())),
    }
    return ScanReport(summary=summary, records=records, metadata=metadata), metadata