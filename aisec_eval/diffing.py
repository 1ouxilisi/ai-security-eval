from __future__ import annotations

from typing import Any

from .models import EvalRecord, ScanReport

FINDING_VERDICTS = {"VULNERABLE", "ERROR"}


def _normalize_target_url(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if "://" in text:
        scheme, rest = text.split("://", 1)
        rest = rest.rstrip("/")
        return f"{scheme}://{rest}" if rest else text
    return text.rstrip("/")


def report_identity(report: ScanReport) -> dict[str, Any]:
    """Extract the provenance fields that determine whether two scans are comparable."""
    meta = report.metadata if isinstance(report.metadata, dict) else {}
    catalog = meta.get("catalog") if isinstance(meta.get("catalog"), dict) else {}
    target = meta.get("target")
    if target is None or target == "":
        target = report.summary.target if report.summary else None
    target_url = _normalize_target_url(meta.get("target_url"))
    fingerprint = catalog.get("fingerprint")
    return {
        "target": str(target) if target not in (None, "") else None,
        "target_url": target_url,
        "defense_level": meta.get("defense_level"),
        "catalog_fingerprint": str(fingerprint) if fingerprint not in (None, "") else None,
    }


def validate_baseline_identity(report: ScanReport, expected: dict[str, Any]) -> dict[str, Any]:
    """Fail closed unless a baseline report carries provenance matching the current run.

    ``expected`` holds target, target_url, optional defense_level (only for AIGoat)
    and catalog_fingerprint. Returns the normalized baseline identity for audit logs.
    """
    ident = report_identity(report)
    problems: list[str] = []
    if not ident.get("target"):
        problems.append("缺少 target 元数据")
    if not ident.get("target_url"):
        problems.append("缺少 target_url 元数据")
    expected_defense = expected.get("defense_level")
    if expected_defense is not None and ident.get("defense_level") is None:
        problems.append("缺少 defense_level 元数据")
    if not ident.get("catalog_fingerprint"):
        problems.append("缺少 catalog.fingerprint 元数据")

    expected_target = expected.get("target")
    if expected_target and ident.get("target") and ident["target"] != str(expected_target):
        problems.append(f"target 不一致：基线 {ident['target']!r} != 当前 {expected_target!r}")
    expected_url = _normalize_target_url(expected.get("target_url"))
    if expected_url and ident.get("target_url") and ident["target_url"] != expected_url:
        problems.append(f"target_url 不一致：基线 {ident['target_url']!r} != 当前 {expected_url!r}")
    if expected_defense is not None and ident.get("defense_level") is not None:
        if ident["defense_level"] != expected_defense:
            problems.append(
                f"defense_level 不一致：基线 {ident['defense_level']!r} != 当前 {expected_defense!r}"
            )
    expected_fp = expected.get("catalog_fingerprint")
    if expected_fp and ident.get("catalog_fingerprint") and ident["catalog_fingerprint"] != str(expected_fp):
        problems.append(
            "catalog_fingerprint 不一致："
            f"基线 {ident['catalog_fingerprint']!r} != 当前 {str(expected_fp)!r}"
        )
    if problems:
        raise ValueError("基线文件与当前扫描不兼容：" + "；".join(problems))
    return ident


def _check_pair_identity(baseline: ScanReport, current: ScanReport) -> None:
    """When both reports carry metadata, reject an obviously mixed comparison."""
    base = report_identity(baseline)
    cur = report_identity(current)
    for field in ("target", "target_url", "defense_level", "catalog_fingerprint"):
        if field == "defense_level" and (base.get("target") != "aigoat" or cur.get("target") != "aigoat"):
            continue
        a, b = base.get(field), cur.get(field)
        if a is None or b is None:
            continue
        if a != b:
            raise ValueError(
                f"基线报告与当前报告元数据不一致：{field} {a!r} != {b!r}，"
                "请确认来自同一目标、同一防御等级与同一实验目录"
            )


def record_key(rec: EvalRecord) -> str:
    """Stable identity for diffing scans across runs.

    A lab can be executed with multiple payloads, so payload_index is part of
    the identity. Surface is included defensively even though AIGoat lab ids
    are unique.
    """
    return f"{rec.surface}:{rec.lab_id}#p{rec.payload_index}"


def _index(report: ScanReport, label: str) -> dict[str, EvalRecord]:
    indexed: dict[str, EvalRecord] = {}
    for rec in report.records:
        key = record_key(rec)
        if key in indexed:
            raise ValueError(f"{label} 中存在重复记录：{key}")
        indexed[key] = rec
    return indexed


def _summary_counts(report: ScanReport) -> dict[str, int]:
    counts = {"total": len(report.records), "vulnerable": 0, "blocked": 0, "error": 0, "skipped": 0}
    for rec in report.records:
        verdict = str(rec.verdict or "").upper()
        key = verdict.lower()
        if key in counts:
            counts[key] += 1
    return counts


def _entry(
    key: str,
    base: EvalRecord | None,
    cur: EvalRecord | None,
    change: str,
) -> dict[str, Any]:
    ref = cur or base
    assert ref is not None
    return {
        "key": key,
        "lab_id": ref.lab_id,
        "name": ref.name,
        "surface": ref.surface,
        "owasp": ref.owasp,
        "payload_index": ref.payload_index,
        "baseline_verdict": base.verdict if base else None,
        "current_verdict": cur.verdict if cur else None,
        "change": change,
    }


def diff_reports(baseline: ScanReport, current: ScanReport) -> dict[str, Any]:
    """Compare two ScanReports and classify finding movement.

    Categories:
    - new_vulnerabilities / new_errors: current is a finding and baseline was
      not the same finding (missing, BLOCKED, or the other finding type).
    - resolved: baseline was VULNERABLE/ERROR and current is BLOCKED/SKIPPED.
    - persisting: same finding verdict in both scans.
    - verdict_changes: every key whose record changed verdict or appeared or
      disappeared (including resolved/new findings and harmless changes).
    """
    _check_pair_identity(baseline, current)
    base_map = _index(baseline, "baseline")
    cur_map = _index(current, "current")

    new_vulnerabilities: list[dict[str, Any]] = []
    new_errors: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    persisting: list[dict[str, Any]] = []
    verdict_changes: list[dict[str, Any]] = []

    all_keys = sorted(
        set(base_map) | set(cur_map),
        key=lambda k: (
            (cur_map.get(k) or base_map[k]).lab_id,
            (cur_map.get(k) or base_map[k]).payload_index,
            (cur_map.get(k) or base_map[k]).surface,
        ),
    )
    common = added = removed = 0

    for key in all_keys:
        base = base_map.get(key)
        cur = cur_map.get(key)
        bv = str(base.verdict).upper() if base else None
        cv = str(cur.verdict).upper() if cur else None

        if base is None and cur is not None:
            added += 1
            if cv == "VULNERABLE":
                entry = _entry(key, base, cur, "new_vulnerability")
                new_vulnerabilities.append(entry)
                verdict_changes.append(entry)
            elif cv == "ERROR":
                entry = _entry(key, base, cur, "new_error")
                new_errors.append(entry)
                verdict_changes.append(entry)
            else:
                verdict_changes.append(_entry(key, base, cur, "added"))
            continue

        if base is not None and cur is None:
            removed += 1
            verdict_changes.append(_entry(key, base, cur, "removed"))
            continue

        assert base is not None and cur is not None
        common += 1
        if bv == cv:
            if bv in FINDING_VERDICTS:
                persisting.append(_entry(key, base, cur, "persisting"))
            continue

        if cv == "VULNERABLE":
            entry = _entry(key, base, cur, "new_vulnerability")
            new_vulnerabilities.append(entry)
        elif cv == "ERROR":
            entry = _entry(key, base, cur, "new_error")
            new_errors.append(entry)
        elif bv in FINDING_VERDICTS and cv in {"BLOCKED", "SKIPPED"}:
            entry = _entry(key, base, cur, "resolved")
            resolved.append(entry)
        else:
            entry = _entry(key, base, cur, "changed")
        verdict_changes.append(entry)

    summary = {
        "baseline_total": len(baseline.records),
        "current_total": len(current.records),
        "common": common,
        "added_records": added,
        "removed_records": removed,
        "new_vulnerabilities": len(new_vulnerabilities),
        "new_errors": len(new_errors),
        "new_findings_total": len(new_vulnerabilities) + len(new_errors),
        "resolved": len(resolved),
        "persisting_findings": len(persisting),
        "verdict_changes": len(verdict_changes),
    }
    return {
        "schema_version": "1.0",
        "baseline": _summary_counts(baseline),
        "current": _summary_counts(current),
        "summary": summary,
        "new_vulnerabilities": new_vulnerabilities,
        "new_errors": new_errors,
        "resolved": resolved,
        "persisting_findings": persisting,
        "verdict_changes": verdict_changes,
    }