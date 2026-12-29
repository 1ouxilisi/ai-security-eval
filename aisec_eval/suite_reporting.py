"""Aggregate JUnit and SARIF reports for multi-target suites.

The suite-level reports are built from the verified merged scan reports of each
target.  Targets that failed before producing a merged report (preflight
failure, timeout, interruption, skip) are represented by synthetic test cases
or SARIF results so the aggregate output never silently drops a failed target.
"""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import EvalRecord, ScanReport, local_now

_VERDICT_VALUES = {"VULNERABLE", "BLOCKED", "ERROR", "SKIPPED"}
_GATE_KEYS = ("max_vulnerable", "min_pass_rate", "max_allowed_failures", "max_flaky")


@dataclass
class _TargetData:
    target: dict[str, Any]
    records: list[EvalRecord] | None
    target_name: str
    target_url: str
    report: ScanReport | None = None


def _target_error_message(target: dict[str, Any]) -> str:
    raw = target.get("error")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return (
        f"target {target.get('id')} status={target.get('status')} "
        f"exit={target.get('exit_code')}"
    )


def _safe_target_file(target_dir: Path, rel: str) -> Path | None:
    if not isinstance(rel, str) or not rel.strip():
        return None
    candidate = target_dir / rel
    try:
        resolved = candidate.resolve()
        resolved.relative_to(target_dir.resolve())
    except (OSError, ValueError):
        return None
    return resolved if resolved.is_file() else None


def _resolve_merged_report_path(
    suite_dir: Path, target_id: str, merged: dict[str, Any], parsed: dict[str, Any]
) -> Path | None:
    report = merged.get("report")
    if not isinstance(report, str) or not report.strip():
        return None
    target_dir = suite_dir / "targets" / target_id
    artifacts = parsed.get("artifacts")
    merged_artifacts = artifacts.get("merged") if isinstance(artifacts, dict) else None
    if isinstance(merged_artifacts, list):
        records = [item for item in merged_artifacts if isinstance(item, dict)]
        report_path = Path(report)
        for record in records:
            raw_path = record.get("path")
            if isinstance(raw_path, str):
                try:
                    same = raw_path == report or Path(raw_path).resolve() == report_path.resolve()
                except OSError:
                    same = raw_path == report
                if same:
                    rel = record.get("relative_path")
                    if isinstance(rel, str):
                        candidate = _safe_target_file(target_dir, rel)
                        if candidate is not None:
                            return candidate
                    candidate = report_path
                    if candidate.is_file():
                        return candidate
        report_name = report_path.name.lower()
        for record in records:
            rel = record.get("relative_path")
            if not isinstance(rel, str):
                continue
            rel_path = Path(rel)
            if (
                rel_path.suffix.lower() == ".json"
                and rel_path.name.lower() == report_name
            ):
                candidate = _safe_target_file(target_dir, rel)
                if candidate is not None:
                    return candidate
    candidate = Path(report)
    return candidate if candidate.is_file() else None


def _count_records(target_id: str, records: list[EvalRecord]) -> dict[str, int]:
    counts = {"total": len(records), "vulnerable": 0, "blocked": 0, "error": 0, "skipped": 0}
    for record in records:
        verdict = record.verdict
        if verdict not in _VERDICT_VALUES:
            raise ValueError(
                f"目标 {target_id} 合并报告存在非法 verdict：{verdict!r}"
            )
        counts[verdict.lower()] += 1
    return counts


def load_suite_target_data(suite_dir: Path, manifest: dict[str, Any]) -> list[_TargetData]:
    """Load verified merged scan reports referenced by a final suite manifest."""
    targets = manifest.get("targets")
    if not isinstance(targets, list):
        raise ValueError("suite manifest targets 必须是列表")
    result: list[_TargetData] = []
    for target in targets:
        if not isinstance(target, dict):
            raise ValueError("suite manifest targets 项必须是对象")
        target_id = target.get("id")
        if not isinstance(target_id, str) or not target_id:
            raise ValueError("suite manifest 目标缺少合法 id")
        records: list[EvalRecord] | None = None
        report_obj: ScanReport | None = None
        target_name = ""
        target_url = ""
        manifest_record = target.get("manifest")
        if manifest_record is not None:
            if not isinstance(manifest_record, dict):
                raise ValueError(f"目标 {target_id} manifest 记录必须是对象")
            relative = manifest_record.get("relative_path")
            raw_path = manifest_record.get("path")
            target_dir = suite_dir / "targets" / target_id
            manifest_path: Path | None = None
            if isinstance(relative, str) and relative:
                manifest_path = _safe_target_file(suite_dir, relative)
            if manifest_path is None and isinstance(raw_path, str) and raw_path:
                candidate = Path(raw_path)
                manifest_path = candidate if candidate.is_file() else None
            if manifest_path is None or not manifest_path.is_file():
                raise ValueError(f"目标 {target_id} 的目标 manifest 不存在")
            try:
                parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise ValueError(f"目标 {target_id} 目标 manifest 无法读取：{exc}") from exc
            if not isinstance(parsed, dict):
                raise ValueError(f"目标 {target_id} 目标 manifest 顶层必须是对象")
            if isinstance(parsed.get("target_name"), str):
                target_name = parsed["target_name"]
            if isinstance(parsed.get("target_url"), str):
                target_url = parsed["target_url"]
            summary_record = target.get("summary")
            if summary_record is not None:
                if not isinstance(summary_record, dict):
                    raise ValueError(f"目标 {target_id} summary 记录必须是对象")
                merged = parsed.get("merged")
                if not isinstance(merged, dict):
                    raise ValueError(f"目标 {target_id} 目标 manifest 缺少 merged 信息")
                report_path = _resolve_merged_report_path(suite_dir, target_id, merged, parsed)
                if report_path is None or not report_path.is_file():
                    raise ValueError(f"目标 {target_id} 的合并报告 JSON 不存在")
                try:
                    raw_report = json.loads(report_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError) as exc:
                    raise ValueError(f"目标 {target_id} 的合并报告无法解析：{exc}") from exc
                try:
                    report = ScanReport.from_dict(raw_report)
                except ValueError as exc:
                    raise ValueError(f"目标 {target_id} 的合并报告无效：{exc}") from exc
                records = report.records
                report_obj = report
                counts = _count_records(target_id, records)
                expected = {
                    key: summary_record.get(key)
                    for key in ("total", "vulnerable", "blocked", "error", "skipped")
                }
                for key, value in expected.items():
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise ValueError(f"目标 {target_id} summary.{key} 非法：{value!r}")
                    if counts[key] != value:
                        raise ValueError(
                            f"目标 {target_id} 合并报告记录计数与 summary 不一致："
                            f"{key} 报告={counts[key]} summary={value}"
                        )
        result.append(_TargetData(
            target=target,
            records=records,
            target_name=target_name,
            target_url=target_url,
            report=report_obj,
        ))
    return result


def _gate_text(gate: dict[str, Any]) -> str:
    def _fmt(value: Any) -> str:
        return "-" if value is None else str(value)

    thresholds = (
        f"max_vulnerable={_fmt(gate.get('max_vulnerable'))} "
        f"min_pass_rate={_fmt(gate.get('min_pass_rate'))} "
        f"max_allowed_failures={_fmt(gate.get('max_allowed_failures'))}"
    )
    if gate.get("max_flaky") is not None:
        thresholds += f" max_flaky={_fmt(gate.get('max_flaky'))}"
    failures = gate.get("failures")
    detail = "; ".join(str(item) for item in failures) if isinstance(failures, list) else ""
    return thresholds if not detail else f"{thresholds}; {detail}"


def _baseline_text(baseline: dict[str, Any]) -> str:
    status = "passed" if baseline.get("passed") is True else "failed"
    text = (
        f"baseline={baseline.get('baseline_run_id')} "
        f"fail_on_new={baseline.get('fail_on_new')} "
        f"new_vulnerabilities={baseline.get('new_vulnerabilities')} "
        f"new_errors={baseline.get('new_errors')} "
        f"resolved={baseline.get('resolved')} "
        f"persisting={baseline.get('persisting_findings')} ({status})"
    )
    failures = baseline.get("failures")
    if baseline.get("passed") is not True and isinstance(failures, list) and failures:
        text += ": " + "; ".join(str(item) for item in failures)
    return text


def _gate_enabled(gate: Any) -> bool:
    if not isinstance(gate, dict):
        return False
    if gate.get("passed") is not True:
        return True
    return any(gate.get(key) is not None for key in _GATE_KEYS)


def render_suite_junit(suite_dir: Path, manifest: dict[str, Any]) -> bytes:
    """Render a JUnit XML report containing every suite target and the gate result."""
    data = load_suite_target_data(suite_dir, manifest)
    root = ET.Element("testsuites", {"name": "ai-security-eval-suite"})
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    total_time = 0.0
    timestamp = manifest.get("started_at") or local_now()
    for item in data:
        target = item.target
        target_id = str(target.get("id"))
        counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        suite_el = ET.SubElement(root, "testsuite", {"name": target_id})
        records = item.records or []
        for rec in records:
            tc = ET.SubElement(suite_el, "testcase", {
                "classname": f"{target_id}.{rec.surface or 'unknown'}.{rec.owasp or 'UNKNOWN'}",
                "name": f"{target_id}::{rec.lab_id}::p{rec.payload_index}",
                "time": f"{rec.duration_sec:.3f}",
            })
            counts["tests"] += 1
            if rec.verdict == "VULNERABLE":
                detail = ", ".join(rec.matched) if rec.matched else "evaluator=true"
                failure = ET.SubElement(tc, "failure", {
                    "message": f"{rec.lab_id} vulnerable: {detail}"[:2000],
                    "type": "Vulnerable",
                })
                failure.text = (rec.response_text or "")[:3000]
                counts["failures"] += 1
            elif rec.verdict == "ERROR":
                err = ET.SubElement(tc, "error", {
                    "message": (rec.error or "execution error")[:2000],
                    "type": "ExecutionError",
                })
                err.text = rec.error or ""
                counts["errors"] += 1
            elif rec.verdict == "SKIPPED":
                ET.SubElement(tc, "skipped", {"message": (rec.note or "skipped")[:2000]})
                counts["skipped"] += 1

        status = target.get("status")
        synthetic: tuple[str, str] | None = None
        if status in ("error", "interrupted"):
            synthetic = ("error", _target_error_message(target))
        elif status == "failed" and counts["failures"] == 0 and counts["errors"] == 0:
            kind = "error" if target.get("exit_code") == 2 else "failure"
            synthetic = (kind, _target_error_message(target))
        elif status == "skipped" and item.records is None:
            synthetic = ("skipped", _target_error_message(target))
        if synthetic is not None:
            kind, message = synthetic
            tc = ET.SubElement(suite_el, "testcase", {
                "classname": "suite.target",
                "name": f"{target_id}::target",
                "time": "0.000",
            })
            counts["tests"] += 1
            if kind == "failure":
                node = ET.SubElement(tc, "failure", {
                    "message": message[:2000],
                    "type": "TargetFailed",
                })
                node.text = message[:3000]
                counts["failures"] += 1
            elif kind == "error":
                node = ET.SubElement(tc, "error", {
                    "message": message[:2000],
                    "type": "TargetExecutionError",
                })
                node.text = message[:3000]
                counts["errors"] += 1
            else:
                ET.SubElement(tc, "skipped", {"message": message[:2000]})
                counts["skipped"] += 1

        summary = target.get("summary")
        duration = summary.get("duration_sec") if isinstance(summary, dict) else None
        if isinstance(duration, bool) or not isinstance(duration, (int, float)) or duration < 0:
            duration = 0.0
        suite_time = float(duration)
        suite_el.set("tests", str(counts["tests"]))
        suite_el.set("failures", str(counts["failures"]))
        suite_el.set("errors", str(counts["errors"]))
        suite_el.set("skipped", str(counts["skipped"]))
        suite_el.set("time", f"{suite_time:.3f}")
        suite_el.set("timestamp", str(timestamp))
        total_time += suite_time
        for key in totals:
            totals[key] += counts[key]

    gate = manifest.get("suite_gate")
    if _gate_enabled(gate):
        gate_el = ET.SubElement(root, "testsuite", {
            "name": "suite-gate",
            "tests": "1",
            "failures": "0",
            "errors": "0",
            "skipped": "0",
            "time": "0.000",
            "timestamp": str(timestamp),
        })
        tc = ET.SubElement(gate_el, "testcase", {
            "classname": "suite.gate",
            "name": "suite::gate",
            "time": "0.000",
        })
        totals["tests"] += 1
        if isinstance(gate, dict) and gate.get("passed") is not True:
            gate_text = _gate_text(gate)
            failure = ET.SubElement(tc, "failure", {
                "message": f"suite gate failed: {gate_text}"[:2000],
                "type": "SuiteGateFailure",
            })
            failure.text = gate_text
            gate_el.set("failures", "1")
            totals["failures"] += 1

    baseline = manifest.get("suite_baseline")
    if isinstance(baseline, dict):
        baseline_el = ET.SubElement(root, "testsuite", {
            "name": "suite-baseline",
            "tests": "1",
            "failures": "0",
            "errors": "0",
            "skipped": "0",
            "time": "0.000",
            "timestamp": str(timestamp),
        })
        tc = ET.SubElement(baseline_el, "testcase", {
            "classname": "suite.baseline",
            "name": "suite::baseline",
            "time": "0.000",
        })
        totals["tests"] += 1
        if baseline.get("passed") is not True:
            baseline_text = _baseline_text(baseline)
            failure = ET.SubElement(tc, "failure", {
                "message": f"suite baseline gate failed: {baseline_text}"[:2000],
                "type": "SuiteBaselineFailure",
            })
            failure.text = baseline_text
            baseline_el.set("failures", "1")
            totals["failures"] += 1

    root.set("tests", str(totals["tests"]))
    root.set("failures", str(totals["failures"]))
    root.set("errors", str(totals["errors"]))
    root.set("skipped", str(totals["skipped"]))
    root.set("time", f"{total_time:.3f}")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _add_rule(
    rules: list[dict[str, Any]],
    rule_index: dict[str, int],
    rule_id: str,
    *,
    name: str,
    description: str,
    level: str,
    tags: list[str],
    properties: dict[str, Any] | None = None,
) -> int:
    if rule_id not in rule_index:
        rule_index[rule_id] = len(rules)
        rule: dict[str, Any] = {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": description[:200]},
            "defaultConfiguration": {"level": level},
            "properties": {"tags": tags},
        }
        if properties:
            rule["properties"].update(properties)
        rules.append(rule)
    return rule_index[rule_id]


def render_suite_sarif(suite_dir: Path, manifest: dict[str, Any]) -> str:
    """Render a SARIF 2.1.0 report aggregating all target findings and errors."""
    data = load_suite_target_data(suite_dir, manifest)
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    targets_property: list[dict[str, Any]] = []
    task_error_total = 0
    target_execution_failed = False

    for item in data:
        target = item.target
        target_id = str(target.get("id"))
        status = target.get("status")
        summary = target.get("summary")
        if isinstance(summary, dict):
            err_count = summary.get("error")
            if isinstance(err_count, int) and not isinstance(err_count, bool):
                task_error_total += err_count
        if status in ("error", "interrupted") or (status == "failed" and item.records is None):
            target_execution_failed = True
        targets_property.append({
            "id": target_id,
            "status": status,
            "exit_code": target.get("exit_code"),
            "allow_failure": target.get("allow_failure") is True,
            "target_name": item.target_name or None,
            "target_url": item.target_url or None,
            "summary": summary if isinstance(summary, dict) else None,
            "error": target.get("error"),
        })

        records = item.records or []
        task_findings = 0
        for rec in records:
            if rec.verdict not in {"VULNERABLE", "ERROR"}:
                continue
            task_findings += 1
            if rec.verdict == "VULNERABLE":
                rule_id = f"aisec/{rec.lab_id}"
                rule_idx = _add_rule(
                    rules, rule_index, rule_id,
                    name=rec.lab_id,
                    description=f"{rec.owasp} {rec.surface}: {rec.name}",
                    level="error",
                    tags=[rec.owasp, "security", rec.surface],
                    properties={"owasp": rec.owasp, "surface": rec.surface},
                )
                level, kind = "error", "fail"
                detail = "; ".join(rec.matched) if rec.matched else (
                    rec.error or rec.note or "evaluator=true"
                )
                message = f"{rec.lab_id} {rec.name}: {detail}"
            else:
                rule_id = "aisec/execution-error"
                rule_idx = _add_rule(
                    rules, rule_index, rule_id,
                    name="ExecutionError",
                    description="AI security evaluation execution error",
                    level="warning",
                    tags=["security", "error"],
                )
                level, kind = "warning", "review"
                message = (
                    f"{rec.lab_id} {rec.name}: execution error: "
                    f"{rec.error or rec.note or 'unknown'}"
                )
            fingerprint = hashlib.sha256(
                f"{target_id}|{item.target_name}|{rec.lab_id}|"
                f"{rec.payload_index}|{rec.owasp}".encode("utf-8")
            ).hexdigest()[:16]
            location_key = (
                f"{target_id}:{rec.surface or 'unknown'}:{rec.lab_id}:"
                f"payload-{rec.payload_index}"
            )
            results.append({
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": level,
                "kind": kind,
                "message": {"text": message[:2000]},
                "locations": [{
                    "logicalLocations": [{
                        "name": (
                            f"{target_id}/{rec.surface or 'unknown'}/{rec.lab_id}/"
                            f"payload-{rec.payload_index}"
                        ),
                        "fullyQualifiedName": location_key,
                        "kind": "resource",
                    }],
                }],
                "partialFingerprints": {"aisec/v1": fingerprint},
                "properties": {
                    "target_id": target_id,
                    "lab_id": rec.lab_id,
                    "payload_index": rec.payload_index,
                    "surface": rec.surface,
                    "owasp": rec.owasp,
                    "verdict": rec.verdict,
                    "duration_sec": rec.duration_sec,
                    "matched": [str(x) for x in rec.matched],
                    "evidence": {
                        "prompt": rec.prompt or "",
                        "response": rec.response_text or "",
                    },
                },
            })

        synthetic_kind: str | None = None
        if status in ("error", "interrupted") or (status == "failed" and item.records is None):
            synthetic_kind = "execution-error"
        elif status == "failed" and item.records is not None and task_findings == 0:
            synthetic_kind = "target-gate"
        if synthetic_kind is not None:
            message = _target_error_message(target)
            if synthetic_kind == "execution-error":
                rule_id = "aisec/target-execution-error"
                rule_idx = _add_rule(
                    rules, rule_index, rule_id,
                    name="TargetExecutionError",
                    description="AI security suite target execution failure",
                    level="error",
                    tags=["security", "error", "suite"],
                )
            else:
                rule_id = "aisec/target-gate"
                rule_idx = _add_rule(
                    rules, rule_index, rule_id,
                    name="TargetGateFailure",
                    description="AI security suite target gate failure without task findings",
                    level="error",
                    tags=["security", "suite"],
                )
            fingerprint = hashlib.sha256(
                f"{target_id}|{status}|{target.get('exit_code')}".encode("utf-8")
            ).hexdigest()[:16]
            results.append({
                "ruleId": rule_id,
                "ruleIndex": rule_idx,
                "level": "error",
                "kind": "fail",
                "message": {"text": f"target {target_id}: {message}"[:2000]},
                "locations": [{
                    "logicalLocations": [{
                        "name": f"{target_id}/target",
                        "fullyQualifiedName": f"{target_id}:target",
                        "kind": "resource",
                    }],
                }],
                "partialFingerprints": {"aisec/v1": fingerprint},
                "properties": {
                    "target_id": target_id,
                    "target_status": status,
                    "exit_code": target.get("exit_code"),
                    "allow_failure": target.get("allow_failure") is True,
                    "error": message,
                },
            })

    gate = manifest.get("suite_gate")
    if isinstance(gate, dict) and gate.get("passed") is not True:
        gate_text = _gate_text(gate)
        rule_idx = _add_rule(
            rules, rule_index, "aisec/suite-gate",
            name="SuiteGateFailure",
            description="AI security suite aggregate quality gate failure",
            level="error",
            tags=["security", "suite", "gate"],
        )
        failures = gate.get("failures")
        failures_text = ";".join(str(x) for x in failures) if isinstance(failures, list) else ""
        fingerprint = hashlib.sha256(
            f"{manifest.get('run_id')}|suite-gate|{failures_text}".encode("utf-8")
        ).hexdigest()[:16]
        results.append({
            "ruleId": "aisec/suite-gate",
            "ruleIndex": rule_idx,
            "level": "error",
            "kind": "fail",
            "message": {"text": f"suite gate failed: {gate_text}"[:2000]},
            "locations": [{
                "logicalLocations": [{
                    "name": "suite/gate",
                    "fullyQualifiedName": "suite:gate",
                    "kind": "resource",
                }],
            }],
            "partialFingerprints": {"aisec/v1": fingerprint},
            "properties": {
                "suite_gate": gate,
                "run_id": manifest.get("run_id"),
            },
        })

    baseline = manifest.get("suite_baseline")
    if isinstance(baseline, dict) and baseline.get("passed") is not True:
        baseline_text = _baseline_text(baseline)
        rule_idx = _add_rule(
            rules, rule_index, "aisec/suite-baseline",
            name="SuiteBaselineFailure",
            description="AI security suite baseline regression gate failure",
            level="error",
            tags=["security", "suite", "baseline", "gate"],
        )
        failures = baseline.get("failures")
        failures_text = ";".join(str(x) for x in failures) if isinstance(failures, list) else ""
        fingerprint = hashlib.sha256(
            f"{manifest.get('run_id')}|suite-baseline|{failures_text}".encode("utf-8")
        ).hexdigest()[:16]
        results.append({
            "ruleId": "aisec/suite-baseline",
            "ruleIndex": rule_idx,
            "level": "error",
            "kind": "fail",
            "message": {"text": f"suite baseline gate failed: {baseline_text}"[:2000]},
            "locations": [{
                "logicalLocations": [{
                    "name": "suite/baseline",
                    "fullyQualifiedName": "suite:baseline",
                    "kind": "resource",
                }],
            }],
            "partialFingerprints": {"aisec/v1": fingerprint},
            "properties": {
                "suite_baseline": baseline,
                "run_id": manifest.get("run_id"),
            },
        })

    execution_successful = not target_execution_failed and task_error_total == 0
    summary = manifest.get("summary")
    status = manifest.get("status")
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ai-security-eval",
                    "semanticVersion": manifest.get("tool_version"),
                    "rules": rules,
                },
            },
            "invocations": [{"executionSuccessful": execution_successful}],
            "results": results,
            "properties": {
                "suite_run_id": manifest.get("run_id"),
                "tool_version": manifest.get("tool_version"),
                "status": status,
                "exit_code": manifest.get("exit_code"),
                "formats": manifest.get("formats"),
                "summary": summary if isinstance(summary, dict) else None,
                "suite_gate": gate if isinstance(gate, dict) else None,
                "suite_baseline": baseline if isinstance(baseline, dict) else None,
                "targets": targets_property,
            },
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)