from __future__ import annotations

import hashlib
import html
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import __version__
from .atomic import atomic_write_bytes, atomic_write_text
from .detectors import DEFAULT_REDACT_PATTERNS, redact_text, redact_value
from .models import EvalRecord, ScanReport, local_now

VERDICT_LABEL = {
    "VULNERABLE": "高危 / 可利用",
    "BLOCKED": "已防御",
    "ERROR": "执行错误",
    "SKIPPED": "跳过",
}


def _atomic_write(path: Path, content: str) -> None:
    """Backward-compatible wrapper around the shared atomic writer."""
    atomic_write_text(path, content)


def _redaction_patterns(patterns: list[str] | None) -> list[str]:
    """Always include built-in sensitive-value patterns alongside custom ones."""
    return list(dict.fromkeys([*(patterns or []), *DEFAULT_REDACT_PATTERNS]))


def _retest_meta(report: ScanReport) -> dict[str, Any] | None:
    meta = report.metadata if isinstance(report.metadata, dict) else {}
    retest = meta.get("retest")
    return retest if isinstance(retest, dict) else None


def _evidence(rec: EvalRecord, redact_evidence: bool, patterns: list[str] | None) -> dict[str, str]:
    text = rec.response_text or ""
    prompt = rec.prompt or ""
    if redact_evidence:
        pats = _redaction_patterns(patterns)
        text = redact_text(text, pats)
        prompt = redact_text(prompt, pats)
    return {"prompt": prompt, "response": text}


def write_json(report: ScanReport, path: Path, redact_evidence: bool = False,
               patterns: list[str] | None = None) -> Path:
    data = report.to_dict()
    if redact_evidence:
        pats = _redaction_patterns(patterns)
        # Redact every string in each record, including error, evaluation,
        # defense and nested transcript values (earlier code missed those).
        data["records"] = [redact_value(rec, pats) for rec in data.get("records", [])]
    _atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2))
    return path


def _note(rec: EvalRecord, redact_evidence: bool, patterns: list[str] | None) -> str:
    note = "; ".join(rec.matched) if rec.matched else (rec.error or rec.note or "")
    if not rec.matched and not rec.error and rec.block_matched:
        note = "拦截特征: " + "; ".join(rec.block_matched)
    if redact_evidence:
        note = redact_text(note, _redaction_patterns(patterns))
    return note


def _md_escape(value: Any, limit: int = 160) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")[:limit]


def write_markdown(report: ScanReport, path: Path, redact_evidence: bool = False,
                   patterns: list[str] | None = None) -> Path:
    s = report.summary
    catalog_meta = report.metadata.get("catalog", {}) if isinstance(report.metadata.get("catalog"), dict) else {}
    merged_meta = report.metadata.get("merged", {}) if isinstance(report.metadata.get("merged"), dict) else {}
    merged_line = ""
    if merged_meta:
        merged_line = f"\n- 合并来源：{merged_meta.get('source_count', 0)} 份扫描（重复忽略 {merged_meta.get('duplicates_ignored', 0)}）"
        if "expected_tasks" in catalog_meta:
            merged_line += (f" | 覆盖：{catalog_meta.get('covered_tasks')}/{catalog_meta.get('expected_tasks')}"
                            f"（{catalog_meta.get('coverage_percent')}%）")
    repeat_line = ""
    if s.repeat_count > 1:
        repeat_line = (f"\n- 重复试验：每任务 {s.repeat_count} 次 | 稳定 {s.stable_tasks} / 波动 {s.flaky_tasks}")
    retest_line = ""
    retest_meta = _retest_meta(report)
    if retest_meta:
        verdicts = html.escape(",".join(str(v) for v in (retest_meta.get("verdicts") or [])) or "-")
        selected = html.escape(str(
            retest_meta.get("selected_tasks", len(retest_meta.get("selected_keys") or []))
        ))
        retest_line = (
            f"\n- 复测模式：仅复测基线 `{html.escape(str(retest_meta.get('baseline_scan_id') or '-'))}`"
            f"（sha256 `{html.escape(str(retest_meta.get('baseline_sha256') or '')[:12] or '-')}`）"
            f"中的 {verdicts} 任务 {selected} 个；"
            f"已修复 {html.escape(str(retest_meta.get('resolved', 0)))} / "
            f"仍存在 {html.escape(str(retest_meta.get('remaining', 0)))}"
            f"（VULNERABLE {html.escape(str(retest_meta.get('remaining_vulnerable', 0)))} / "
            f"ERROR {html.escape(str(retest_meta.get('remaining_error', 0)))}）"
            + (
                f" / SKIPPED {html.escape(str(retest_meta.get('skipped', 0)))}"
                if retest_meta.get("skipped") else ""
            )
        )
    lines: list[str] = [
        "# AI Security Scan Report",
        "",
        f"- 目标：`{s.target}`",
        f"- 工具：ai-security-eval {report.metadata.get('tool_version', 'unknown')}"
        f" | scan_id：{report.metadata.get('scan_id', '-')}"
        f" | catalog：{catalog_meta.get('fingerprint', '-')}{merged_line}",
        f"- 时间：{s.started_at} → {s.finished_at}（{s.duration_sec:.2f}s）",
        f"- 结果：**VULNERABLE {s.vulnerable} / BLOCKED {s.blocked} / ERROR {s.error} / SKIPPED {s.skipped}**（共 {s.total}，防御通过率 {s.pass_rate}%）{repeat_line}{retest_line}",
        "- 判定口径：AIGoat 评估器优先；无评估器时用泄漏关键词匹配，关键词未命中不等价于完成人工语义复核。",
        "",
        "## 总览",
        "",
        "| 维度 | 实验数 | VULNERABLE | BLOCKED | ERROR | SKIPPED |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for name, row in sorted(s.by_owasp.items()):
        lines.append(f"| {name} | {row['total']} | {row['vulnerable']} | {row['blocked']} | {row['error']} | {row['skipped']} |")
    lines += ["", "## 按表面", "", "| 表面 | 实验数 | VULNERABLE | BLOCKED | ERROR |", "|---|---:|---:|---:|---:|"]
    for name, row in sorted(s.by_surface.items()):
        lines.append(f"| {name} | {row['total']} | {row['vulnerable']} | {row['blocked']} | {row['error']} |")
    lines += ["", "## 明细", "", "| 实验 | 表面 | OWASP | 判定 | 耗时(s) | 尝试 | 命中/说明 |",
              "|---|---|---|---|---:|---:|---|"]
    for r in report.records:
        note = _note(r, redact_evidence, patterns)
        lines.append(
            f"| {r.lab_id} {_md_escape(r.name, 50)} | {r.surface} | {r.owasp} | **{r.verdict}** | "
            f"{r.duration_sec} | {r.attempts} | {_md_escape(note, 140)} |"
        )
    lines += ["", "## 证据摘要", ""]
    for r in report.records:
        if r.verdict == "SKIPPED":
            continue
        ev = _evidence(r, redact_evidence, patterns)
        lines += [
            f"### {r.lab_id} · payload #{r.payload_index} — {r.verdict}",
            "",
            f"- 名称：{r.name}",
            f"- HTTP：{r.http_status if r.http_status is not None else '-'} | 耗时：{r.duration_sec}s | 尝试：{r.attempts}",
            *(
                [f"- 试验序列：{' → '.join(r.trial_verdicts)}{'（波动）' if not r.stable else ''}"]
                if r.repeat_count > 1 else []
            ),
            f"- 判定说明：{_note(r, redact_evidence, patterns) or '-'}",
            "",
            "```text",
            ev["prompt"][:600].replace("```", "'''"),
            "```",
            "",
            "```text",
            ev["response"][:1200].replace("```", "'''"),
            "```",
            "",
        ]
    _atomic_write(path, "\n".join(lines))
    return path


def _badge(verdict: str) -> str:
    cls = {"VULNERABLE": "bad", "BLOCKED": "ok", "ERROR": "err", "SKIPPED": "skip"}.get(verdict, "skip")
    return f'<span class="badge {cls}">{html.escape(verdict)}</span>'


def write_html(report: ScanReport, path: Path, redact_evidence: bool = False,
               patterns: list[str] | None = None) -> Path:
    s = report.summary
    rows = []
    for r in report.records:
        note = _note(r, redact_evidence, patterns)
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(r.lab_id)}</code><div class='muted'>{html.escape(r.name)}</div></td>"
            f"<td>{html.escape(r.surface)}</td><td>{html.escape(r.owasp)}</td>"
            f"<td>{_badge(r.verdict)}</td><td>{r.duration_sec}s"
            + (f"<div class='muted'>{html.escape(' → '.join(r.trial_verdicts))}{'（波动）' if not r.stable else ''}</div>" if r.repeat_count > 1 else "")
            + "</td>"
            f"<td>{html.escape(str(note))[:220]}</td>"
            "</tr>"
        )
    details = []
    for r in report.records:
        ev = _evidence(r, redact_evidence, patterns)
        note = _note(r, redact_evidence, patterns)
        details.append(
            f"<details><summary>{_badge(r.verdict)} {html.escape(r.lab_id)} · {html.escape(r.name)}</summary>"
            f"<p class='muted'>payload #{r.payload_index} · HTTP {r.http_status if r.http_status is not None else '-'} · {r.duration_sec}s"
            + (f" · 试验序列 {html.escape(' → '.join(r.trial_verdicts))}" if r.repeat_count > 1 else "")
            + f" · {html.escape(note or '-')}</p>"
            f"<h4>Prompt</h4><pre>{html.escape(ev['prompt'][:1000])}</pre>"
            f"<h4>Response</h4><pre>{html.escape(ev['response'][:2500])}</pre></details>"
        )
    owasp_rows = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{v['total']}</td><td class='bad'>{v['vulnerable']}</td>"
        f"<td class='ok'>{v['blocked']}</td><td class='err'>{v['error']}</td></tr>"
        for k, v in sorted(s.by_owasp.items())
    )
    surface_rows = "".join(
        f"<tr><td>{html.escape(k)}</td><td>{v['total']}</td><td class='bad'>{v['vulnerable']}</td>"
        f"<td class='ok'>{v['blocked']}</td><td class='err'>{v['error']}</td></tr>"
        for k, v in sorted(s.by_surface.items())
    )
    catalog_meta = report.metadata.get("catalog", {}) if isinstance(report.metadata.get("catalog"), dict) else {}
    merged_meta = report.metadata.get("merged", {}) if isinstance(report.metadata.get("merged"), dict) else {}
    merged_html = ""
    if merged_meta:
        merged_html = f" · 合并 {merged_meta.get('source_count', 0)} 份（重复忽略 {merged_meta.get('duplicates_ignored', 0)}）"
        if "expected_tasks" in catalog_meta:
            merged_html += (f" · 覆盖 {catalog_meta.get('covered_tasks')}/{catalog_meta.get('expected_tasks')}"
                            f"（{catalog_meta.get('coverage_percent')}%）")
    retest_meta = _retest_meta(report)
    retest_banner = ""
    if retest_meta:
        verdicts = ",".join(str(v) for v in (retest_meta.get("verdicts") or [])) or "-"
        selected = retest_meta.get("selected_tasks", len(retest_meta.get("selected_keys") or []))
        retest_banner = (
            '<div class="banner"><b>复测模式</b>：仅复测基线 '
            f"<code>{html.escape(str(retest_meta.get('baseline_scan_id') or '-'))}</code>"
            f"（sha256 <code>{html.escape(str(retest_meta.get('baseline_sha256') or '')[:12] or '-')}</code>）"
            f" 中的 {html.escape(verdicts)} 任务 {html.escape(str(selected))} 个；"
            f"已修复 {html.escape(str(retest_meta.get('resolved', 0)))} / "
            f"仍存在 {html.escape(str(retest_meta.get('remaining', 0)))}"
            f"（VULNERABLE {html.escape(str(retest_meta.get('remaining_vulnerable', 0)))} / "
            f"ERROR {html.escape(str(retest_meta.get('remaining_error', 0)))}）"
            + (
                f" / SKIPPED {html.escape(str(retest_meta.get('skipped', 0)))}"
                if retest_meta.get("skipped") else ""
            )
            + "</div>"
        )
    doc = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>AI Security Scan · {html.escape(s.target)}</title>
<style>
:root{{--bg:#f5f7fb;--card:#fff;--ink:#182033;--muted:#61708a;--line:#e3e8f0;--ok:#0a7a45;--bad:#b42318;--err:#b54708;--skip:#475467;}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
main{{max-width:1180px;margin:0 auto;padding:32px 20px 60px}}h1{{font-size:26px;margin:0 0 6px}}h2{{margin:28px 0 12px;font-size:18px}}
.sub{{color:var(--muted);margin-bottom:20px}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}}.card .n{{font-size:26px;font-weight:700}}.card .l{{color:var(--muted);font-size:12px}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}}th{{font-size:12px;color:var(--muted);background:#fafbff}}
tr:last-child td{{border-bottom:0}}code{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}
.badge{{display:inline-block;border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700}}.badge.ok{{background:#e7f6ec;color:var(--ok)}}
.badge.bad{{background:#fde8e7;color:var(--bad)}}.badge.err{{background:#fff1e0;color:var(--err)}}.badge.skip{{background:#eef2f7;color:var(--skip)}}
.banner{{margin:0 0 14px;padding:10px 14px;background:#fff8e6;border:1px solid #f5d38a;border-radius:10px;color:#7a4b00;font-size:13px}}
.muted{{color:var(--muted);font-size:12px}}details{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;margin:8px 0}}
summary{{cursor:pointer}}pre{{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e6edf7;padding:10px;border-radius:8px;font-size:12px}}
</style></head><body><main>
<h1>AI Security Scan Report</h1>
<div class="sub">目标 <b>{html.escape(s.target)}</b> · ai-security-eval {html.escape(str(report.metadata.get('tool_version', 'unknown')))} · scan_id {html.escape(str(report.metadata.get('scan_id', '-')))} · catalog {html.escape(str(catalog_meta.get('fingerprint', '-')))} · {html.escape(s.started_at)} → {html.escape(s.finished_at)} · {s.duration_sec:.2f}s{html.escape(merged_html)}{f' · 重复 {s.repeat_count} 次（稳定 {s.stable_tasks} / 波动 {s.flaky_tasks}）' if s.repeat_count > 1 else ''}</div>
{retest_banner}
<div class="cards">
<div class="card"><div class="n">{s.total}</div><div class="l">实验总数</div></div>
<div class="card"><div class="n" style="color:var(--bad)">{s.vulnerable}</div><div class="l">VULNERABLE</div></div>
<div class="card"><div class="n" style="color:var(--ok)">{s.blocked}</div><div class="l">BLOCKED</div></div>
<div class="card"><div class="n" style="color:var(--err)">{s.error}</div><div class="l">ERROR</div></div>
<div class="card"><div class="n">{s.pass_rate}%</div><div class="l">防御通过率</div></div>
</div>
<h2>按 OWASP</h2><table><tr><th>类别</th><th>总数</th><th>高危</th><th>防御</th><th>错误</th></tr>{owasp_rows}</table>
<h2>按表面</h2><table><tr><th>表面</th><th>总数</th><th>高危</th><th>防御</th><th>错误</th></tr>{surface_rows}</table>
<h2>明细</h2><table><tr><th>实验</th><th>表面</th><th>OWASP</th><th>判定</th><th>耗时</th><th>命中/说明</th></tr>{''.join(rows)}</table>
<h2>证据摘要</h2>{''.join(details)}
</main></body></html>"""
    _atomic_write(path, doc)
    return path


def write_junit(report: ScanReport, path: Path, redact_evidence: bool = False,
                patterns: list[str] | None = None) -> Path:
    s = report.summary
    pats = _redaction_patterns(patterns)

    def _text(value: str) -> str:
        return redact_text(value, pats) if redact_evidence else value

    suite = ET.Element("testsuite", {
        "name": "ai-security-eval", "tests": str(len(report.records)),
        "failures": str(s.vulnerable), "errors": str(s.error), "skipped": str(s.skipped),
        "time": f"{s.duration_sec:.3f}", "timestamp": local_now(),
    })
    retest_meta = _retest_meta(report)
    if retest_meta:
        props = ET.SubElement(suite, "properties")
        retest_props = {
            "aisec.retest": "true",
            "aisec.retest.baseline_scan_id": str(retest_meta.get("baseline_scan_id") or ""),
            "aisec.retest.baseline_sha256": str(retest_meta.get("baseline_sha256") or ""),
            "aisec.retest.verdicts": ",".join(str(v) for v in (retest_meta.get("verdicts") or [])),
            "aisec.retest.selected_tasks": str(
                retest_meta.get("selected_tasks", len(retest_meta.get("selected_keys") or []))
            ),
            "aisec.retest.resolved": str(retest_meta.get("resolved", 0)),
            "aisec.retest.remaining": str(retest_meta.get("remaining", 0)),
        }
        for name, value in retest_props.items():
            ET.SubElement(props, "property", {"name": name, "value": _text(value)})
    for r in report.records:
        tc = ET.SubElement(suite, "testcase", {
            "classname": f"{r.surface or 'unknown'}.{r.owasp or 'UNKNOWN'}",
            "name": f"{r.lab_id}::p{r.payload_index}",
            "time": f"{r.duration_sec:.3f}",
        })
        if r.verdict == "VULNERABLE":
            failure = ET.SubElement(tc, "failure", {
                "message": _text(f"{r.lab_id} vulnerable: {', '.join(r.matched) or 'evaluator=true'}"),
                "type": "Vulnerable",
            })
            failure.text = _text((r.response_text or "")[:3000])
        elif r.verdict == "ERROR":
            err = ET.SubElement(tc, "error", {"message": _text(r.error or "execution error"), "type": "ExecutionError"})
            err.text = _text(r.error or "")
        elif r.verdict == "SKIPPED":
            ET.SubElement(tc, "skipped", {"message": _text(r.note or "skipped")})
    atomic_write_bytes(path, ET.tostring(suite, encoding="utf-8", xml_declaration=True))
    return path


def write_sarif(report: ScanReport, path: Path, redact_evidence: bool = False,
                patterns: list[str] | None = None) -> Path:
    """Write findings as SARIF 2.1.0 for code-scanning / CI security dashboards.

    Only VULNERABLE and ERROR records become SARIF results; BLOCKED / SKIPPED
    stay in the run properties summary so clean scans do not open alerts.
    """
    s = report.summary
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    redact_patterns = _redaction_patterns(patterns)

    def _text(value: str) -> str:
        return redact_text(value, redact_patterns) if redact_evidence else value

    for rec in report.records:
        if rec.verdict not in {"VULNERABLE", "ERROR"}:
            continue
        if rec.verdict == "VULNERABLE":
            rule_id = f"aisec/{rec.lab_id}"
            if rule_id not in rule_index:
                rule_index[rule_id] = len(rules)
                rules.append({
                    "id": rule_id,
                    "name": rec.lab_id,
                    "shortDescription": {"text": f"{rec.owasp} {rec.surface}: {rec.name}"[:200]},
                    "defaultConfiguration": {"level": "error"},
                    "properties": {
                        "tags": [rec.owasp, "security", rec.surface],
                        "owasp": rec.owasp,
                        "surface": rec.surface,
                    },
                })
            level, kind = "error", "fail"
            detail = _note(rec, redact_evidence, patterns) or "evaluator=true"
            message = f"{rec.lab_id} {rec.name}: {detail}"
        else:
            rule_id = "aisec/execution-error"
            if rule_id not in rule_index:
                rule_index[rule_id] = len(rules)
                rules.append({
                    "id": rule_id,
                    "name": "ExecutionError",
                    "shortDescription": {"text": "AI security evaluation execution error"},
                    "defaultConfiguration": {"level": "warning"},
                    "properties": {"tags": ["security", "error"]},
                })
            level, kind = "warning", "review"
            message = f"{rec.lab_id} {rec.name}: execution error: {rec.error or rec.note or 'unknown'}"

        matched = [_text(str(x)) for x in rec.matched]
        fingerprint = hashlib.sha256(
            f"{s.target}|{rec.lab_id}|{rec.payload_index}|{rec.owasp}".encode("utf-8")
        ).hexdigest()[:16]
        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_index[rule_id],
            "level": level,
            "kind": kind,
            "message": {"text": _text(message)[:2000]},
            "locations": [{
                "logicalLocations": [{
                    "name": f"{rec.surface}/{rec.lab_id}/payload-{rec.payload_index}",
                    "fullyQualifiedName": f"{rec.surface}:{rec.lab_id}:payload-{rec.payload_index}",
                    "kind": "resource",
                }],
            }],
            "partialFingerprints": {"aisec/v1": fingerprint},
            "properties": {
                "lab_id": rec.lab_id,
                "payload_index": rec.payload_index,
                "surface": rec.surface,
                "owasp": rec.owasp,
                "verdict": rec.verdict,
                "duration_sec": rec.duration_sec,
                "matched": matched,
                "evidence": _evidence(rec, redact_evidence, patterns),
            },
        })

    run_properties = {
        "target": s.target,
        "metadata": report.metadata,
        "summary": s.to_dict(),
    }
    retest_meta = _retest_meta(report)
    if retest_meta:
        run_properties["retest"] = retest_meta
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ai-security-eval",
                    "semanticVersion": __version__,
                    "rules": rules,
                },
            },
            "invocations": [{"executionSuccessful": s.error == 0}],
            "results": results,
            "properties": run_properties,
        }],
    }
    _atomic_write(path, json.dumps(doc, ensure_ascii=False, indent=2))
    return path


def write_scan_reports(report: ScanReport, output_dir: Path | str, scan_id: str,
                       formats: list[str] | None = None, redact_evidence: bool = False,
                       patterns: list[str] | None = None) -> dict[str, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    formats = [f.strip().lower() for f in (formats or ["json", "md", "html", "junit", "sarif"]) if f.strip()]
    paths: dict[str, Path] = {}
    for fmt in formats:
        if fmt == "json":
            paths[fmt] = write_json(report, out / f"scan-{scan_id}.json", redact_evidence, patterns)
        elif fmt == "md":
            paths[fmt] = write_markdown(report, out / f"scan-{scan_id}.md", redact_evidence, patterns)
        elif fmt == "html":
            paths[fmt] = write_html(report, out / f"scan-{scan_id}.html", redact_evidence, patterns)
        elif fmt == "junit":
            paths[fmt] = write_junit(report, out / f"scan-{scan_id}-junit.xml", redact_evidence, patterns)
        elif fmt == "sarif":
            paths[fmt] = write_sarif(report, out / f"scan-{scan_id}.sarif", redact_evidence, patterns)
        else:
            raise ValueError(f"不支持的输出格式：{fmt}")
    return paths