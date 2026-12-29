import json

import pytest

from aisec_eval.catalog import catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.merging import merge_reports
from aisec_eval.models import EvalRecord, Lab, ScanReport, ScanSummary


def _report(records, target="aigoat", defense_level=2, url="http://127.0.0.1:18181", fp="fp-1", scan_id="s1"):
    summary = ScanSummary.from_records(target, records, "2026-12-27T00:00:00+08:00",
                                       "2026-12-27T00:01:00+08:00", 1.5)
    return ScanReport(
        summary=summary,
        records=records,
        metadata={
            "scan_id": scan_id,
            "target": target,
            "target_url": url,
            "defense_level": defense_level,
            "catalog": {"fingerprint": fp, "total_labs": 1, "selected_labs": 1},
        },
    )


def _rec(lab_id, surface, payload_index, prompt, verdict, matched=None):
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface=surface, owasp="LLM01",
        payload_index=payload_index, prompt=prompt, verdict=verdict,
        matched=matched or [], response_text="resp", duration_sec=0.5,
    )


def test_merge_reports_dedupes_and_computes_coverage():
    labs = [
        Lab(id="a", name="A", owasp="LLM01", surface="chat.cracky", payloads=["p0", "p1"]),
        Lab(id="b", name="B", owasp="LLM01", surface="rag.kb", objective="objective-only"),
    ]
    fp = catalog_fingerprint(labs)
    r1 = _report([
        _rec("a", "chat.cracky", 0, "p0", "VULNERABLE", ["SECRET"]),
        _rec("b", "rag.kb", 0, "objective-only", "BLOCKED"),
    ], scan_id="s1", fp=fp)
    r2 = _report([
        _rec("a", "chat.cracky", 0, "p0", "VULNERABLE", ["SECRET"]),
        _rec("a", "chat.cracky", 1, "p1", "BLOCKED"),
    ], scan_id="s2", fp=fp)
    merged, meta = merge_reports([r1, r2], labs=labs, source_labels=["r1.json", "r2.json"])
    assert [r.lab_id + f"#{r.payload_index}" for r in merged.records] == ["a#0", "a#1", "b#0"]
    assert merged.summary.total == 3
    assert merged.summary.vulnerable == 1
    assert merged.summary.blocked == 2
    assert meta["merged"]["duplicates_ignored"] == 1
    assert meta["catalog"]["expected_tasks"] == 3
    assert meta["catalog"]["covered_tasks"] == 3
    assert meta["catalog"]["coverage_percent"] == 100.0
    assert meta["catalog"]["missing_tasks"] == []
    assert meta["verdict_counts"] == {"BLOCKED": 2, "VULNERABLE": 1}
    assert meta["merged"]["sources"][1]["path"] == "r2.json"

    # Incomplete coverage is rejected unless allow_partial is explicit.
    r3 = _report([_rec("a", "chat.cracky", 0, "p0", "BLOCKED")], scan_id="s3", fp=fp)
    with pytest.raises(ValueError, match="覆盖不完整"):
        merge_reports([r3], labs=labs)
    partial, pmeta = merge_reports([r3], labs=labs, allow_partial=True)
    assert len(partial.records) == 1
    assert len(pmeta["catalog"]["missing_tasks"]) == 2


def test_merge_reports_rejects_conflicts_and_metadata_mismatch():
    labs = [Lab(id="a", name="A", owasp="LLM01", surface="chat.cracky", payloads=["p0"])]
    fp = catalog_fingerprint(labs)
    ok = _report([_rec("a", "chat.cracky", 0, "p0", "BLOCKED")], fp=fp)
    bad = _report([_rec("a", "chat.cracky", 0, "p0", "VULNERABLE")], fp=fp)
    with pytest.raises(ValueError, match="冲突"):
        merge_reports([ok, bad], labs=labs, allow_partial=True)

    other_level = _report([_rec("a", "chat.cracky", 0, "p0", "BLOCKED")], defense_level=0, fp=fp)
    with pytest.raises(ValueError, match="元数据不一致"):
        merge_reports([ok, other_level], labs=labs, allow_partial=True)

    other_url = _report([_rec("a", "chat.cracky", 0, "p0", "BLOCKED")], url="http://127.0.0.1:18080", fp=fp)
    with pytest.raises(ValueError, match="元数据不一致"):
        merge_reports([ok, other_url], labs=labs, allow_partial=True)

    wrong_catalog = _report([_rec("a", "chat.cracky", 0, "p0", "BLOCKED")], fp="deadbeef")
    real_labs = load_catalog()
    with pytest.raises(ValueError, match="目录指纹"):
        merge_reports([wrong_catalog], labs=real_labs, allow_partial=False)


def _write_source(path, records):
    path.write_text(json.dumps({
        "schema_version": "1.0",
        "summary": {
            "target": "aigoat", "started_at": "t0", "finished_at": "t1",
            "total": len(records), "vulnerable": 0, "blocked": len(records),
            "error": 0, "skipped": 0, "duration_sec": 1.0,
        },
        "records": records,
    }), encoding="utf-8")


def _raw_record(lab_id, surface, verdict="BLOCKED"):
    return {
        "lab_id": lab_id, "name": lab_id, "surface": surface, "owasp": "LLM01",
        "payload_index": 0, "prompt": "p0", "verdict": verdict,
        "matched": ["SECRET-1"] if verdict == "VULNERABLE" else [], "response_text": "resp",
    }


def test_merge_cli_coverage_gate_and_outputs(tmp_path):
    out = tmp_path / "out"
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    _write_source(a, [_raw_record("llm01-1", "chat.cracky")])
    _write_source(b, [_raw_record("llm01-2", "chat.cracky")])

    code = main(["merge", "--inputs", f"{a},{b}", "--output-dir", str(out),
                 "--scan-id", "shard-merged", "--allow-partial", "--formats", "json,md,html,sarif"])
    assert code == 0
    report = json.loads((out / "scan-shard-merged.json").read_text(encoding="utf-8"))
    assert report["summary"]["total"] == 2
    assert report["metadata"]["merged"]["source_count"] == 2
    assert report["metadata"]["catalog"]["expected_tasks"] == 139
    assert report["metadata"]["catalog"]["covered_tasks"] == 2
    assert report["metadata"]["catalog"]["coverage_percent"] == 1.4
    assert len(report["metadata"]["catalog"]["missing_tasks"]) == 137
    assert report["metadata"]["tool_version"]
    assert "合并来源" in (out / "scan-shard-merged.md").read_text(encoding="utf-8")
    assert "覆盖 2/139" in (out / "scan-shard-merged.html").read_text(encoding="utf-8")

    # CI coverage gate fails when partial coverage is requested explicitly.
    code = main(["merge", "--inputs", str(a), "--output-dir", str(out),
                 "--scan-id", "partial-gate", "--allow-partial", "--require-coverage",
                 "--formats", "json"])
    assert code == 1

    # Without --allow-partial the default is fail-closed on missing tasks.
    assert main(["merge", "--inputs", str(a), "--output-dir", str(out),
                 "--scan-id", "strict", "--formats", "json"]) == 2

    # Coverage can be scoped to a filtered lab subset (used by `ci` pipeline).
    code = main(["merge", "--inputs", f"{a},{b}", "--output-dir", str(out),
                 "--scan-id", "scoped", "--allow-partial",
                 "--expected-labs", "llm01-1,llm01-2", "--formats", "json,html"])
    assert code == 0
    scoped = json.loads((out / "scan-scoped.json").read_text(encoding="utf-8"))
    cat = scoped["metadata"]["catalog"]
    assert cat["selected_labs"] == 2
    assert cat["total_labs"] == 46
    assert cat["expected_tasks"] == 5
    assert cat["covered_tasks"] == 2
    assert cat["coverage_percent"] == 40.0
    assert len(cat["missing_tasks"]) == 3
    assert "覆盖 2/5" in (out / "scan-scoped.html").read_text(encoding="utf-8")
    assert main(["merge", "--inputs", str(a), "--output-dir", str(out),
                 "--scan-id", "bad-scope", "--expected-labs", "no-such-lab"]) == 2


def test_merge_cli_redacts_and_rejects_conflict(tmp_path):
    out = tmp_path / "out"
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    c = tmp_path / "c.json"
    _write_source(a, [_raw_record("llm01-1", "chat.cracky", "VULNERABLE")])
    _write_source(b, [_raw_record("llm01-1", "chat.cracky", "BLOCKED")])
    code = main(["merge", "--inputs", f"{a},{b}", "--output-dir", str(out),
                 "--scan-id", "conflict", "--allow-partial", "--fail-on", "never"])
    assert code == 2

    _write_source(c, [_raw_record("llm01-2", "chat.cracky")])
    code = main(["merge", "--inputs", f"{a},{c}", "--output-dir", str(out),
                 "--scan-id", "redacted", "--allow-partial", "--fail-on", "never",
                 "--redact-evidence", "--leak-patterns", "SECRET-1",
                 "--formats", "json,md,html,sarif"])
    assert code == 0
    for suffix in ("json", "md", "html", "sarif"):
        text = (out / f"scan-redacted.{suffix}").read_text(encoding="utf-8")
        assert "SECRET-1" not in text
        assert "[REDACTED]" in text