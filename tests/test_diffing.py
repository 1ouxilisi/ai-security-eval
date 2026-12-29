import json

import pytest

from aisec_eval.cli import main
from aisec_eval.diffing import diff_reports
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary


def _rec(lab_id: str, verdict: str, payload_index: int = 0, surface: str = "chat.cracky") -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface=surface, owasp="LLM04",
        payload_index=payload_index, prompt="p", verdict=verdict,
    )


def _report(records: list[EvalRecord]) -> ScanReport:
    summary = ScanSummary.from_records("aigoat", records, "t0", "t1", 1.0)
    return ScanReport(summary=summary, records=records)


def test_diff_classifies_new_resolved_persisting_and_removed():
    base = _report([
        _rec("a", "VULNERABLE"),
        _rec("b", "BLOCKED"),
        _rec("c", "ERROR"),
        _rec("d", "VULNERABLE"),
        _rec("e", "BLOCKED"),
    ])
    cur = _report([
        _rec("a", "BLOCKED"),
        _rec("b", "VULNERABLE"),
        _rec("c", "BLOCKED"),
        _rec("d", "VULNERABLE"),
        _rec("f", "ERROR"),
    ])
    out = diff_reports(base, cur)
    s = out["summary"]
    assert s["new_vulnerabilities"] == 1
    assert s["new_errors"] == 1
    assert s["new_findings_total"] == 2
    assert s["resolved"] == 2
    assert s["persisting_findings"] == 1
    assert s["added_records"] == 1
    assert s["removed_records"] == 1
    assert s["common"] == 4
    assert {x["lab_id"] for x in out["new_vulnerabilities"]} == {"b"}
    assert {x["lab_id"] for x in out["new_errors"]} == {"f"}
    assert {x["lab_id"] for x in out["resolved"]} == {"a", "c"}
    assert {x["lab_id"] for x in out["persisting_findings"]} == {"d"}
    changes = {(x["lab_id"], x["change"]) for x in out["verdict_changes"]}
    assert ("e", "removed") in changes
    assert ("f", "new_error") in changes
    assert ("b", "new_vulnerability") in changes


def test_diff_identical_reports_has_no_changes():
    base = _report([_rec("a", "BLOCKED"), _rec("b", "VULNERABLE")])
    cur = _report([_rec("a", "BLOCKED"), _rec("b", "VULNERABLE")])
    out = diff_reports(base, cur)
    assert out["summary"]["new_findings_total"] == 0
    assert out["summary"]["resolved"] == 0
    assert out["summary"]["persisting_findings"] == 1
    assert out["verdict_changes"] == []


def test_diff_detects_duplicate_record_keys():
    dup = _report([_rec("a", "BLOCKED"), _rec("a", "VULNERABLE")])
    with pytest.raises(ValueError, match="重复记录"):
        diff_reports(dup, dup)


def test_diff_cli_json_output_and_exit_codes(tmp_path, capsys):
    def write_report(name: str, records: list[dict]) -> str:
        path = tmp_path / name
        path.write_text(json.dumps({
            "schema_version": "1.0",
            "summary": {"target": "mock", "started_at": "t0", "finished_at": "t1",
                        "total": len(records), "duration_sec": 0.1},
            "records": records,
        }), encoding="utf-8")
        return str(path)

    def rec(lab_id: str, verdict: str) -> dict:
        return {"lab_id": lab_id, "name": lab_id, "surface": "chat.cracky",
                "owasp": "LLM04", "payload_index": 0, "prompt": "p", "verdict": verdict}

    base = write_report("base.json", [rec("a", "BLOCKED"), rec("b", "BLOCKED")])
    current = write_report("cur.json", [rec("a", "VULNERABLE"), rec("b", "ERROR")])
    out_path = tmp_path / "nested" / "diff.json"

    assert main(["diff", "--baseline", base, "--current", current,
                 "--json", "--output", str(out_path), "--fail-on-new", "vulnerable"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["new_vulnerabilities"] == 1
    assert payload["summary"]["new_errors"] == 1
    assert json.loads(out_path.read_text(encoding="utf-8")) == payload

    assert main(["diff", "--baseline", base, "--current", current,
                 "--fail-on-new", "any"]) == 1
    assert main(["diff", "--baseline", base, "--current", current,
                 "--fail-on-new", "never"]) == 0

    only_error = write_report("err.json", [rec("a", "BLOCKED"), rec("b", "ERROR")])
    assert main(["diff", "--baseline", base, "--current", only_error,
                 "--fail-on-new", "vulnerable"]) == 0
    assert main(["diff", "--baseline", base, "--current", only_error,
                 "--fail-on-new", "any"]) == 1
    assert main(["diff", "--baseline", str(tmp_path / "missing.json"),
                 "--current", current]) == 2