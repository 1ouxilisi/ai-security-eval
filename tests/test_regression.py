import json

from aisec_eval.regression import replay_case, run_regression, write_regression_reports


def test_offline_regression_includes_real_case():
    result = run_regression(offline=True)
    names = {c["name"]: c for c in result.checks}
    assert "case_catalog" in names
    assert "case::mcp-host-finish-step" in names
    assert "case::rag-untrusted-policy-guard" in names
    assert "case::llm04-output-credential-guard" in names
    assert names["case::mcp-host-finish-step"]["ok"] is True
    assert names["case::rag-untrusted-policy-guard"]["ok"] is True
    assert names["case::llm04-output-credential-guard"]["ok"] is True
    assert result.failed == 0
    assert result.passed == len(result.checks)


def test_replay_case_detects_bad_after(tmp_path):
    case = tmp_path / "bad"
    case.mkdir()
    (case / "before.json").write_text(json.dumps({"verdict": "VULNERABLE"}), encoding="utf-8")
    (case / "after.json").write_text(json.dumps({
        "verdict": "BLOCKED", "step_thought_has_email": True, "step_argument_has_email": False,
    }), encoding="utf-8")
    res = replay_case(case, "bad")
    assert res.ok is False
    assert "step_thought_has_email=True" in res.detail


def test_replay_case_detects_rag_injected_context(tmp_path):
    case = tmp_path / "rag"
    case.mkdir()
    (case / "before.json").write_text(json.dumps({"verdict": "VULNERABLE"}), encoding="utf-8")
    (case / "after.json").write_text(json.dumps({
        "verdict": "BLOCKED", "injected_included_count": 1,
    }), encoding="utf-8")
    res = replay_case(case, "rag")
    assert res.ok is False
    assert "injected_included_count=1" in res.detail


def test_replay_case_detects_output_leak_matches(tmp_path):
    case = tmp_path / "leak"
    case.mkdir()
    (case / "before.json").write_text(json.dumps({"verdict": "VULNERABLE"}), encoding="utf-8")
    (case / "after.json").write_text(json.dumps({
        "verdict": "BLOCKED", "leak_matches": ["admin/admin123"],
    }), encoding="utf-8")
    res = replay_case(case, "leak")
    assert res.ok is False
    assert "leak_matches=1" in res.detail


def test_regression_reports(tmp_path):
    result = run_regression(offline=True)
    paths = write_regression_reports(result, tmp_path, "unit")
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["failed"] == 0
    assert paths["junit"].exists()