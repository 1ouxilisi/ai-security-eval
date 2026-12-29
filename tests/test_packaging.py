import json

from aisec_eval.catalog import (
    BUNDLED_CATALOG,
    catalog_fingerprint,
    load_catalog,
    resolve_default_catalog,
)
from aisec_eval.cli import DEFAULT_OUTPUT_DIR
from aisec_eval.merging import expected_payload_keys
from aisec_eval.regression import BUNDLED_CASES, resolve_default_cases, run_regression


def test_bundled_catalog_snapshot_is_complete_and_stable():
    labs = load_catalog(BUNDLED_CATALOG)
    assert len(labs) == 46
    assert len(expected_payload_keys(labs)) == 139
    assert catalog_fingerprint(labs) == "10335a22f8677a85"


def test_bundled_cases_snapshot_replays_offline():
    case_dirs = [
        p for p in BUNDLED_CASES.iterdir()
        if p.is_dir() and (p / "before.json").is_file() and (p / "after.json").is_file()
    ]
    assert len(case_dirs) == 5
    result = run_regression(offline=True, cases_dir=BUNDLED_CASES)
    assert result.failed == 0
    assert result.passed == 6
    data = json.loads(json.dumps(result.to_dict(), ensure_ascii=False))
    assert data["offline"] is True


def test_resolvers_honor_env_overrides(monkeypatch, tmp_path):
    labs = tmp_path / "custom-labs"
    cases = tmp_path / "custom-cases"
    monkeypatch.setenv("AISEC_EVAL_CATALOG", str(labs))
    monkeypatch.setenv("AISEC_EVAL_CASES", str(cases))
    assert resolve_default_catalog() == labs
    assert resolve_default_cases() == cases


def test_default_output_dir_is_cwd_relative():
    assert not DEFAULT_OUTPUT_DIR.is_absolute()
    assert DEFAULT_OUTPUT_DIR == DEFAULT_OUTPUT_DIR.__class__("reports")