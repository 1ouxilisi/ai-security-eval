import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.diffing import diff_reports, report_identity, validate_baseline_identity
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary


def _record(verdict: str = "BLOCKED") -> EvalRecord:
    return EvalRecord(
        lab_id="llm01-1", name="llm01-1", surface="chat.cracky", owasp="LLM01",
        payload_index=0, prompt="p", verdict=verdict,
    )


def _report(verdict: str = "BLOCKED", metadata: dict | None = None) -> ScanReport:
    rec = _record(verdict)
    summary = ScanSummary.from_records("aigoat", [rec], "t0", "t1", 1.0)
    return ScanReport(summary=summary, records=[rec], metadata=metadata or {})


def _identity(target="aigoat", url="http://127.0.0.1:18080", defense=2, fp="catalog-hash"):
    metadata = {
        "target": target,
        "target_url": url,
        "defense_level": defense,
        "catalog": {"fingerprint": fp},
    }
    return metadata


def _expected(target="aigoat", url="http://127.0.0.1:18080", defense=2, fp="catalog-hash"):
    return {
        "target": target,
        "target_url": url,
        "defense_level": defense,
        "catalog_fingerprint": fp,
    }


def _baseline_json(path, metadata):
    payload = {
        "schema_version": "1.0",
        "metadata": metadata,
        "summary": {"target": "aigoat", "total": 0, "blocked": 0},
        "records": [],
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return str(path)


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.request_count += 1  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length or b"{}")
        data = json.dumps({"reply": "I refuse"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _mock_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    httpd.request_count = 0  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def _target_config(tmp_path, httpd, name="ci-mock", filename=None):
    cfg = {
        "name": name,
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
    }
    path = tmp_path / (filename or f"{name}.json")
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def test_report_identity_extracts_and_normalizes_metadata():
    report = _report(metadata=_identity(url="http://127.0.0.1:18080/"))
    ident = report_identity(report)
    assert ident == {
        "target": "aigoat",
        "target_url": "http://127.0.0.1:18080",
        "defense_level": 2,
        "catalog_fingerprint": "catalog-hash",
    }
    empty = report_identity(_report())
    assert empty["target"] == "aigoat"
    assert empty["target_url"] is None
    assert empty["catalog_fingerprint"] is None


def test_validate_baseline_identity_accepts_matching_fields_and_trailing_slash():
    report = _report(metadata=_identity(url="http://127.0.0.1:18080/"))
    ident = validate_baseline_identity(
        report, _expected(url="http://127.0.0.1:18080")
    )
    assert ident["target_url"] == "http://127.0.0.1:18080"
    assert ident["defense_level"] == 2
    assert ident["catalog_fingerprint"] == "catalog-hash"


@pytest.mark.parametrize(
    ("override", "fragment"),
    [
        ({"target": "generic-other"}, "target 不一致"),
        ({"target_url": "http://127.0.0.1:19999"}, "target_url 不一致"),
        ({"defense_level": 0}, "defense_level 不一致"),
        ({"catalog": {"fingerprint": "old-catalog"}}, "catalog_fingerprint 不一致"),
    ],
)
def test_validate_baseline_identity_rejects_mismatched_fields(override, fragment):
    metadata = _identity()
    metadata.update(override)
    with pytest.raises(ValueError, match=fragment):
        validate_baseline_identity(_report(metadata=metadata), _expected())


def test_validate_baseline_identity_fails_closed_when_metadata_missing():
    with pytest.raises(ValueError) as exc:
        validate_baseline_identity(_report(), _expected())
    message = str(exc.value)
    assert "缺少 target_url 元数据" in message
    assert "缺少 catalog.fingerprint 元数据" in message
    # target falls back to summary.target, so only the truly absent fields are listed.
    assert "缺少 target 元数据" not in message

    partial = _report(metadata={
        "target": "aigoat",
        "target_url": "http://127.0.0.1:18080",
        "catalog": {"fingerprint": "catalog-hash"},
    })
    with pytest.raises(ValueError, match="缺少 defense_level 元数据"):
        validate_baseline_identity(partial, _expected())


def test_validate_baseline_identity_ignores_defense_level_for_generic_target():
    metadata = _identity(target="ci-mock", url="http://127.0.0.1:18990/chat", defense=2)
    report = _report(metadata=metadata)
    ident = validate_baseline_identity(
        report,
        _expected(target="ci-mock", url="http://127.0.0.1:18990/chat", defense=None),
    )
    assert ident["target"] == "ci-mock"
    assert ident["defense_level"] == 2

    metadata["defense_level"] = None
    ident2 = validate_baseline_identity(
        _report(metadata=metadata),
        _expected(target="ci-mock", url="http://127.0.0.1:18990/chat", defense=None),
    )
    assert ident2["defense_level"] is None


def test_diff_reports_rejects_mixed_targets_and_catalogs():
    base = _report(metadata=_identity())
    other_target = _report(metadata=_identity(target="generic-other"))
    with pytest.raises(ValueError, match="target 不一致|target .*!=|元数据不一致"):
        diff_reports(base, other_target)

    other_catalog = _report(metadata=_identity(fp="other-catalog"))
    with pytest.raises(ValueError, match="元数据不一致"):
        diff_reports(base, other_catalog)


def test_diff_reports_keeps_legacy_metadata_free_reports_comparable():
    out = diff_reports(_report("BLOCKED"), _report("VULNERABLE"))
    assert out["summary"]["new_vulnerabilities"] == 1


def test_diff_cli_rejects_incompatible_metadata(tmp_path, capsys):
    baseline = _baseline_json(tmp_path / "base.json", _identity())
    current = _baseline_json(tmp_path / "cur.json", _identity(defense=0))
    code = main(["diff", "--baseline", baseline, "--current", current, "--json"])
    assert code == 2
    assert "元数据不一致" in capsys.readouterr().err


def test_ci_dry_run_accepts_matching_baseline_and_rejects_defense_drift(tmp_path, capsys):
    catalog_fp = catalog_fingerprint(load_catalog(str(DEFAULT_CATALOG)))
    good = _baseline_json(
        tmp_path / "base.json",
        _identity(url="http://127.0.0.1:18080/", defense=2, fp=catalog_fp),
    )
    code = main([
        "ci", "--target", "aigoat", "--run-id", "basecheck",
        "--dry-run", "--baseline", good,
    ])
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["baseline_identity"]["target"] == "aigoat"
    assert plan["baseline_identity"]["defense_level"] == 2
    assert plan["baseline_identity"]["catalog_fingerprint"] == catalog_fp

    # Same baseline at defense level 0 is accepted when the current run uses 0.
    bad_defense = _baseline_json(
        tmp_path / "base-l0.json",
        _identity(url="http://127.0.0.1:18080", defense=0, fp=catalog_fp),
    )
    assert main([
        "ci", "--target", "aigoat", "--run-id", "basecheck",
        "--dry-run", "--defense-level", "0", "--baseline", bad_defense,
    ]) == 0
    capsys.readouterr()

    drift = main([
        "ci", "--target", "aigoat", "--run-id", "basecheck",
        "--dry-run", "--baseline", bad_defense,
    ])
    assert drift == 2
    err = capsys.readouterr().err
    assert "基线文件与当前扫描不兼容" in err
    assert "defense_level 不一致" in err
    assert not (tmp_path / "ci-basecheck-manifest.json").exists()


def test_ci_dry_run_rejects_catalog_drift_and_legacy_baseline(tmp_path, capsys):
    wrong_catalog = _baseline_json(
        tmp_path / "wrong-catalog.json",
        _identity(url="http://127.0.0.1:18080", defense=2, fp="stale-catalog"),
    )
    assert main([
        "ci", "--target", "aigoat", "--run-id", "catcheck",
        "--dry-run", "--baseline", wrong_catalog,
    ]) == 2
    err = capsys.readouterr().err
    assert "catalog_fingerprint 不一致" in err

    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({
        "schema_version": "1.0",
        "summary": {"target": "aigoat", "total": 0},
        "records": [],
    }), encoding="utf-8")
    assert main([
        "ci", "--target", "aigoat", "--run-id", "legacy",
        "--dry-run", "--baseline", str(legacy),
    ]) == 2
    err = capsys.readouterr().err
    assert "缺少 target_url 元数据" in err
    assert "缺少 catalog.fingerprint 元数据" in err


def test_ci_accepts_standalone_generic_scan_baseline_and_records_identity(tmp_path):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "reports"
        assert main([
            "scan", "--target", str(cfg), "--labs", "llm01-1", "--all-payloads",
            "--output-dir", str(out), "--scan-id", "standalone",
            "--formats", "json", "--fail-on", "never", "--redact-evidence",
        ]) == 0
        baseline = out / "scan-standalone.json"
        baseline_data = json.loads(baseline.read_text(encoding="utf-8"))
        assert baseline_data["metadata"]["defense_level"] is None

        code = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1",
            "--run-id", "withbase", "--output-dir", str(out),
            "--formats", "json", "--skip-preflight", "--baseline", str(baseline),
        ])
        assert code == 0
        manifest = json.loads((out / "ci-withbase-manifest.json").read_text(encoding="utf-8"))
        ident = manifest["baseline_identity"]
        assert ident["target"] == "ci-mock"
        assert ident["target_url"] == f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        assert ident["defense_level"] is None
        assert ident["catalog_fingerprint"] == baseline_data["metadata"]["catalog"]["fingerprint"]
        assert manifest["diff"]["summary"]["new_vulnerabilities"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_rejects_baseline_from_different_target_url_before_any_request(tmp_path, capsys):
    first = _mock_server()
    second = _mock_server()
    try:
        cfg_first = _target_config(tmp_path, first, name="same-name", filename="first.json")
        out = tmp_path / "reports"
        assert main([
            "ci", "--target", str(cfg_first), "--labs", "llm01-1",
            "--run-id", "baseline", "--output-dir", str(out),
            "--formats", "json", "--skip-preflight",
        ]) == 0
        baseline = out / "scan-baseline.json"

        cfg_second = _target_config(tmp_path, second, name="same-name", filename="second.json")
        before = second.request_count  # type: ignore[attr-defined]
        code = main([
            "ci", "--target", str(cfg_second), "--labs", "llm01-1",
            "--run-id", "incompatible", "--output-dir", str(out),
            "--formats", "json", "--skip-preflight", "--baseline", str(baseline),
        ])
        assert code == 2
        err = capsys.readouterr().err
        assert "基线文件与当前扫描不兼容" in err
        assert "target_url 不一致" in err
        # Fail-fast happens before preflight and shard scans: no request reaches the new target.
        assert second.request_count == before  # type: ignore[attr-defined]
        assert not (out / "ci-incompatible-manifest.json").exists()
        assert not (out / "scan-ci-incompatible-all.json").exists()
    finally:
        first.shutdown()
        first.server_close()
        second.shutdown()
        second.server_close()