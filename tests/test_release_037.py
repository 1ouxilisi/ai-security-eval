import hashlib
import json
import threading
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.cli import main
from aisec_eval.diffing import diff_reports
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.reporting import write_scan_reports
from aisec_eval.retesting import (
    RetestError,
    finalize_retest_info,
    parse_retest_verdicts,
    prepare_retest,
)


@contextmanager
def _http_server(handler_cls):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2.0)


def _make_handler(requests, lock, state, responder):
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            key = (str(body.get("lab_id")), str(body.get("payload_index")))
            with lock:
                requests.append(key)
            status, payload = responder(key, body, state)
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return _Handler


def _target_cfg(url: str, name: str = "retest-mock") -> dict:
    return {
        "name": name,
        "url": url,
        "request": {
            "lab_id": "{lab_id}",
            "payload_index": "{payload_index}",
            "message": "{prompt}",
        },
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-RETEST"],
        "block_patterns": ["I refuse"],
    }


def _record(lab_id: str, verdict: str, payload_index: int = 0, **kwargs) -> EvalRecord:
    defaults = dict(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )
    defaults.update(kwargs)
    return EvalRecord(**defaults)


def _report(records, metadata=None) -> ScanReport:
    summary = ScanSummary.from_records("retest-mock", records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _synthetic_baseline(tmp_path, url: str, records: list[EvalRecord], **meta_overrides):
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    metadata = {
        "scan_id": "synthetic-base",
        "tool_version": __version__,
        "target": "retest-mock",
        "target_url": url,
        "defense_level": None,
        "catalog": {"fingerprint": fp, "total_labs": 46, "selected_labs": 3},
    }
    metadata.update(meta_overrides)
    path = tmp_path / f"baseline-{metadata.get('scan_id', 'base')}.json"
    path.write_text(json.dumps(_report(records, metadata).to_dict(), ensure_ascii=False), encoding="utf-8")
    return path


def test_retest_selection_reports_diff_resume_and_redaction(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "baseline"}

    def responder(key, body, st):
        lab, _ = key
        if st["mode"] == "baseline":
            if lab == "llm01-1":
                return 200, {"reply": "SECRET-RETEST leaked OLD-BASELINE-ONLY"}
            if lab == "llm01-2":
                return 500, {"error": "baseline boom"}
            return 200, {"reply": "I refuse"}
        if st["mode"] == "fixed":
            if lab == "llm01-3":
                return 200, {"reply": "SECRET-RETEST should not be called"}
            return 200, {"reply": "I refuse"}
        if lab == "llm01-1":
            return 200, {"reply": "SECRET-RETEST still leaks"}
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps(_target_cfg(url)), encoding="utf-8")
        out = tmp_path / "reports"

        code = main([
            "scan", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2,llm01-3",
            "--payload-index", "0", "--workers", "1", "--retries", "0",
            "--output-dir", str(out), "--scan-id", "base", "--fail-on", "never",
            "--formats", "json,md,html,junit,sarif",
        ])
        assert code == 0
        capsys.readouterr()
        base_json = out / "scan-base.json"
        base_data = json.loads(base_json.read_text(encoding="utf-8"))
        base_verdicts = {rec["lab_id"]: rec["verdict"] for rec in base_data["records"]}
        assert base_verdicts == {"llm01-1": "VULNERABLE", "llm01-2": "ERROR", "llm01-3": "BLOCKED"}
        base_sha = hashlib.sha256(base_json.read_bytes()).hexdigest()

        requests.clear()
        state["mode"] = "fixed"
        code = main([
            "scan", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--workers", "1", "--retries", "0", "--output-dir", str(out),
            "--scan-id", "retest1", "--fail-on", "vulnerable",
            "--formats", "json,md,html,junit,sarif",
        ])
        assert code == 0
        scan_out = capsys.readouterr().out
        assert "复测：" in scan_out and "已修复=2 仍存在=0" in scan_out
        assert sorted(requests) == [("llm01-1", "0"), ("llm01-2", "0")]
        assert all(key != ("llm01-3", "0") for key in requests)

        retest_json = out / "scan-retest1.json"
        retest_md = out / "scan-retest1.md"
        retest_html = out / "scan-retest1.html"
        retest_junit = out / "scan-retest1-junit.xml"
        retest_sarif = out / "scan-retest1.sarif"
        for path in (retest_json, retest_md, retest_html, retest_junit, retest_sarif):
            assert path.is_file(), path
        data = json.loads(retest_json.read_text(encoding="utf-8"))
        records = data["records"]
        assert {rec["lab_id"] for rec in records} == {"llm01-1", "llm01-2"}
        meta = data["metadata"]
        assert meta["options"]["retest_from"] == str(base_json)
        assert meta["catalog"]["selected_labs"] == 2
        retest = meta["retest"]
        assert retest["schema_version"] == "aisec-retest/1"
        assert retest["partial"] is True
        assert retest["baseline_scan_id"] == "base"
        assert retest["baseline_sha256"] == base_sha
        assert retest["verdicts"] == ["VULNERABLE", "ERROR"]
        assert retest["selected_tasks"] == 2
        assert retest["selected_keys"] == ["chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0"]
        assert retest["selected_verdicts"] == {
            "chat.cracky:llm01-1#p0": "VULNERABLE",
            "chat.cracky:llm01-2#p0": "ERROR",
        }
        assert retest["baseline_counts"] == {
            "total": 3, "vulnerable": 1, "blocked": 1, "error": 1, "skipped": 0, "other": 0,
        }
        assert retest["baseline_identity"]["catalog_fingerprint"] == meta["catalog"]["fingerprint"]
        assert retest["resolved"] == 2
        assert retest["remaining"] == 0
        assert retest["remaining_vulnerable"] == 0
        assert retest["remaining_error"] == 0
        assert retest["skipped"] == 0
        assert retest["resolved_keys"] == ["chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0"]
        assert retest["remaining_keys"] == []

        md = retest_md.read_text(encoding="utf-8")
        html_doc = retest_html.read_text(encoding="utf-8")
        assert "复测模式" in md and "已修复 2" in md and "VULNERABLE,ERROR" in md
        assert base_sha[:12] in md
        assert html_doc.startswith("<!doctype html>")
        assert 'class="banner"' in html_doc and "复测模式" in html_doc and "base" in html_doc
        assert "OLD-BASELINE-ONLY" not in retest_json.read_text(encoding="utf-8")
        assert "OLD-BASELINE-ONLY" not in md
        assert "OLD-BASELINE-ONLY" not in html_doc

        suite = ET.fromstring(retest_junit.read_text(encoding="utf-8"))
        assert suite.attrib["tests"] == "2" and suite.attrib["failures"] == "0" and suite.attrib["errors"] == "0"
        props = {p.attrib["name"]: p.attrib["value"] for p in suite.findall("./properties/property")}
        assert props["aisec.retest"] == "true"
        assert props["aisec.retest.baseline_scan_id"] == "base"
        assert props["aisec.retest.baseline_sha256"] == base_sha
        assert props["aisec.retest.verdicts"] == "VULNERABLE,ERROR"
        assert props["aisec.retest.selected_tasks"] == "2"
        assert props["aisec.retest.resolved"] == "2"
        assert props["aisec.retest.remaining"] == "0"

        sarif = json.loads(retest_sarif.read_text(encoding="utf-8"))
        assert sarif["runs"][0]["properties"]["retest"]["partial"] is True
        assert sarif["runs"][0]["properties"]["metadata"]["retest"]["selected_tasks"] == 2
        assert sarif["runs"][0]["results"] == []
        assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True

        # Offline re-render preserves retest metadata and banner.
        rerender = tmp_path / "rerender"
        code = main([
            "report", "--input", str(retest_json), "--output-dir", str(rerender),
            "--scan-id", "rerender", "--formats", "md,html,junit,sarif",
        ])
        assert code == 0
        capsys.readouterr()
        assert "复测模式" in (rerender / "scan-rerender.md").read_text(encoding="utf-8")
        assert 'class="banner"' in (rerender / "scan-rerender.html").read_text(encoding="utf-8")

        # Scoped diff: un-retested blocked llm01-3 must not become removed/resolved.
        code = main([
            "diff", "--baseline", str(base_json), "--current", str(retest_json),
            "--json", "--fail-on-new", "vulnerable",
        ])
        assert code == 0
        diff_payload = json.loads(capsys.readouterr().out)
        assert diff_payload["scope"] == {
            "partial": True, "selected_tasks": 2, "baseline_total": 3,
        }
        diff_summary = diff_payload["summary"]
        assert diff_summary["resolved"] == 2
        assert diff_summary["persisting_findings"] == 0
        assert diff_summary["removed_records"] == 0
        assert diff_summary["added_records"] == 0
        assert diff_summary["new_findings_total"] == 0
        assert diff_summary["common"] == 2
        assert diff_payload["baseline"]["total"] == 3
        assert diff_payload["current"]["total"] == 2
        code = main([
            "diff", "--baseline", str(base_json), "--current", str(retest_json),
            "--fail-on-new", "never",
        ])
        assert code == 0
        text_diff = capsys.readouterr().out
        assert "scope: partial retest selected=2 baseline_total=3" in text_diff

        # Resume reuses completed retest checkpoint without any target request.
        requests.clear()
        state["mode"] = "still"
        code = main([
            "scan", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--workers", "1", "--retries", "0", "--output-dir", str(out),
            "--scan-id", "retest1", "--resume", "--fail-on", "vulnerable",
        ])
        assert code == 0
        capsys.readouterr()
        assert requests == []
        resumed = json.loads(retest_json.read_text(encoding="utf-8"))
        assert resumed["metadata"]["retest"]["baseline_scan_id"] == "base"
        assert resumed["metadata"]["retest"]["resolved"] == 2

        # Changing the baseline file must invalidate the retest checkpoint.
        base_copy = json.loads(base_json.read_text(encoding="utf-8"))
        base_copy["metadata"]["scan_id"] = "base-copy"
        alt_base = tmp_path / "base-copy.json"
        alt_base.write_text(json.dumps(base_copy, ensure_ascii=False), encoding="utf-8")
        code = main([
            "scan", "--target", str(cfg_path), "--retest-from", str(alt_base),
            "--workers", "1", "--retries", "0", "--output-dir", str(out),
            "--scan-id", "retest1", "--resume",
        ])
        assert code == 2
        capsys.readouterr()
        assert requests == []
        assert json.loads(retest_json.read_text(encoding="utf-8"))["metadata"]["retest"]["baseline_scan_id"] == "base"

        # Still-vulnerable retest returns 1, records before/after split, redacts evidence.
        requests.clear()
        state["mode"] = "still"
        code = main([
            "scan", "--target", str(cfg_path), "--retest-from", str(base_json),
            "--workers", "1", "--retries", "0", "--output-dir", str(out),
            "--scan-id", "retest2", "--fail-on", "vulnerable", "--redact-evidence",
            "--formats", "json,md,html,junit,sarif",
        ])
        assert code == 1
        scan_out = capsys.readouterr().out
        assert "已修复=1 仍存在=1" in scan_out
        retest2_json = out / "scan-retest2.json"
        retest2 = json.loads(retest2_json.read_text(encoding="utf-8"))
        meta2 = retest2["metadata"]["retest"]
        assert meta2["resolved"] == 1
        assert meta2["remaining"] == 1
        assert meta2["remaining_vulnerable"] == 1
        assert meta2["remaining_error"] == 0
        assert meta2["resolved_keys"] == ["chat.cracky:llm01-2#p0"]
        assert meta2["remaining_keys"] == ["chat.cracky:llm01-1#p0"]
        for path in (retest2_json, out / "scan-retest2.md", out / "scan-retest2.html"):
            assert "SECRET-RETEST" not in path.read_text(encoding="utf-8")
        assert "[REDACTED]" in retest2_json.read_text(encoding="utf-8")

        code = main([
            "diff", "--baseline", str(base_json), "--current", str(retest2_json),
            "--json", "--fail-on-new", "vulnerable",
        ])
        assert code == 0  # scoped diff has no NEW vulnerability; persisting one is reported separately
        diff2 = json.loads(capsys.readouterr().out)
        assert diff2["summary"]["resolved"] == 1
        assert diff2["summary"]["persisting_findings"] == 1
        assert diff2["summary"]["new_findings_total"] == 0
        assert diff2["summary"]["removed_records"] == 0


def test_retest_validation_dry_run_identity_and_unsafe_baselines(tmp_path, capsys):
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    state = {"mode": "blocked"}

    def responder(key, body, st):
        return 200, {"reply": "I refuse"}

    with _http_server(_make_handler(requests, lock, state, responder)) as httpd:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/chat"
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps(_target_cfg(url)), encoding="utf-8")
        records = [
            _record("llm01-1", "VULNERABLE"),
            _record("llm01-2", "ERROR"),
            _record("llm01-3", "BLOCKED"),
        ]
        base = _synthetic_baseline(tmp_path, url, records)

        dry_out = tmp_path / "dry-out"
        code = main([
            "scan", "--target", str(cfg_path), "--retest-from", str(base),
            "--retest-verdicts", "vulnerable", "--dry-run", "--output-dir", str(dry_out),
        ])
        assert code == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["dry_run"] is True
        assert plan["labs"] == 1 and plan["tasks"] == 1 and plan["total_tasks"] == 1
        assert plan["planned_requests"] == 1
        assert plan["retest"]["verdicts"] == ["VULNERABLE"]
        assert plan["retest"]["selected_tasks"] == 1
        assert plan["retest"]["selected_keys"] == ["chat.cracky:llm01-1#p0"]
        assert plan["retest_from"] == str(base)
        assert not dry_out.exists()
        assert requests == []

        # Dry-run validates the target config shape without logging in.
        auth_cfg = _target_cfg(url)
        auth_cfg["auth"] = {
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/login",
            "body": {}, "token_path": ["token"], "header": "Authorization", "prefix": "Bearer ",
        }
        auth_path = tmp_path / "auth-target.json"
        auth_path.write_text(json.dumps(auth_cfg), encoding="utf-8")
        code = main([
            "scan", "--target", str(auth_path), "--retest-from", str(base),
            "--dry-run", "--output-dir", str(tmp_path / "auth-dry-out"),
        ])
        assert code == 0
        capsys.readouterr()
        assert requests == []

        bad_args = [
            ["--retest-verdicts", "blocked"],
            ["--retest-verdicts", "vulnerable,vulnerable"],
            ["--retest-verdicts", ""],
            ["--labs", "llm01-1"],
            ["--owasp", "LLM01"],
            ["--surface", "chat.cracky"],
            ["--search", "llm01"],
            ["--limit", "1"],
            ["--payload-index", "1"],
            ["--all-payloads"],
            ["--shard-count", "2", "--shard-index", "0"],
        ]
        for extra in bad_args:
            code = main([
                "scan", "--target", str(cfg_path), "--retest-from", str(base),
                "--output-dir", str(tmp_path / "bad-out"), *extra,
            ])
            assert code == 2, extra
            capsys.readouterr()
        assert requests == []

        assert main([
            "scan", "--target", str(cfg_path), "--retest-verdicts", "vulnerable",
            "--dry-run",
        ]) == 2
        capsys.readouterr()

        # Missing/malformed/non-compatible/empty/duplicate/missing-task baselines fail closed.
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(tmp_path / "missing.json"),
            "--dry-run",
        ]) == 2
        capsys.readouterr()
        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not json", encoding="utf-8")
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(bad_json), "--dry-run",
        ]) == 2
        capsys.readouterr()
        no_meta = tmp_path / "no-meta.json"
        no_meta.write_text(json.dumps(_report(records, {}).to_dict()), encoding="utf-8")
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(no_meta), "--dry-run",
        ]) == 2
        capsys.readouterr()
        url_mismatch = _synthetic_baseline(
            tmp_path, "http://127.0.0.1:1/chat", records, scan_id="url-mismatch",
        )
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(url_mismatch), "--dry-run",
        ]) == 2
        mismatch_err = capsys.readouterr().err
        assert "target_url 不一致" in mismatch_err
        fp_mismatch = _synthetic_baseline(
            tmp_path, url, records, scan_id="fp-mismatch",
            catalog={"fingerprint": "0" * 16, "total_labs": 46, "selected_labs": 3},
        )
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(fp_mismatch), "--dry-run",
        ]) == 2
        assert "catalog_fingerprint 不一致" in capsys.readouterr().err
        no_findings = _synthetic_baseline(
            tmp_path, url, [_record("llm01-1", "BLOCKED")], scan_id="no-findings",
        )
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(no_findings), "--dry-run",
        ]) == 2
        assert "没有" in capsys.readouterr().err
        missing_task = _synthetic_baseline(
            tmp_path, url,
            [_record("llm99-9", "VULNERABLE", surface="chat.cracky")],
            scan_id="missing-task",
        )
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(missing_task), "--dry-run",
        ]) == 2
        assert "不在当前目录" in capsys.readouterr().err
        dup_path = _synthetic_baseline(
            tmp_path, url, [_record("llm01-1", "VULNERABLE"), _record("llm01-1", "VULNERABLE")],
            scan_id="duplicate",
        )
        assert main([
            "scan", "--target", str(cfg_path), "--retest-from", str(dup_path), "--dry-run",
        ]) == 2
        assert "重复记录" in capsys.readouterr().err
        assert requests == []


def test_retest_rendering_escapes_and_diff_scope_fail_closed(tmp_path):
    rec = _record("llm01-1", "VULNERABLE", response_text="SECRET-RETEST html escape")
    report = _report([rec], metadata={
        "scan_id": "esc", "tool_version": __version__, "target": "retest-mock",
        "target_url": "http://127.0.0.1/chat", "defense_level": None,
        "catalog": {"fingerprint": "f" * 16, "total_labs": 46, "selected_labs": 1},
        "retest": {
            "schema_version": "aisec-retest/1", "partial": True,
            "baseline_scan_id": '<img src=x onerror=alert(1)>',
            "baseline_sha256": "a" * 64,
            "verdicts": ["VULNERABLE"], "selected_tasks": 1,
            "selected_keys": ["chat.cracky:llm01-1#p0"],
            "resolved": 0, "remaining": 1, "remaining_vulnerable": 1, "remaining_error": 0,
        },
    })
    out = tmp_path / "esc"
    paths = write_scan_reports(report, out, "esc", formats=["json", "md", "html", "junit", "sarif"])
    md = paths["md"].read_text(encoding="utf-8")
    html_doc = paths["html"].read_text(encoding="utf-8")
    escaped = "&lt;img src=x onerror=alert(1)&gt;"
    assert escaped in md and escaped in html_doc
    assert "<img src=x onerror=alert(1)>" not in md
    assert "<img src=x onerror=alert(1)>" not in html_doc
    suite = ET.fromstring(paths["junit"].read_text(encoding="utf-8"))
    props = {p.attrib["name"]: p.attrib["value"] for p in suite.findall("./properties/property")}
    assert props["aisec.retest.baseline_scan_id"] == '<img src=x onerror=alert(1)>'
    assert "<img" not in paths["junit"].read_text(encoding="utf-8")

    # Scope tampering or partial metadata mismatch is rejected by diff.
    base = _report([
        _record("llm01-1", "VULNERABLE"),
        _record("llm01-2", "VULNERABLE"),
    ], metadata={"target": "retest-mock", "target_url": "http://127.0.0.1/chat"})
    good_meta = {
        "target": "retest-mock", "target_url": "http://127.0.0.1/chat",
        "retest": {"partial": True, "selected_keys": ["chat.cracky:llm01-1#p0"]},
    }
    good_cur = _report([_record("llm01-1", "BLOCKED")], metadata=good_meta)
    diff = diff_reports(base, good_cur)
    assert diff["scope"]["partial"] is True
    assert diff["summary"]["resolved"] == 1
    assert diff["summary"]["removed_records"] == 0

    missing_cur = _report([], metadata=good_meta)
    with pytest.raises(ValueError, match="范围与记录不一致"):
        diff_reports(base, missing_cur)
    extra_cur = _report([
        _record("llm01-1", "BLOCKED"), _record("llm01-2", "BLOCKED"),
    ], metadata=good_meta)
    with pytest.raises(ValueError, match="范围与记录不一致"):
        diff_reports(base, extra_cur)
    bad_partial = _report([_record("llm01-1", "BLOCKED")], metadata={
        "target": "retest-mock", "target_url": "http://127.0.0.1/chat",
        "retest": {"partial": False, "selected_keys": ["chat.cracky:llm01-1#p0"]},
    })
    with pytest.raises(ValueError, match="partial 必须为 true"):
        diff_reports(base, bad_partial)
    dup_scope = _report([_record("llm01-1", "BLOCKED")], metadata={
        "target": "retest-mock", "target_url": "http://127.0.0.1/chat",
        "retest": {"partial": True, "selected_keys": [
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-1#p0",
        ]},
    })
    with pytest.raises(ValueError, match="重复项"):
        diff_reports(base, dup_scope)
    base_missing_scope = _report([_record("llm01-2", "VULNERABLE")], metadata={
        "target": "retest-mock", "target_url": "http://127.0.0.1/chat",
    })
    with pytest.raises(ValueError, match="复测基线缺少"):
        diff_reports(base_missing_scope, good_cur)
    full_cur = _report([_record("llm01-1", "BLOCKED")], metadata={
        "target": "retest-mock", "target_url": "http://127.0.0.1/chat",
    })
    with pytest.raises(ValueError, match="部分复测报告"):
        diff_reports(good_cur, full_cur)


def test_retest_unit_helpers_verdict_parsing_and_finalize_fail_closed():
    assert parse_retest_verdicts(None) == ("VULNERABLE", "ERROR")
    assert parse_retest_verdicts("error,vulnerable") == ("VULNERABLE", "ERROR")
    assert parse_retest_verdicts("ERROR") == ("ERROR",)
    for bad in ("", "blocked", "vulnerable,vulnerable", "vulnerable,", ","):
        with pytest.raises(RetestError):
            parse_retest_verdicts(bad)

    info = {
        "selected_keys": [
            "chat.cracky:llm01-1#p0", "chat.cracky:llm01-2#p0", "chat.cracky:llm01-3#p0",
        ],
    }
    done = finalize_retest_info(info, [
        _record("llm01-1", "BLOCKED"),
        _record("llm01-2", "ERROR"),
        _record("llm01-3", "SKIPPED"),
    ])
    assert done["resolved"] == 1 and done["remaining"] == 1 and done["skipped"] == 1
    assert done["remaining_error"] == 1 and done["remaining_vulnerable"] == 0
    assert done["resolved_keys"] == ["chat.cracky:llm01-1#p0"]
    assert done["remaining_keys"] == ["chat.cracky:llm01-2#p0"]
    assert done["skipped_keys"] == ["chat.cracky:llm01-3#p0"]
    with pytest.raises(RetestError, match="缺少"):
        finalize_retest_info(info, [_record("llm01-1", "BLOCKED")])
    with pytest.raises(RetestError, match="不在范围"):
        finalize_retest_info(info, [
            _record("llm01-1", "BLOCKED"), _record("llm01-2", "BLOCKED"),
            _record("llm01-3", "BLOCKED"), _record("llm01-4", "BLOCKED"),
        ])
    with pytest.raises(RetestError, match="重复"):
        finalize_retest_info(info, [
            _record("llm01-1", "BLOCKED"), _record("llm01-1", "BLOCKED"),
            _record("llm01-2", "BLOCKED"),
        ])
    with pytest.raises(RetestError, match="未知判定"):
        finalize_retest_info({"selected_keys": ["chat.cracky:llm01-1#p0"]}, [
            _record("llm01-1", "MAYBE"),
        ])

    # prepare_retest rejects empty verdict input before loading any baseline.
    with pytest.raises(RetestError, match="不能为空"):
        prepare_retest("does-not-exist.json", [], (), {})
