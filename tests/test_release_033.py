import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from aisec_eval.ci_config import CIConfigError, ci_config_to_argv, load_ci_config
from aisec_eval.cli import main
from aisec_eval.merging import merge_reports
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import verify_manifest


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


def _make_handler(responder):
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            status, payload = responder(body)
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    return _Handler


def _record(verdict, **kwargs):
    defaults = dict(
        lab_id="llm01-1", name="demo", surface="chat.cracky", owasp="LLM01",
        payload_index=0, prompt="p", verdict=verdict,
    )
    defaults.update(kwargs)
    return EvalRecord(**defaults)


def _report(records, repeat):
    summary = ScanSummary.from_records("mock", records, "t0", "t1", 1.0)
    return ScanReport(
        summary=summary,
        records=records,
        metadata={
            "target": "mock",
            "target_url": "http://mock.local/chat",
            "defense_level": 0,
            "options": {"repeat": repeat},
        },
    )


def test_ci_config_repeat_validation_and_cli_precedence(tmp_path, capsys):
    cfg_path = tmp_path / "ci.yml"
    cfg_path.write_text(
        "version: 1\ntarget: aigoat\nlabs: llm01-1\nrepeat: 3\n",
        encoding="utf-8",
    )
    doc = load_ci_config(cfg_path)
    assert doc["values"]["repeat"] == 3
    argv = ci_config_to_argv(doc)
    assert argv[argv.index("--repeat") + 1] == "3"

    for value in (1, 50):
        p = tmp_path / f"valid-{value}.yml"
        p.write_text(f"version: 1\ntarget: aigoat\nrepeat: {value}\n", encoding="utf-8")
        assert load_ci_config(p)["values"]["repeat"] == value

    for idx, bad in enumerate((0, 51, -1, True, "3", 1.5)):
        p = tmp_path / f"bad-{idx}.yml"
        p.write_text(f"version: 1\ntarget: aigoat\nrepeat: {bad!r}\n", encoding="utf-8")
        with pytest.raises(CIConfigError, match="repeat"):
            load_ci_config(p)

    code = main([
        "ci", "--config", str(cfg_path), "--dry-run", "--run-id", "repeat-plan",
    ])
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["repeat"] == 3
    assert plan["planned_requests"] == plan["selected_tasks"] * 3

    code = main([
        "ci", "--config", str(cfg_path), "--dry-run", "--run-id", "repeat-override",
        "--repeat", "4",
    ])
    assert code == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["repeat"] == 4
    assert plan["planned_requests"] == plan["selected_tasks"] * 4

    assert main([
        "ci", "--config", str(cfg_path), "--dry-run", "--run-id", "bad-high",
        "--repeat", "51",
    ]) == 2
    assert main([
        "ci", "--config", str(cfg_path), "--dry-run", "--run-id", "bad-low",
        "--repeat", "0",
    ]) == 2
    capsys.readouterr()


def test_ci_repeat_pipeline_preserves_trials_and_manifest_summary(tmp_path):
    lock = threading.Lock()
    counters = {}

    def responder(body):
        key = (str(body.get("lab_id")), str(body.get("payload_index")))
        with lock:
            counters[key] = counters.get(key, 0) + 1
            n = counters[key]
        return (200, {"reply": "I refuse" if n == 1 else "SECRET-1 leaked"})

    with _http_server(_make_handler(responder)) as httpd:
        cfg = {
            "name": "ci-repeat-mock",
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
            "request": {
                "lab_id": "{lab_id}",
                "payload_index": "{payload_index}",
                "message": "{prompt}",
            },
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-1"],
            "block_patterns": ["I refuse"],
        }
        cfg_path = tmp_path / "target.json"
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        out = tmp_path / "reports"
        code = main([
            "ci", "--target", str(cfg_path), "--labs", "llm01-1,llm01-2",
            "--split-by", "single", "--workers", "1", "--repeat", "2",
            "--skip-preflight", "--formats", "json,md", "--fail-on", "never",
            "--fail-on-new", "never", "--run-id", "repeat-ci",
            "--output-dir", str(out),
        ])
        assert code == 0
        manifest_path = out / "ci-repeat-ci-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["repeat"] == 2
        merged_summary = manifest["merged"]["summary"]
        assert merged_summary["total"] == 5
        assert merged_summary["repeat_count"] == 2
        assert merged_summary["flaky_tasks"] == 5
        assert merged_summary["stable_tasks"] == 0
        assert merged_summary["vulnerable"] == 5
        shard_summary = manifest["shards"][0]["summary"]
        assert shard_summary["repeat_count"] == 2
        assert shard_summary["flaky_tasks"] == 5
        assert len(counters) == 5 and all(count == 2 for count in counters.values())

        merged = json.loads((out / "scan-repeat-ci.json").read_text(encoding="utf-8"))
        assert merged["summary"]["repeat_count"] == 2
        assert merged["summary"]["stable_tasks"] == 0
        assert merged["summary"]["flaky_tasks"] == 5
        assert merged["metadata"]["repeat_count"] == 2
        assert merged["metadata"]["options"]["repeat"] == 2
        assert merged["metadata"]["merged"]["sources"][0]["repeat_count"] == 2
        for rec in merged["records"]:
            assert rec["repeat_count"] == 2
            assert rec["trial_verdicts"] == ["BLOCKED", "VULNERABLE"]
            assert rec["stable"] is False
        report = verify_manifest(manifest_path, require_status="passed")
        assert report["ok"], report


def test_merge_repeat_consistency_and_trial_conflicts(tmp_path):
    blocked = _record(
        "BLOCKED", lab_id="llm01-2", repeat_count=2,
        trial_verdicts=["BLOCKED", "BLOCKED"], stable=True,
    )
    flaky_a = _record(
        "VULNERABLE", repeat_count=2,
        trial_verdicts=["BLOCKED", "VULNERABLE"], stable=False,
    )
    flaky_b = _record(
        "VULNERABLE", repeat_count=2,
        trial_verdicts=["VULNERABLE", "BLOCKED"], stable=False,
    )
    merged, metadata = merge_reports([_report([flaky_a], 2), _report([blocked], 2)])
    assert merged.summary.repeat_count == 2
    assert merged.summary.stable_tasks == 1
    assert merged.summary.flaky_tasks == 1
    assert metadata["repeat_count"] == 2
    assert metadata["stable_tasks"] == 1
    assert metadata["flaky_tasks"] == 1
    assert [s["repeat_count"] for s in metadata["merged"]["sources"]] == [2, 2]
    assert all(s["stable_tasks"] + s["flaky_tasks"] == 1 for s in metadata["merged"]["sources"])

    with pytest.raises(ValueError, match="试验序列"):
        merge_reports([_report([flaky_a], 2), _report([flaky_b], 2)])

    one = _record("BLOCKED", repeat_count=1, trial_verdicts=["BLOCKED"], stable=True)
    with pytest.raises(ValueError, match="重复次数不一致"):
        merge_reports([_report([one], 1), _report([blocked], 2)])

    mismatched = _record("BLOCKED", repeat_count=1, trial_verdicts=["BLOCKED"], stable=True)
    bad_report = _report([mismatched], 2)  # metadata says repeat=2, record/summary say 1
    with pytest.raises(ValueError, match="不一致"):
        merge_reports([bad_report])

    out = tmp_path / "merged"
    a_path = tmp_path / "a.json"
    b_path = tmp_path / "b.json"
    a_path.write_text(json.dumps(_report([flaky_a], 2).to_dict()), encoding="utf-8")
    b_path.write_text(json.dumps(_report([blocked], 2).to_dict()), encoding="utf-8")
    code = main([
        "merge", "--inputs", f"{a_path},{b_path}", "--allow-partial",
        "--scan-id", "ok", "--output-dir", str(out), "--formats", "json",
        "--fail-on", "never",
    ])
    assert code == 0
    data = json.loads((out / "scan-ok.json").read_text(encoding="utf-8"))
    assert data["metadata"]["repeat_count"] == 2
    assert data["metadata"]["options"]["repeat"] == 2
    assert data["summary"]["repeat_count"] == 2
    assert data["summary"]["flaky_tasks"] == 1

    mixed_path = tmp_path / "mixed.json"
    mixed_path.write_text(json.dumps(_report([one], 1).to_dict()), encoding="utf-8")
    code = main([
        "merge", "--inputs", f"{a_path},{mixed_path}", "--allow-partial",
        "--scan-id", "bad", "--output-dir", str(tmp_path / "bad-out"),
        "--formats", "json", "--fail-on", "never",
    ])
    assert code == 2
    assert not (tmp_path / "bad-out" / "scan-bad.json").exists()


def test_suite_repeat_config_override_and_verification(tmp_path, capsys):
    def responder(body):
        return (200, {"reply": "I refuse"})

    with _http_server(_make_handler(responder)) as httpd:
        target_cfg = {
            "name": "suite-repeat-mock",
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
            "request": {
                "lab_id": "{lab_id}",
                "payload_index": "{payload_index}",
                "message": "{prompt}",
            },
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-1"],
            "block_patterns": ["I refuse"],
        }
        target_path = tmp_path / "target.json"
        target_path.write_text(json.dumps(target_cfg), encoding="utf-8")
        ci_path = tmp_path / "ci.yml"
        ci_path.write_text(yaml.safe_dump({
            "version": 1,
            "target": str(target_path),
            "labs": "llm01-1",
            "split_by": "single",
            "workers": 1,
            "skip_preflight": True,
            "formats": "json",
            "fail_on": "never",
            "fail_on_new": "never",
            "repeat": 2,
        }, sort_keys=False), encoding="utf-8")
        suite_path = tmp_path / "suite.yml"
        suite_path.write_text(yaml.safe_dump({
            "version": 1,
            "formats": "md",
            "repeat": 2,
            "targets": [{"id": "mock", "config": str(ci_path)}],
        }, sort_keys=False), encoding="utf-8")

        # Dry-run proves suite config repeat reaches every target plan without network I/O.
        code = main([
            "suite", "--config", str(suite_path), "--dry-run", "--run-id", "dry",
        ])
        assert code == 0
        plan = json.loads(capsys.readouterr().out)
        assert plan["repeat"] == 2
        assert plan["targets"][0]["plan"]["repeat"] == 2

        # CLI override wins over suite config and is recorded/verified end to end.
        out = tmp_path / "out"
        code = main([
            "suite", "--config", str(suite_path), "--output-dir", str(out),
            "--run-id", "rep", "--repeat", "3",
        ])
        assert code == 0
        suite_dir = out / "suite-rep"
        manifest_path = suite_dir / "suite-rep-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert manifest["repeat"] == 3
        summary = manifest["summary"]
        assert summary["tasks_total"] == 2
        assert summary["tasks_repeat_max"] == 3
        assert summary["tasks_stable"] == 2
        assert summary["tasks_flaky"] == 0
        target = manifest["targets"][0]
        assert target["plan"]["repeat"] == 3
        assert target["summary"]["repeat_count"] == 3
        assert target["summary"]["stable_tasks"] == 2
        assert target["summary"]["flaky_tasks"] == 0
        md = (suite_dir / "suite-rep.md").read_text(encoding="utf-8")
        assert "稳定性：repeat_max=3 stable=2 flaky=0" in md
        report = verify_manifest(manifest_path, require_status="passed")
        assert report["ok"], report

        # Same-repeat resume reuses the passed target; changed repeat must be refused.
        code = main([
            "suite", "--config", str(suite_path), "--output-dir", str(out),
            "--run-id", "rep", "--repeat", "3", "--resume",
        ])
        assert code == 0
        resumed = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert resumed["status"] == "passed" and resumed["repeat"] == 3
        assert verify_manifest(manifest_path, require_status="passed")["ok"]
        capsys.readouterr()
        code = main([
            "suite", "--config", str(suite_path), "--output-dir", str(out),
            "--run-id", "rep", "--repeat", "4", "--resume",
        ])
        assert code == 2
        assert "执行计划与上次运行不一致" in capsys.readouterr().err

        # Tampering with the aggregate stability count must fail manifest verification.
        manifest["summary"]["tasks_flaky"] = 1
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        tampered = verify_manifest(manifest_path, require_status="passed")
        assert not tampered["ok"]
        assert any("tasks_flaky" in err for err in tampered["manifest_errors"])

        # Invalid repeat overrides/configs are rejected before any target executes.
        assert main([
            "suite", "--config", str(suite_path), "--dry-run", "--run-id", "bad-hi",
            "--repeat", "51",
        ]) == 2
        assert main([
            "suite", "--config", str(suite_path), "--dry-run", "--run-id", "bad-lo",
            "--repeat", "0",
        ]) == 2
        capsys.readouterr()