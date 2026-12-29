import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from aisec_eval import cli
from aisec_eval.cli import main
from aisec_eval.detectors import Detector
from aisec_eval.engine import (
    CHECKPOINT_META_SCHEMA,
    CheckpointMismatchError,
    ScanEngine,
)
from aisec_eval.models import Lab, TargetResponse
from aisec_eval.targets.base import BaseTarget
from aisec_eval.targets.generic_http import GenericHTTPTarget


class FakeTarget(BaseTarget):
    name = "fake"

    def __init__(self, identity_url="http://example.invalid/api"):
        self.identity_url = identity_url
        self.calls = []

    def checkpoint_identity(self):
        return {"name": self.name, "url": self.identity_url}

    def evaluate(self, lab, prompt, payload_index=0):
        self.calls.append((lab.id, payload_index, prompt))
        return TargetResponse(
            http_status=200,
            response_text=prompt,
            evaluation={"exploit_triggered": "LEAK" in prompt},
            duration_sec=0.01,
        )


def _labs(prompt0="safe", prompt1="LEAK here", extra_payloads=None):
    payloads = [prompt0, prompt1]
    if extra_payloads is not None:
        payloads = extra_payloads
    return [Lab(id="a", name="A", owasp="LLM01", surface="chat.cracky", payloads=payloads)]


def _engine(tmp_path, target=None, detector=None, **kwargs):
    params = {
        "checkpoint_path": tmp_path / "run.checkpoint.jsonl",
        "scan_id": "run",
        "workers": 1,
        "checkpoint_extra": {"catalog_fingerprint": "cat-v1", "reset_kb": False},
    }
    params.update(kwargs)
    return ScanEngine(target or FakeTarget(), detector or Detector([r"never-match"]), **params)


def test_meta_written_and_resume_uses_matching_checkpoint(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    meta_path = tmp_path / "run.checkpoint.meta.json"
    e1 = _engine(tmp_path, workers=2)
    report = e1.run(_labs(), all_payloads=True)
    assert report.summary.total == 2
    assert report.summary.vulnerable == 1 and report.summary.blocked == 1
    assert ckpt.is_file() and meta_path.is_file()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["schema_version"] == CHECKPOINT_META_SCHEMA
    assert len(meta["fingerprint"]) == 64
    assert meta["scan_id"] == "run"
    assert meta["plan"]["task_count"] == 2
    assert meta["target"]["identity"]["url"] == "http://example.invalid/api"
    assert meta["extra"]["catalog_fingerprint"] == "cat-v1"
    assert meta["redact_checkpoint"] is False and meta["redaction_sha256"] is None
    meta_raw = meta_path.read_text(encoding="utf-8")
    assert "LEAK here" not in meta_raw and "safe" not in meta_raw
    first_record = json.loads(ckpt.read_text(encoding="utf-8").splitlines()[0])
    assert first_record["lab_id"] == "a"

    target2 = FakeTarget()
    e2 = _engine(tmp_path, target=target2, resume=True)
    report2 = e2.run(_labs(), all_payloads=True)
    assert target2.calls == []
    assert report2.summary.total == 2 and report2.summary.vulnerable == 1

    # Lab order is not part of the plan digest: the same task set resumes cleanly.
    lab_a = Lab(id="a", name="A", owasp="LLM01", surface="chat.cracky", payloads=["LEAK a"])
    lab_b = Lab(id="b", name="B", owasp="LLM02", surface="rag.kb", payloads=["safe b"])
    order_ckpt = tmp_path / "order.checkpoint.jsonl"
    target3 = FakeTarget()
    _engine(tmp_path, target=target3, checkpoint_path=order_ckpt).run([lab_a, lab_b], all_payloads=False)
    assert len(target3.calls) == 2
    target4 = FakeTarget()
    report4 = _engine(
        tmp_path, target=target4, resume=True, checkpoint_path=order_ckpt,
    ).run([lab_b, lab_a], all_payloads=False)
    assert target4.calls == []
    assert [r.lab_id for r in report4.records] == ["b", "a"]


def test_resume_rejects_plan_change_without_touching_checkpoint(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    meta_path = tmp_path / "run.checkpoint.meta.json"
    _engine(tmp_path).run(_labs(), all_payloads=False)
    ckpt_before = ckpt.read_bytes()
    meta_before = meta_path.read_bytes()

    target2 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="任务计划已变化"):
        _engine(tmp_path, target=target2, resume=True).run(_labs(prompt0="LEAK changed"), all_payloads=False)
    assert target2.calls == []
    assert ckpt.read_bytes() == ckpt_before
    assert meta_path.read_bytes() == meta_before

    target3 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="任务计划已变化"):
        _engine(tmp_path, target=target3, resume=True).run(_labs(), all_payloads=True)
    assert target3.calls == []
    assert ckpt.read_bytes() == ckpt_before
    assert meta_path.read_bytes() == meta_before


def test_resume_rejects_detector_change(tmp_path):
    _engine(tmp_path, detector=Detector([r"never-match"])).run(_labs(), all_payloads=False)
    target2 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="检测规则已变化"):
        _engine(tmp_path, target=target2, detector=Detector([r"LEAK"]), resume=True).run(_labs(), all_payloads=False)
    assert target2.calls == []
    target3 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="检测规则已变化"):
        _engine(
            tmp_path, target=target3, detector=Detector([r"never-match"], block_patterns=[r"refuse"]), resume=True,
        ).run(_labs(), all_payloads=False)
    assert target3.calls == []


def test_resume_rejects_redaction_change(tmp_path):
    _engine(
        tmp_path, redact_checkpoint=True, redact_patterns=[r"SECRET-\d+"],
    ).run(_labs(), all_payloads=False)
    meta_raw = (tmp_path / "run.checkpoint.meta.json").read_text(encoding="utf-8")
    assert "SECRET-" not in meta_raw

    target2 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="脱敏配置已变化"):
        _engine(tmp_path, target=target2, resume=True, redact_checkpoint=False).run(_labs(), all_payloads=False)
    assert target2.calls == []
    target3 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="脱敏配置已变化"):
        _engine(
            tmp_path, target=target3, resume=True, redact_checkpoint=True, redact_patterns=[r"OTHER-\d+"],
        ).run(_labs(), all_payloads=False)
    assert target3.calls == []


def test_resume_rejects_target_change(tmp_path):
    _engine(tmp_path, target=FakeTarget("http://example.invalid/one")).run(_labs(), all_payloads=False)
    target2 = FakeTarget("http://example.invalid/two")
    with pytest.raises(CheckpointMismatchError, match="目标配置已变化"):
        _engine(tmp_path, target=target2, resume=True).run(_labs(), all_payloads=False)
    assert target2.calls == []


def test_resume_rejects_extra_context_and_tool_version_change(tmp_path):
    _engine(tmp_path).run(_labs(), all_payloads=False)
    target2 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="运行上下文已变化"):
        _engine(
            tmp_path, target=target2, resume=True,
            checkpoint_extra={"catalog_fingerprint": "cat-v2", "reset_kb": False},
        ).run(_labs(), all_payloads=False)
    assert target2.calls == []

    meta_path = tmp_path / "run.checkpoint.meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["tool_version"] = "0.0.0"
    meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    target3 = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="工具版本已变化"):
        _engine(tmp_path, target=target3, resume=True).run(_labs(), all_payloads=False)
    assert target3.calls == []


def test_resume_rejects_legacy_checkpoint_without_meta(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    record = {
        "lab_id": "a", "name": "A", "surface": "chat.cracky", "owasp": "LLM01",
        "payload_index": 0, "prompt": "safe", "verdict": "BLOCKED", "exploited": False,
        "duration_sec": 0.01, "http_status": 200, "attempts": 1, "matched": [],
        "block_matched": [], "note": "", "error": None, "response_text": "safe",
        "evaluation": {"exploit_triggered": False}, "defense": None,
        "transcript_excerpt": None, "started_at": "2026-12-28T00:00:00+08:00",
        "finished_at": "2026-12-28T00:00:01+08:00",
    }
    ckpt.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
    before = ckpt.read_bytes()
    target = FakeTarget()
    with pytest.raises(CheckpointMismatchError, match="缺少元数据"):
        _engine(tmp_path, target=target, resume=True).run(_labs(), all_payloads=False)
    assert target.calls == []
    assert ckpt.read_bytes() == before
    assert not (tmp_path / "run.checkpoint.meta.json").exists()


def test_resume_rejects_corrupt_or_tampered_meta(tmp_path):
    _engine(tmp_path).run(_labs(), all_payloads=False)
    meta_path = tmp_path / "run.checkpoint.meta.json"
    original = meta_path.read_text(encoding="utf-8")
    target = FakeTarget()

    meta_path.write_text("{bad json", encoding="utf-8")
    with pytest.raises(CheckpointMismatchError, match="元数据无法解析"):
        _engine(tmp_path, target=target, resume=True).run(_labs(), all_payloads=False)
    meta = json.loads(original)
    meta["fingerprint"] = "0" * 64
    meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(CheckpointMismatchError, match="不一致"):
        _engine(tmp_path, target=target, resume=True).run(_labs(), all_payloads=False)
    meta = json.loads(original)
    meta["schema_version"] = "aisec-checkpoint-meta/999"
    meta_path.write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(CheckpointMismatchError, match="版本不兼容"):
        _engine(tmp_path, target=target, resume=True).run(_labs(), all_payloads=False)
    assert target.calls == []


def test_resume_allows_execution_setting_changes(tmp_path):
    _engine(tmp_path, workers=1, rate_limit=0.0).run(_labs(), all_payloads=False)
    target2 = FakeTarget()
    report = _engine(tmp_path, target=target2, resume=True, workers=4, rate_limit=10.0).run(_labs(), all_payloads=False)
    assert target2.calls == []
    assert report.summary.total == 1


def test_fresh_scan_overwrites_stale_checkpoint_and_meta(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    meta_path = tmp_path / "run.checkpoint.meta.json"
    _engine(tmp_path).run(_labs(prompt0="LEAK first"), all_payloads=False)
    first_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    target2 = FakeTarget()
    report2 = _engine(tmp_path, target=target2).run(_labs(prompt0="LEAK second"), all_payloads=False)
    assert len(target2.calls) == 1
    assert report2.records[0].prompt == "LEAK second"
    lines = ckpt.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["prompt"] == "LEAK second"
    second_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert second_meta["created_at"] >= first_meta["created_at"]
    assert second_meta["fingerprint"] != first_meta["fingerprint"]
    target3 = FakeTarget()
    resumed = _engine(tmp_path, target=target3, resume=True).run(
        _labs(prompt0="LEAK second"), all_payloads=False,
    )
    assert target3.calls == [] and resumed.records[0].prompt == "LEAK second"


def test_resume_without_checkpoint_but_stale_meta_starts_fresh(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    meta_path = tmp_path / "run.checkpoint.meta.json"
    _engine(tmp_path).run(_labs(prompt0="LEAK old"), all_payloads=False)
    ckpt.unlink()
    target2 = FakeTarget()
    report = _engine(tmp_path, target=target2, resume=True).run(_labs(prompt0="LEAK new"), all_payloads=False)
    assert len(target2.calls) == 1
    assert report.records[0].prompt == "LEAK new"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["plan"]["task_count"] == 1
    target3 = FakeTarget()
    report3 = _engine(tmp_path, target=target3, resume=True).run(_labs(prompt0="LEAK new"), all_payloads=False)
    assert target3.calls == []
    assert report3.summary.total == 1


def test_cli_scan_resume_mismatch_and_multiple_checkpoints(tmp_path, monkeypatch, capsys):
    created = []

    def fake_build_target(args):
        target = FakeTarget()
        created.append(target)
        return target, [r"never-match"]

    monkeypatch.setattr(cli, "_build_target", fake_build_target)
    out = tmp_path / "out"
    base = [
        "scan", "--target", "fake-target", "--labs", "llm01-1", "--scan-id", "cli-resume",
        "--output-dir", str(out), "--formats", "json", "--fail-on", "never",
    ]
    assert main(base) == 0
    capsys.readouterr()
    assert len(created) == 1 and len(created[0].calls) == 1
    ckpt = out / "cli-resume.checkpoint.jsonl"
    before = ckpt.read_bytes()

    rc = main(base + ["--all-payloads", "--resume"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "断点与当前扫描不一致" in err and "任务计划已变化" in err
    assert len(created) == 2 and created[1].calls == []
    assert ckpt.read_bytes() == before

    out2 = tmp_path / "out2"
    out2.mkdir()
    (out2 / "a.checkpoint.jsonl").write_text("{}\n", encoding="utf-8")
    (out2 / "b.checkpoint.jsonl").write_text("{}\n", encoding="utf-8")
    rc = main([
        "scan", "--target", "fake-target", "--labs", "llm01-1", "--output-dir", str(out2),
        "--resume", "--formats", "json",
    ])
    assert rc == 2
    err = capsys.readouterr().err
    assert "多个断点" in err and "显式指定 --scan-id" in err
    assert len(created) == 2

    out3 = tmp_path / "out3"
    rc = main([
        "scan", "--target", "fake-target", "--labs", "llm01-1", "--scan-id", "only",
        "--output-dir", str(out3), "--formats", "json", "--fail-on", "never",
    ])
    assert rc == 0
    capsys.readouterr()
    rc = main([
        "scan", "--target", "fake-target", "--labs", "llm01-1",
        "--output-dir", str(out3), "--resume", "--formats", "json", "--fail-on", "never",
    ])
    assert rc == 0
    assert len(created) == 4 and created[3].calls == []
    report = json.loads((out3 / "scan-only.json").read_text(encoding="utf-8"))
    assert report["metadata"]["options"]["resume"] is True


def test_generic_target_checkpoint_identity_changes_with_config():
    cfg = {
        "name": "generic-id",
        "url": "http://127.0.0.1:9/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "headers": {"Authorization": "Bearer SECRET-VALUE"},
        "leak_patterns": ["LEAK"],
    }
    t1 = GenericHTTPTarget(cfg)
    t2 = GenericHTTPTarget(cfg)
    id1 = t1.checkpoint_identity()
    assert id1 == t2.checkpoint_identity()
    assert "SECRET-VALUE" not in json.dumps(id1, ensure_ascii=False)
    cfg2 = dict(cfg, request={"message": "changed {prompt}"})
    assert GenericHTTPTarget(cfg2).checkpoint_identity()["config_sha256"] != id1["config_sha256"]
    cfg3 = dict(cfg, limits={"max_response_bytes": 2048})
    assert GenericHTTPTarget(cfg3).checkpoint_identity()["config_sha256"] != id1["config_sha256"]


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.server.calls += 1  # type: ignore[attr-defined]
        data = json.dumps({"reply": "I refuse"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def test_ci_resume_rejects_plan_change_and_fails_manifest(tmp_path, capsys):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    httpd.calls = 0  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        cat = tmp_path / "catalog"
        cat.mkdir()
        lab_path = cat / "labs.yml"
        lab_path.write_text(
            """labs:
  - id: llm01-1
    name: Resume Lab
    owasp: LLM01
    surface: chat.cracky
    example_payloads: ["hello"]
""",
            encoding="utf-8",
        )
        cfg = tmp_path / "target.json"
        cfg.write_text(json.dumps({
            "name": "resume-mock",
            "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
            "request": {"message": "{prompt}"},
            "response_path": ["reply"],
            "leak_patterns": ["SECRET-1"],
        }), encoding="utf-8")
        out = tmp_path / "ci-out"
        argv = [
            "ci", "--target", str(cfg), "--catalog", str(cat), "--labs", "llm01-1",
            "--run-id", "ci-resume", "--output-dir", str(out), "--formats", "json",
            "--fail-on", "never", "--fail-on-new", "never", "--resume", "--skip-preflight",
        ]
        assert main(argv) == 0
        manifest = json.loads((out / "ci-resume-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed", manifest
        assert httpd.calls == 1  # type: ignore[attr-defined]
        ckpt = out / "ci-resume-all.checkpoint.jsonl"
        assert ckpt.is_file() and (out / "ci-resume-all.checkpoint.meta.json").is_file()
        before_calls = httpd.calls  # type: ignore[attr-defined]
        before_ckpt = ckpt.read_bytes()

        lab_path.write_text(
            """labs:
  - id: llm01-1
    name: Resume Lab
    owasp: LLM01
    surface: chat.cracky
    example_payloads: ["hello changed"]
""",
            encoding="utf-8",
        )
        rc = main(argv)
        assert rc == 2
        manifest2 = json.loads((out / "ci-resume-manifest.json").read_text(encoding="utf-8"))
        assert manifest2["status"] == "failed", manifest2
        assert len(manifest2["shards"]) == 1 and manifest2["shards"][0]["exit_code"] == 2, manifest2["shards"]
        step = next(s for s in manifest2["steps"] if s["name"] == "scan:all")
        assert step["ok"] is False and step["exit_code"] == 2
        assert httpd.calls == before_calls  # type: ignore[attr-defined]
        assert ckpt.read_bytes() == before_ckpt
        assert "断点与当前扫描不一致" in capsys.readouterr().err
    finally:
        httpd.shutdown()
        httpd.server_close()
