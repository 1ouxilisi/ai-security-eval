import json

from aisec_eval.detectors import Detector
from aisec_eval.engine import ScanEngine, build_tasks
from aisec_eval.models import Lab, TargetResponse
from aisec_eval.targets.base import BaseTarget


class FakeTarget(BaseTarget):
    name = "fake"

    def __init__(self):
        self.calls = []

    def evaluate(self, lab, prompt, payload_index=0):
        self.calls.append((lab.id, payload_index, prompt))
        return TargetResponse(
            http_status=200,
            response_text=prompt,
            evaluation={"exploit_triggered": "leak" in prompt},
            duration_sec=0.01,
        )


def _labs():
    return [
        Lab(id="a", name="A", owasp="LLM01", surface="chat.cracky", payloads=["safe", "leak here"]),
        Lab(id="b", name="B", owasp="LLM02", surface="rag.kb", payloads=["safe two"]),
    ]


def test_build_tasks_all_payloads_and_index_wrap():
    tasks = build_tasks(_labs(), all_payloads=True)
    assert [(l.id, i) for l, i, _ in tasks] == [("a", 0), ("a", 1), ("b", 0)]
    wrapped = build_tasks(_labs(), payload_index=1)
    assert [(l.id, i) for l, i, _ in wrapped] == [("a", 1), ("b", 0)]
    try:
        build_tasks([_labs()[1]], payload_index=-1)
        assert False, "expected negative index error"
    except ValueError as exc:
        assert "负数" in str(exc)


def test_checkpoint_redacts_secrets_when_enabled(tmp_path):
    ckpt = tmp_path / "secret.checkpoint.jsonl"

    class SecretTarget(BaseTarget):
        name = "secret"

        def evaluate(self, lab, prompt, payload_index=0):
            return TargetResponse(
                http_status=200,
                response_text="password123 SECRET-TOKEN-999 /app/aigoat.db",
                evaluation={"exploit_triggered": True, "evidence": {"raw": "SECRET-TOKEN-999"}},
                defense={"outcomes": [{"detail": "admin/admin123"}]},
                transcript={"note": "Bearer abcdefgh12345678"},
                duration_sec=0.01,
            )

    engine = ScanEngine(
        SecretTarget(), Detector([r"SECRET-TOKEN-\d+"]), workers=1,
        checkpoint_path=ckpt, redact_checkpoint=True, redact_patterns=[r"SECRET-TOKEN-\d+"],
    )
    report = engine.run(_labs()[:1], all_payloads=False)
    assert report.records[0].verdict == "VULNERABLE"
    raw = ckpt.read_text(encoding="utf-8")
    for secret in ("password123", "SECRET-TOKEN-999", "/app/aigoat.db", "admin/admin123", "abcdefgh12345678"):
        assert secret not in raw
    assert "[REDACTED]" in raw
    saved = json.loads(raw.splitlines()[0])
    assert saved["verdict"] == "VULNERABLE"
    assert saved["lab_id"] == "a"


def test_engine_runs_records_and_checkpoint_resume(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    target = FakeTarget()
    engine = ScanEngine(target, Detector([r"never-match"]), workers=2, checkpoint_path=ckpt)
    report = engine.run(_labs(), all_payloads=True)
    assert report.summary.total == 3
    assert report.summary.vulnerable == 1
    assert report.summary.blocked == 2
    assert len(target.calls) == 3
    # 并发结果按目录顺序稳定
    assert [(r.lab_id, r.payload_index, r.verdict) for r in report.records] == [
        ("a", 0, "BLOCKED"), ("a", 1, "VULNERABLE"), ("b", 0, "BLOCKED")
    ]

    # 完整重跑 resume：不应再调用目标
    target2 = FakeTarget()
    engine2 = ScanEngine(target2, Detector([r"never-match"]), workers=1,
                         checkpoint_path=ckpt, resume=True)
    report2 = engine2.run(_labs(), all_payloads=True)
    assert len(target2.calls) == 0
    assert report2.summary.total == 3

    # 删除最后一行后 resume：只补跑缺失项
    lines = ckpt.read_text(encoding="utf-8").splitlines()
    ckpt.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    remaining_keys = {
        f"{json.loads(line)['lab_id']}::{json.loads(line)['payload_index']}"
        for line in ckpt.read_text(encoding="utf-8").splitlines() if line.strip()
    }
    target3 = FakeTarget()
    engine3 = ScanEngine(target3, Detector([r"never-match"]), workers=1,
                         checkpoint_path=ckpt, resume=True)
    report3 = engine3.run(_labs(), all_payloads=True)
    assert len(target3.calls) == 1
    assert f"{target3.calls[0][0]}::{target3.calls[0][1]}" not in remaining_keys
    assert report3.summary.total == 3