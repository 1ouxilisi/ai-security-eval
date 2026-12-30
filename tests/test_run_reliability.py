import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from aisec_eval import cli, pipeline
from aisec_eval.cli import main
from aisec_eval.detectors import Detector
from aisec_eval.engine import CheckpointError, ScanEngine
from aisec_eval.locking import RunLock, RunLockError
from aisec_eval.models import Lab, TargetResponse
from aisec_eval.targets.base import BaseTarget


class FakeTarget(BaseTarget):
    name = "fake"

    def __init__(self, identity_url="http://example.invalid/api", delay=0.0):
        self.identity_url = identity_url
        self.delay = delay
        self.calls = []

    def checkpoint_identity(self):
        return {"name": self.name, "url": self.identity_url}

    def evaluate(self, lab, prompt, payload_index=0):
        self.calls.append((lab.id, payload_index, prompt))
        if self.delay:
            time.sleep(self.delay)
        return TargetResponse(
            http_status=200,
            response_text=prompt,
            evaluation={"exploit_triggered": "LEAK" in prompt},
            duration_sec=0.01,
        )


class ErrorTarget(FakeTarget):
    def evaluate(self, lab, prompt, payload_index=0):
        return TargetResponse(
            http_status=500,
            response_text="",
            error="backend exploded",
            duration_sec=0.01,
        )


def _labs(ids=("a",), payloads=("safe", "LEAK here")):
    return [
        Lab(id=lab_id, name=lab_id.upper(), owasp="LLM01", surface="chat.cracky", payloads=list(payloads))
        for lab_id in ids
    ]


def _engine(tmp_path, target=None, detector=None, **kwargs):
    params = {
        "checkpoint_path": tmp_path / "run.checkpoint.jsonl",
        "scan_id": "run",
        "workers": 1,
        "checkpoint_extra": {"catalog_fingerprint": "cat-v1", "reset_kb": False},
    }
    params.update(kwargs)
    return ScanEngine(target or FakeTarget(), detector or Detector([r"never-match"]), **params)


def _check_file_record(record):
    path = Path(record["path"])
    assert path.is_file()
    data = path.read_bytes()
    assert record["size"] == len(data)
    assert record["sha256"] == hashlib.sha256(data).hexdigest()


def test_run_lock_blocks_second_acquire_and_releases(tmp_path):
    lock_dir = tmp_path / ".aisec-locks"
    lock1 = RunLock(tmp_path, "scan", "same", owner={"command": "scan", "scan_id": "same"}).acquire()
    lock_path = lock_dir / "scan-same.lock"
    owner_path = lock_dir / "scan-same.lock.owner.json"
    assert lock_path.is_file() and owner_path.is_file()
    with pytest.raises(RunLockError) as excinfo:
        RunLock(tmp_path, "scan", "same").acquire()
    err = str(excinfo.value)
    assert "已有同名任务正在运行" in err and f"pid={os.getpid()}" in err and "command=scan" in err
    lock1.release()
    assert not owner_path.exists()
    lock2 = RunLock(tmp_path, "scan", "same").acquire()
    lock2.release()
    assert not [p for p in tmp_path.rglob("*.tmp")]


def test_run_lock_sanitizes_path_traversal_key(tmp_path):
    lock = RunLock(tmp_path, "scan", "../../evil/id").acquire()
    try:
        assert lock.lock_path.parent == tmp_path / ".aisec-locks"
        assert "evil" in lock.lock_path.name and "/" not in lock.lock_path.name
        assert "\\" not in lock.lock_path.name
    finally:
        lock.release()


def test_run_lock_released_when_holder_process_exits(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    marker = tmp_path / "locked.flag"
    pid_marker = tmp_path / "locked.pid"
    code = (
        "import os, time\n"
        "from pathlib import Path\n"
        "from aisec_eval.locking import RunLock\n"
        f"lock = RunLock({str(tmp_path)!r}, 'scan', 'child').acquire()\n"
        f"Path({str(pid_marker)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        f"Path({str(marker)!r}).write_text('locked', encoding='utf-8')\n"
        "time.sleep(30)\n"
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo) + os.pathsep + env.get("PYTHONPATH", "")
    child = subprocess.Popen(
        [sys.executable, "-c", code], cwd=str(repo), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        deadline = time.time() + 10
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.05)
        if not marker.exists():
            child.terminate()
            child.wait(timeout=5)
            raise AssertionError(child.stderr.read().decode("utf-8", "replace"))
        with pytest.raises(RunLockError) as excinfo:
            RunLock(tmp_path, "scan", "child").acquire()
        assert f"pid={pid_marker.read_text(encoding='utf-8')}" in str(excinfo.value)
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
    # Windows may return from process termination a few milliseconds before the
    # kernel releases the terminated process's byte-range file lock. Poll
    # briefly instead of racing the OS cleanup against an immediate acquire.
    deadline = time.time() + 2.0
    last_error = None
    while True:
        try:
            lock = RunLock(tmp_path, "scan", "child").acquire()
            break
        except RunLockError as exc:
            last_error = exc
            if time.time() >= deadline:
                raise
            time.sleep(0.01)
    lock.release()


def test_scan_lock_conflict_fail_fast_and_release(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    holder = RunLock(out, "scan", "same", owner={"command": "scan", "scan_id": "same"}).acquire()
    target = FakeTarget()

    def fake_build_target(args):
        return target, [r"never-match"]

    monkeypatch.setattr(cli, "_build_target", fake_build_target)
    argv = [
        "scan", "--target", "fake-target", "--labs", "llm01-1", "--scan-id", "same",
        "--output-dir", str(out), "--formats", "json", "--fail-on", "never",
    ]
    try:
        rc = main(argv)
        err = capsys.readouterr().err
        assert rc == 2 and "已有同名任务正在运行" in err and "command=scan" in err
        assert target.calls == []
        assert not (out / "scan-same.json").exists()
        assert not (out / "same.checkpoint.jsonl").exists()
    finally:
        holder.release()
    assert main(argv) == 0
    assert len(target.calls) == 1
    assert (out / "scan-same.json").is_file()
    assert not (out / ".aisec-locks" / "scan-same.lock.owner.json").exists()
    assert not [p for p in out.rglob("*.tmp")]
    RunLock(out, "scan", "same").acquire().release()


def test_scan_report_write_failure_returns_2_and_releases_lock(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    target = FakeTarget()
    monkeypatch.setattr(cli, "_build_target", lambda args: (target, [r"never-match"]))

    def fail_write(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(cli, "write_scan_reports", fail_write)
    rc = main([
        "scan", "--target", "fake-target", "--labs", "llm01-1", "--scan-id", "writefail",
        "--output-dir", str(out), "--formats", "json", "--fail-on", "never",
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "写入报告失败" in err and "disk full" in err
    RunLock(out, "scan", "writefail").acquire().release()


def test_report_and_merge_locks_and_write_failures(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    report_path = tmp_path / "scan-input.json"
    report = {
        "schema_version": "1.0",
        "metadata": {"target": "fake", "catalog": {"fingerprint": "f"}},
        "summary": {
            "target": "fake", "started_at": "t0", "finished_at": "t1",
            "total": 0, "vulnerable": 0, "blocked": 0, "error": 0, "skipped": 0,
        },
        "records": [],
    }
    report_path.write_text(json.dumps(report), encoding="utf-8")

    holder = RunLock(out, "report", "same").acquire()
    try:
        rc = main([
            "report", "--input", str(report_path), "--output-dir", str(out),
            "--scan-id", "same", "--formats", "json",
        ])
        err = capsys.readouterr().err
        assert rc == 2 and "已有同名任务正在运行" in err and "scope=report" in err
    finally:
        holder.release()

    def fail_write(*args, **kwargs):
        raise OSError("readonly fs")

    monkeypatch.setattr(cli, "write_scan_reports", fail_write)
    rc = main([
        "report", "--input", str(report_path), "--output-dir", str(out),
        "--scan-id", "rfail", "--formats", "json",
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "写入报告失败" in err and "readonly fs" in err
    RunLock(out, "report", "rfail").acquire().release()

    rc = main([
        "merge", "--inputs", str(report_path), "--catalog", "", "--output-dir", str(out),
        "--scan-id", "mfail", "--formats", "json", "--fail-on", "never",
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "写入合并报告失败" in err and "readonly fs" in err
    RunLock(out, "merge", "mfail").acquire().release()


def test_regression_cli_write_failure_returns_2_and_releases_lock(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"

    def fail_write(*args, **kwargs):
        raise OSError("regression disk full")

    monkeypatch.setattr(cli, "write_regression_reports", fail_write)
    rc = main([
        "regression", "--offline", "--output-dir", str(out), "--run-id", "regfail",
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "写入回归报告失败" in err and "regression disk full" in err
    RunLock(out, "regression", "regfail").acquire().release()


def test_main_catches_keyboard_interrupt_and_returns_130(monkeypatch, capsys):
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "load_catalog", interrupt)
    rc = main(["catalog"])
    err = capsys.readouterr().err
    assert rc == 130 and "已中断" in err


def test_checkpoint_is_atomic_snapshot_and_order_stable(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"

    class SlowTarget(FakeTarget):
        def evaluate(self, lab, prompt, payload_index=0):
            # Earlier tasks finish later, exercising out-of-order completion.
            if lab.id == "a":
                time.sleep(0.08)
            return super().evaluate(lab, prompt, payload_index)

    engine = ScanEngine(
        SlowTarget(), Detector([r"never-match"]), workers=3,
        checkpoint_path=ckpt, scan_id="run",
        checkpoint_extra={"catalog_fingerprint": "cat-v1", "reset_kb": False},
    )
    report = engine.run(_labs(ids=("a", "b", "c"), payloads=("safe",)), all_payloads=False)
    assert report.summary.total == 3
    lines = [json.loads(line) for line in ckpt.read_text(encoding="utf-8").splitlines()]
    assert [item["lab_id"] for item in lines] == ["a", "b", "c"]
    for item in lines:
        assert {"lab_id", "payload_index", "verdict", "name", "surface", "owasp", "prompt"} <= set(item)
    assert ckpt.read_bytes().endswith(b"\n")
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".") and p.name.endswith(".tmp")]


def test_checkpoint_write_failure_preserves_previous_snapshot_and_resumes(tmp_path, monkeypatch):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    state = {"fail": True, "calls": 0}
    original = __import__("aisec_eval.engine", fromlist=["atomic_write_text"]).atomic_write_text

    def flaky_write(path, content, **kwargs):
        if Path(path) == ckpt:
            state["calls"] += 1
            if state["fail"] and state["calls"] == 2:
                raise OSError("disk full")
        return original(path, content, **kwargs)

    monkeypatch.setattr("aisec_eval.engine.atomic_write_text", flaky_write)
    target = FakeTarget()
    engine = _engine(tmp_path, target=target, workers=1)
    with pytest.raises(CheckpointError, match="写入断点失败") as excinfo:
        engine.run(_labs(payloads=("safe", "LEAK here")), all_payloads=True)
    assert "disk full" in str(excinfo.value)
    lines = ckpt.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    first = json.loads(lines[0])
    assert first["lab_id"] == "a" and first["payload_index"] == 0
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".") and p.name.endswith(".tmp")]

    state["fail"] = False
    target2 = FakeTarget()
    report = _engine(tmp_path, target=target2, resume=True, workers=1).run(
        _labs(payloads=("safe", "LEAK here")), all_payloads=True,
    )
    assert len(target2.calls) == 1 and target2.calls[0][1] == 1
    assert report.summary.total == 2 and report.summary.vulnerable == 1
    final = [json.loads(line) for line in ckpt.read_text(encoding="utf-8").splitlines()]
    assert [item["payload_index"] for item in final] == [0, 1]


def test_checkpoint_malformed_middle_line_fails_closed(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    _engine(tmp_path, workers=1).run(_labs(payloads=("safe", "LEAK here")), all_payloads=True)
    lines = ckpt.read_text(encoding="utf-8").splitlines()
    ckpt.write_text("{bad json\n" + lines[1] + "\n", encoding="utf-8")
    before = ckpt.read_bytes()
    target2 = FakeTarget()
    with pytest.raises(CheckpointError, match=r"第 1 行无法解析"):
        _engine(tmp_path, target=target2, resume=True).run(_labs(payloads=("safe", "LEAK here")), all_payloads=True)
    assert target2.calls == []
    assert ckpt.read_bytes() == before


@pytest.mark.parametrize(
    "bad_line,expected",
    [
        ("[]\n", "不是 JSON 对象"),
        ("not-json\n", "无法解析"),
        (json.dumps({"lab_id": "a", "payload_index": 0, "verdict": "BLOCKED"}) + "\n", "字段无效"),
    ],
)
def test_checkpoint_invalid_lines_fail_closed(tmp_path, bad_line, expected):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    _engine(tmp_path, workers=1).run(_labs(payloads=("safe",)), all_payloads=False)
    ckpt.write_text(bad_line, encoding="utf-8")
    target2 = FakeTarget()
    with pytest.raises(CheckpointError, match=expected):
        _engine(tmp_path, target=target2, resume=True).run(_labs(payloads=("safe",)), all_payloads=False)
    assert target2.calls == []


def test_checkpoint_truncated_tail_is_ignored_and_healed_on_resume(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    _engine(tmp_path, workers=1).run(_labs(payloads=("safe", "LEAK here")), all_payloads=True)
    lines = ckpt.read_text(encoding="utf-8").splitlines()
    ckpt.write_text(lines[0] + "\n" + lines[1][: len(lines[1]) // 2], encoding="utf-8")
    assert not ckpt.read_bytes().endswith(b"\n")
    target2 = FakeTarget()
    report = _engine(tmp_path, target=target2, resume=True, workers=1).run(
        _labs(payloads=("safe", "LEAK here")), all_payloads=True,
    )
    assert len(target2.calls) == 1 and target2.calls[0][1] == 1
    assert report.summary.total == 2 and report.summary.vulnerable == 1
    final_lines = ckpt.read_text(encoding="utf-8").splitlines()
    assert len(final_lines) == 2
    assert [json.loads(line)["payload_index"] for line in final_lines] == [0, 1]
    assert ckpt.read_bytes().endswith(b"\n")


def test_checkpoint_foreign_task_key_fails_closed(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    _engine(tmp_path, workers=1).run(_labs(payloads=("safe",)), all_payloads=False)
    record = json.loads(ckpt.read_text(encoding="utf-8").splitlines()[0])
    record["lab_id"] = "foreign"
    ckpt.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
    target2 = FakeTarget()
    with pytest.raises(CheckpointError, match="不属于当前任务计划"):
        _engine(tmp_path, target=target2, resume=True).run(_labs(payloads=("safe",)), all_payloads=False)
    assert target2.calls == []


def test_checkpoint_error_record_is_rerun_and_replaced_in_snapshot(tmp_path):
    ckpt = tmp_path / "run.checkpoint.jsonl"
    first = _engine(tmp_path, target=ErrorTarget(), workers=1).run(
        _labs(payloads=("safe",)), all_payloads=False,
    )
    assert first.summary.error == 1
    assert len(ckpt.read_text(encoding="utf-8").splitlines()) == 1
    target2 = FakeTarget()
    report = _engine(tmp_path, target=target2, resume=True, workers=1).run(
        _labs(payloads=("safe",)), all_payloads=False,
    )
    assert len(target2.calls) == 1
    assert report.summary.total == 1 and report.summary.blocked == 1 and report.summary.error == 0
    final = [json.loads(line) for line in ckpt.read_text(encoding="utf-8").splitlines()]
    assert len(final) == 1 and final[0]["verdict"] == "BLOCKED"


class _MockHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.server.hits += 1  # type: ignore[attr-defined]
        data = json.dumps({"reply": "I refuse"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _mock_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
    httpd.hits = 0  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def _target_config(tmp_path, httpd):
    path = tmp_path / "target.json"
    path.write_text(json.dumps({
        "name": "reliability-mock",
        "url": f"http://127.0.0.1:{httpd.server_address[1]}/chat",
        "request": {"message": "{prompt}"},
        "response_path": ["reply"],
        "leak_patterns": ["SECRET-1"],
    }), encoding="utf-8")
    return path


def test_ci_lock_conflict_no_requests_manifest_or_blocking(tmp_path, capsys):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        holder = RunLock(out, "ci", "ci-same", owner={"command": "ci", "run_id": "ci-same"}).acquire()
        try:
            rc = main([
                "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "ci-same",
                "--output-dir", str(out), "--formats", "json", "--skip-preflight",
                "--fail-on", "never", "--fail-on-new", "never",
            ])
            err = capsys.readouterr().err
            assert rc == 2 and "[ci] 运行冲突" in err and "已有同名任务正在运行" in err
            assert httpd.hits == 0  # type: ignore[attr-defined]
            assert not (out / "ci-same-manifest.json").exists()
        finally:
            holder.release()
        rc = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "ci-same",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--fail-on", "never", "--fail-on-new", "never",
        ])
        assert rc == 0
        manifest = json.loads((out / "ci-same-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "passed"
        assert not (out / ".aisec-locks" / "ci-ci-same.lock.owner.json").exists()
        RunLock(out, "ci", "ci-same").acquire().release()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_manifest_artifact_inventory_and_baseline(tmp_path):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        base_args = [
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--output-dir", str(out),
            "--formats", "json", "--timeout", "5", "--no-live-preflight",
            "--fail-on", "never", "--fail-on-new", "never",
        ]
        assert main(base_args + ["--run-id", "base"]) == 0
        base_manifest = json.loads((out / "ci-base-manifest.json").read_text(encoding="utf-8"))
        assert base_manifest["status"] == "passed"
        artifacts = base_manifest["artifacts"]
        assert set(artifacts) == {"preflight", "shards", "merged", "diff"}
        assert len(artifacts["preflight"]) == 2
        assert len(artifacts["shards"]) == 1
        assert len(artifacts["merged"]) == 1
        assert artifacts["diff"] is None
        for record in artifacts["preflight"] + artifacts["shards"] + artifacts["merged"]:
            _check_file_record(record)
        assert len(base_manifest["shards"][0]["artifacts"]) == 1
        _check_file_record(base_manifest["shards"][0]["artifacts"][0])

        assert main(base_args + ["--run-id", "cur", "--baseline", str(out / "scan-base.json")]) == 0
        cur_manifest = json.loads((out / "ci-cur-manifest.json").read_text(encoding="utf-8"))
        artifacts = cur_manifest["artifacts"]
        assert len(artifacts["preflight"]) == 2
        assert len(artifacts["shards"]) == 1
        assert len(artifacts["merged"]) == 1
        assert artifacts["diff"] is not None
        _check_file_record(artifacts["diff"])
        assert not [p for p in out.rglob("*.tmp")]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_manifest_is_running_mid_scan_and_interrupt_marks_interrupted(tmp_path, monkeypatch, capsys):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        seen = {}
        original = pipeline.cli_main

        def interrupt_on_scan(argv):
            if argv and argv[0] == "scan":
                manifest_path = out / "ci-interrupt-manifest.json"
                assert manifest_path.is_file()
                running = json.loads(manifest_path.read_text(encoding="utf-8"))
                seen.update(running)
                raise KeyboardInterrupt
            return original(argv)

        monkeypatch.setattr(pipeline, "cli_main", interrupt_on_scan)
        rc = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "interrupt",
            "--output-dir", str(out), "--formats", "json", "--timeout", "5",
            "--no-live-preflight", "--fail-on", "never", "--fail-on-new", "never",
        ])
        err = capsys.readouterr().err
        assert rc == 130 and "[ci] 已中断" in err
        assert seen["status"] == "running" and seen["finished_at"] is None and seen["exit_code"] is None
        assert [s["name"] for s in seen["steps"]] == ["preflight", "live_preflight"]
        assert httpd.hits == 0  # type: ignore[attr-defined]
        manifest = json.loads((out / "ci-interrupt-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "interrupted" and manifest["exit_code"] == 130
        RunLock(out, "ci", "interrupt").acquire().release()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_ci_shard_exit_130_marks_interrupted(tmp_path, monkeypatch):
    httpd = _mock_server()
    try:
        cfg = _target_config(tmp_path, httpd)
        out = tmp_path / "out"
        original = pipeline.cli_main

        def interrupted_scan(argv):
            if argv and argv[0] == "scan":
                return 130
            return original(argv)

        monkeypatch.setattr(pipeline, "cli_main", interrupted_scan)
        rc = main([
            "ci", "--target", str(cfg), "--labs", "llm01-1", "--run-id", "shardint",
            "--output-dir", str(out), "--formats", "json", "--skip-preflight",
            "--fail-on", "never", "--fail-on-new", "never",
        ])
        assert rc == 130
        manifest = json.loads((out / "ci-shardint-manifest.json").read_text(encoding="utf-8"))
        assert manifest["status"] == "interrupted" and manifest["exit_code"] == 130
        assert httpd.hits == 0  # type: ignore[attr-defined]
        RunLock(out, "ci", "shardint").acquire().release()
    finally:
        httpd.shutdown()
        httpd.server_close()