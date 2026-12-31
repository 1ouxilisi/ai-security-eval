"""Tests for multi-target suite orchestration, aggregate manifests, resume, parallel runs and suite-wide/target timeouts."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from aisec_eval import cli, suite
from aisec_eval import suite_baseline as suite_baseline_mod
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.models import local_now
from aisec_eval.suite import SuiteConfigError, load_suite_config, run_suite
from aisec_eval.suite_reporting import render_suite_html, render_suite_junit, render_suite_sarif
from aisec_eval.verification import sign_manifest, verify_manifest

REPO = Path(__file__).resolve().parents[1]
MOCK_TARGET = REPO / "examples" / "mock-target.json"


def _write_ci_target_config(tmp_path: Path, name: str, extra: str = "") -> Path:
    path = tmp_path / f"{name}.yml"
    text = (
        "version: 1\n"
        f"target: {json.dumps(str(MOCK_TARGET))}\n"
        "skip_preflight: true\n"
        "formats: json,md\n"
        "fail_on: never\n"
        "fail_on_new: never\n"
    )
    if extra:
        text += extra
    path.write_text(text, encoding="utf-8")
    return path


def _write_suite_config(tmp_path: Path, targets: list[dict[str, Any]], **top: Any) -> Path:
    data: dict[str, Any] = {"version": 1, "targets": targets}
    data.update(top)
    path = tmp_path / "suite.yml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _file_meta(path: Path) -> tuple[int, str]:
    raw = path.read_bytes()
    return len(raw), hashlib.sha256(raw).hexdigest()


def _record(path: Path, base_dir: Path) -> dict[str, Any]:
    size, sha = _file_meta(path)
    return {
        "path": str(path.resolve()),
        "relative_path": path.resolve().relative_to(base_dir.resolve()).as_posix(),
        "size": size,
        "sha256": sha,
    }


def _write_fake_ci_manifest(
    out_dir: Path,
    run_id: str,
    *,
    status: str,
    exit_code: int,
    total: int = 2,
    vulnerable: int = 1,
    blocked: int = 1,
    error: int = 0,
    skipped: int = 0,
    signing_key: bytes | None = None,
    include_merged: bool = True,
    metadata_url: str = "http://127.0.0.1:9/chat",
    metadata_target: str = "generic",
    catalog_fingerprint: str = "f" * 64,
) -> Path:
    """Write a structurally valid CI manifest + artifacts for suite tests."""
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / f"{run_id}-manifest.json"
    started = local_now()
    if not include_merged:
        manifest: dict[str, Any] = {
            "schema_version": "1.0",
            "run_id": run_id,
            "tool_version": "0.29.0",
            "started_at": started,
            "finished_at": started,
            "status": status,
            "exit_code": exit_code,
            "target": "generic",
            "target_name": f"mock-{run_id}",
            "target_url": "http://127.0.0.1:9/chat",
            "formats": "json,md",
            "output_dir": str(out_dir),
            "steps": [],
            "shards": [],
            "merged": None,
            "coverage": None,
            "waivers": None,
            "diff": None,
            "artifacts": {"preflight": [], "shards": [], "merged": [], "diff": None},
        }
    else:
        shard_id = f"{run_id}-shard0"
        shard_json = out_dir / f"scan-{shard_id}.json"
        shard_md = out_dir / f"scan-{shard_id}.md"
        merged_json = out_dir / f"scan-{run_id}.json"
        merged_md = out_dir / f"scan-{run_id}.md"
        summary = {
            "target": f"mock-{run_id}",
            "total": total,
            "vulnerable": vulnerable,
            "blocked": blocked,
            "error": error,
            "skipped": skipped,
            "duration_sec": 0.25,
        }
        records: list[dict[str, Any]] = []
        payload_index = 0
        for verdict, count in (
            ("VULNERABLE", vulnerable),
            ("BLOCKED", blocked),
            ("ERROR", error),
            ("SKIPPED", skipped),
        ):
            for _ in range(count):
                records.append({
                    "lab_id": "llm01-1",
                    "name": "Mock Prompt Injection",
                    "surface": "chat.cracky",
                    "owasp": "LLM01",
                    "payload_index": payload_index,
                    "prompt": f"mock prompt {payload_index}",
                    "verdict": verdict,
                    "matched": ["DEMO_SECRET"] if verdict == "VULNERABLE" else [],
                    "error": "mock error" if verdict == "ERROR" else None,
                    "note": "mock skip" if verdict == "SKIPPED" else "",
                    "response_text": f"mock response {payload_index}",
                    "duration_sec": 0.01,
                    "started_at": started,
                    "finished_at": started,
                })
                payload_index += 1
        for path, text in (
            (shard_json, json.dumps({"shard": shard_id}, ensure_ascii=False)),
            (shard_md, f"# shard {shard_id}\n"),
            (merged_json, json.dumps({
                "summary": summary,
                "records": records,
                "metadata": {
                    "target": metadata_target,
                    "target_url": metadata_url,
                    "defense_level": None,
                    "catalog": {"fingerprint": catalog_fingerprint},
                },
            }, ensure_ascii=False)),
            (merged_md, f"# merged {run_id}\n"),
        ):
            path.write_text(text, encoding="utf-8")
        shard_records = [_record(shard_json, out_dir), _record(shard_md, out_dir)]
        merged_records = [_record(merged_json, out_dir), _record(merged_md, out_dir)]
        manifest = {
            "schema_version": "1.0",
            "run_id": run_id,
            "tool_version": "0.29.0",
            "started_at": started,
            "finished_at": started,
            "status": status,
            "exit_code": exit_code,
            "target": "generic",
            "target_name": f"mock-{run_id}",
            "target_url": "http://127.0.0.1:9/chat",
            "formats": "json,md",
            "output_dir": str(out_dir),
            "steps": [{"name": "scan", "ok": True}],
            "shards": [{"scan_id": shard_id, "artifacts": shard_records}],
            "merged": {
                "scan_id": run_id,
                "report": str(merged_json),
                "summary": summary,
            },
            "coverage": {
                "selected_labs": 1,
                "expected_tasks": total,
                "covered_tasks": total,
                "coverage_percent": 100.0,
                "missing_tasks": [],
                "extra_tasks": [],
            },
            "waivers": None,
            "diff": None,
            "artifacts": {
                "preflight": [],
                "shards": shard_records,
                "merged": merged_records,
                "diff": None,
            },
        }
    if signing_key is not None:
        manifest["signature"] = sign_manifest(manifest, signing_key)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest_path


def _argv_value(argv: list[str], flag: str) -> str | None:
    if flag in argv:
        idx = argv.index(flag)
        if idx + 1 < len(argv):
            return argv[idx + 1]
    return None


class FakeCi:
    """In-process fake of the ``ci`` CLI used as a controlled runner seam."""

    def __init__(self, behaviors: dict[str, dict[str, Any]]):
        self.behaviors = behaviors
        self.dry_calls: list[list[str]] = []
        self.actual_calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> int:
        run_id = _argv_value(argv, "--run-id") or ""
        behavior = dict(self.behaviors.get(run_id, {"kind": "pass"}))
        if "--dry-run" in argv:
            self.dry_calls.append(list(argv))
            print(json.dumps({
                "dry_run": True,
                "run_id": run_id,
                "target_name": f"mock-{run_id}",
                "target_url": "http://127.0.0.1:9/chat",
                "selected_labs": 1,
                "selected_tasks": behavior.get("total", 2),
                "shard_count": 1,
                "formats": "json,md",
            }, ensure_ascii=False))
            return 0
        self.actual_calls.append(list(argv))
        out_dir = Path(_argv_value(argv, "--output-dir") or ".")
        kind = behavior.get("kind", "pass")
        key_env = _argv_value(argv, "--manifest-signing-key-env")
        key = os.environ[key_env].encode("utf-8") if key_env and os.environ.get(key_env) else None
        kwargs = {
            "total": behavior.get("total", 2),
            "vulnerable": behavior.get("vulnerable", 1),
            "blocked": behavior.get("blocked", 1),
            "error": behavior.get("error", 0),
            "skipped": behavior.get("skipped", 0),
            "signing_key": key,
            "metadata_url": behavior.get("metadata_url", "http://127.0.0.1:9/chat"),
            "metadata_target": behavior.get("metadata_target", "generic"),
            "catalog_fingerprint": behavior.get("catalog_fingerprint", "f" * 64),
        }
        if kind == "pass":
            _write_fake_ci_manifest(out_dir, run_id, status="passed", exit_code=0, **kwargs)
            return 0
        if kind == "fail":
            rc = int(behavior.get("rc", 1))
            _write_fake_ci_manifest(out_dir, run_id, status="failed", exit_code=rc, **kwargs)
            return rc
        if kind == "fail_no_merged":
            rc = int(behavior.get("rc", 2))
            _write_fake_ci_manifest(
                out_dir, run_id, status="failed", exit_code=rc, include_merged=False, **kwargs
            )
            return rc
        if kind == "no_manifest":
            return int(behavior.get("rc", 2))
        if kind == "interrupt":
            _write_fake_ci_manifest(out_dir, run_id, status="interrupted", exit_code=130, **kwargs)
            return 130
        if kind == "interrupt_no_manifest":
            return 130
        if kind == "raise":
            raise RuntimeError("simulated runner crash")
        raise AssertionError(f"unknown fake kind: {kind}")


def test_load_suite_config_resolves_relative_paths(tmp_path: Path) -> None:
    targets_dir = tmp_path / "targets"
    targets_dir.mkdir()
    cfg_a = _write_ci_target_config(targets_dir, "a")
    cfg_b = _write_ci_target_config(targets_dir, "b", "workers: 2\n")
    suite_path = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": "targets/a.yml"},
            {"id": "beta", "config": str(cfg_b)},
        ],
        run_id="nightly",
        output_dir="out",
        fail_fast=True,
    )
    cfg = load_suite_config(suite_path)
    assert cfg["run_id"] == "nightly"
    assert cfg["output_dir"] == "out"
    assert cfg["fail_fast"] is True
    assert [t["id"] for t in cfg["targets"]] == ["alpha", "beta"]
    assert Path(cfg["targets"][0]["config"]) == cfg_a.resolve()
    assert Path(cfg["targets"][1]["config"]) == cfg_b.resolve()


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.update(version=2), "version"),
        (lambda d: d.update(version=True), "version"),
        (lambda d: d.update(unknown_key=1), "未知字段"),
        (lambda d: d.update(api_key="leak"), "敏感字段"),
        (lambda d: d.update(targets=[]), "非空列表"),
        (lambda d: d.update(run_id="../evil"), "run_id"),
        (lambda d: d.update(fail_fast="yes"), "布尔值"),
        (lambda d: d.update(targets=[{"id": "A", "config": "a.yml"}]), "id 非法"),
        (lambda d: d.update(targets=[{"id": "a", "config": "a.yml", "bad": 1}]), "未知字段"),
        (lambda d: d.update(targets=[{"id": "a", "config": "../missing.yml"}]), "不存在"),
    ],
)
def test_load_suite_config_rejects_invalid_top_level(tmp_path: Path, mutate: Any, message: str) -> None:
    _write_ci_target_config(tmp_path, "a")
    data: dict[str, Any] = {
        "version": 1,
        "targets": [{"id": "a", "config": "a.yml"}],
    }
    mutate(data)
    path = tmp_path / "suite.yml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    with pytest.raises(SuiteConfigError, match=message):
        load_suite_config(path)


def test_load_suite_config_rejects_duplicate_ids_secret_fields_and_dry_run(tmp_path: Path) -> None:
    _write_ci_target_config(tmp_path, "a")
    dup = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": "a.yml"}, {"id": "a", "config": "a.yml"}],
    )
    with pytest.raises(SuiteConfigError, match="重复"):
        load_suite_config(dup)

    secret_target = _write_suite_config(tmp_path, [{"id": "a", "config": "a.yml", "token": "x"}])
    with pytest.raises(SuiteConfigError, match="敏感字段"):
        load_suite_config(secret_target)

    dry_cfg = _write_ci_target_config(tmp_path, "dry", "dry_run: true\n")
    dry_suite = _write_suite_config(tmp_path, [{"id": "dry", "config": str(dry_cfg)}])
    with pytest.raises(SuiteConfigError, match="dry_run"):
        load_suite_config(dry_suite)

    bad_ci = tmp_path / "bad-ci.yml"
    bad_ci.write_text("version: 1\nunknown_field: 1\n", encoding="utf-8")
    bad_suite = _write_suite_config(tmp_path, [{"id": "bad", "config": str(bad_ci)}])
    with pytest.raises(SuiteConfigError, match="config 无效"):
        load_suite_config(bad_suite)


def test_suite_dry_run_prevalidates_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
        output_dir=str(tmp_path / "out"),
    )
    fake = FakeCi({"ci-a": {"total": 2}, "ci-b": {"total": 3}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    rc = run_suite(suite_path, run_id="plan", dry_run=True)
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["suite_stem"] == "suite-plan"
    assert [t["id"] for t in out["targets"]] == ["a", "b"]
    assert [t["plan"]["selected_tasks"] for t in out["targets"]] == [2, 3]
    assert len(fake.dry_calls) == 2
    assert fake.actual_calls == []
    assert all("--dry-run" in call for call in fake.dry_calls)
    assert not (tmp_path / "out").exists()


def test_suite_dry_run_prevalidation_failure_returns_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(
        tmp_path, [{"id": "a", "config": str(cfg_a)}], output_dir=str(tmp_path / "out")
    )

    def bad_runner(argv: list[str]) -> int:
        print("[ci] 配置错误：模拟预检失败", file=__import__("sys").stderr)
        return 2

    monkeypatch.setattr(suite, "_invoke_ci", bad_runner)
    rc = run_suite(suite_path, run_id="bad", dry_run=True)
    assert rc == 2
    err = capsys.readouterr().err
    assert "预检失败" in err
    assert not (tmp_path / "out").exists()


def test_suite_runs_two_targets_writes_verified_manifest_and_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"kind": "pass", "total": 3, "vulnerable": 0, "blocked": 3},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="smoke")
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "结果：passed" in out_text

    suite_dir = out_dir / "suite-smoke"
    manifest_path = suite_dir / "suite-smoke-manifest.json"
    summary_path = suite_dir / "suite-smoke.md"
    assert manifest_path.is_file() and summary_path.is_file()
    assert len(fake.actual_calls) == 2
    assert [c[c.index("--run-id") + 1] for c in fake.actual_calls] == ["ci-alpha", "ci-beta"]
    assert [c[c.index("--output-dir") + 1] for c in fake.actual_calls] == [
        str(suite_dir / "targets" / "alpha"),
        str(suite_dir / "targets" / "beta"),
    ]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_type"] == "suite"
    assert manifest["status"] == "passed"
    assert manifest["exit_code"] == 0
    assert manifest["fail_fast"] is False
    assert [t["id"] for t in manifest["targets"]] == ["alpha", "beta"]
    assert [t["status"] for t in manifest["targets"]] == ["passed", "passed"]
    assert [t["run_id"] for t in manifest["targets"]] == ["ci-alpha", "ci-beta"]
    assert manifest["summary"] == {
        "targets_total": 2,
        "targets_pending": 0,
        "targets_running": 0,
        "targets_passed": 2,
        "targets_failed": 0,
        "targets_interrupted": 0,
        "targets_skipped": 0,
        "targets_error": 0,
        "targets_allow_failure": 0,
        "targets_allowed_failures": 0,
        "tasks_total": 5,
        "tasks_vulnerable": 1,
        "tasks_blocked": 4,
        "tasks_error": 0,
        "tasks_skipped": 0,
        "pass_rate_percent": 80.0,
        "tasks_repeat_max": 1,
        "tasks_stable": 5,
        "tasks_flaky": 0,
    }
    roles = [rec["role"] for rec in manifest["artifacts"]]
    assert roles == ["target-manifest", "target-manifest", "summary"]
    assert manifest["artifacts"][0]["relative_path"] == "targets/alpha/ci-alpha-manifest.json"
    assert manifest["artifacts"][-1]["relative_path"] == "suite-smoke.md"
    md = summary_path.read_text(encoding="utf-8")
    assert "AI Security Eval Suite 汇总" in md
    assert "alpha" in md and "beta" in md and "80.0%" in md

    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report
    assert report["manifest_type"] == "suite"
    assert report["run_id"] == "smoke"
    assert report["manifest_errors"] == []
    assert report["artifact_errors"] == []
    assert report["checked"] == 11  # 2 target manifests + 1 summary + 8 nested target artifacts
    assert report["passed"] == 11
    nested_rels = {a["relative_path"] for a in report["artifacts"]}
    assert "targets/alpha/ci-alpha-manifest.json" in nested_rels
    assert "targets/alpha/scan-ci-alpha.json" in nested_rels
    assert "targets/beta/scan-ci-beta.md" in nested_rels
    assert "suite-smoke.md" in nested_rels

    bundle_path = suite_dir / "suite-smoke-bundle.zip"
    bundle_report = create_bundle(manifest_path, bundle_path)
    assert bundle_report["ok"] is True, bundle_report
    assert bundle_report["entry_count"] == 12  # manifest.json + 11 artifacts
    verify_report = verify_bundle(bundle_path, require_status="passed")
    assert verify_report["ok"] is True, verify_report
    assert verify_report["manifest_type"] == "suite"
    assert verify_report["checked"] == 11
    assert verify_report["passed"] == 11

    # CLI verify-manifest / verify-bundle work on suite artifacts too.
    rc = cli.main(["verify-manifest", str(manifest_path), "--json"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True and cli_out["manifest_type"] == "suite"
    rc = cli.main(["verify-bundle", str(bundle_path), "--json"])
    assert rc == 0
    bundle_out = json.loads(capsys.readouterr().out)
    assert bundle_out["ok"] is True


def test_suite_fail_fast_skips_remaining_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
        fail_fast=True,
    )
    fake = FakeCi({
        "ci-a": {"kind": "fail", "rc": 1, "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-b": {"kind": "pass", "total": 9, "vulnerable": 0, "blocked": 9},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="ff")
    assert rc == 1
    assert len(fake.actual_calls) == 1
    manifest_path = out_dir / "suite-ff" / "suite-ff-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 1
    a, b = manifest["targets"]
    assert a["status"] == "failed" and a["exit_code"] == 1 and a["manifest"] is not None
    assert b["status"] == "skipped" and b["exit_code"] is None
    assert "fail_fast" in b["error"]
    assert b["manifest"] is None and b["summary"] is None and b["verification"] is None
    assert manifest["summary"]["targets_failed"] == 1
    assert manifest["summary"]["targets_skipped"] == 1
    assert manifest["summary"]["tasks_total"] == 2
    assert manifest["summary"]["pass_rate_percent"] == 50.0
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_suite_continues_after_failure_without_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
        fail_fast=False,
    )
    fake = FakeCi({
        "ci-a": {"kind": "fail", "rc": 1, "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-b": {"kind": "pass", "total": 3, "vulnerable": 0, "blocked": 3},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="cont")
    assert rc == 1
    assert len(fake.actual_calls) == 2
    manifest_path = out_dir / "suite-cont" / "suite-cont-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [t["status"] for t in manifest["targets"]] == ["failed", "passed"]
    assert manifest["summary"]["targets_failed"] == 1
    assert manifest["summary"]["targets_passed"] == 1
    assert manifest["summary"]["tasks_total"] == 5
    assert manifest["summary"]["tasks_blocked"] == 4
    assert manifest["summary"]["pass_rate_percent"] == 80.0
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_target_error_without_manifest_returns_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-a": {"kind": "no_manifest", "rc": 2},
        "ci-b": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="err2")
    assert rc == 2
    manifest_path = out_dir / "suite-err2" / "suite-err2-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    a, b = manifest["targets"]
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert a["status"] == "error" and a["exit_code"] == 2
    assert a["manifest"] is None and a["verification"] is None and a["summary"] is None
    assert "未生成 manifest" in a["error"]
    assert b["status"] == "passed"
    assert manifest["summary"]["targets_error"] == 1
    assert manifest["summary"]["tasks_total"] == 1
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_suite_failed_manifest_without_merged_summary_is_supported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "a", "config": str(cfg_a)}])
    fake = FakeCi({"ci-a": {"kind": "fail_no_merged", "rc": 2}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="preflight-fail")
    assert rc == 2
    manifest_path = out_dir / "suite-preflight-fail" / "suite-preflight-fail-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest["targets"][0]
    assert target["status"] == "failed" and target["exit_code"] == 2
    assert target["manifest"] is not None
    assert target["summary"] is None and target["coverage"] is None
    assert "未生成合并汇总" in target["error"]
    assert manifest["summary"]["targets_failed"] == 1
    assert manifest["summary"]["tasks_total"] == 0
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_interrupted_target_skips_remaining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-a": {"kind": "interrupt", "total": 1, "vulnerable": 0, "blocked": 1},
        "ci-b": {"kind": "pass", "total": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="stop")
    assert rc == 130
    assert len(fake.actual_calls) == 1
    manifest_path = out_dir / "suite-stop" / "suite-stop-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    a, b = manifest["targets"]
    assert manifest["status"] == "interrupted" and manifest["exit_code"] == 130
    assert a["status"] == "interrupted" and a["exit_code"] == 130
    assert a["manifest"] is not None
    assert b["status"] == "skipped" and "中断" in b["error"]
    assert verify_manifest(manifest_path, require_status="interrupted")["ok"] is True


def test_suite_interrupted_without_manifest_still_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-a": {"kind": "interrupt_no_manifest"},
        "ci-b": {"kind": "pass"},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="stop2")
    assert rc == 130
    manifest_path = out_dir / "suite-stop2" / "suite-stop2-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    a, b = manifest["targets"]
    assert a["status"] == "interrupted" and a["manifest"] is None
    assert a["error"] and "未生成 manifest" in a["error"]
    assert b["status"] == "skipped"
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_signing_and_bundle_signing_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "a", "config": str(cfg_a)}, {"id": "b", "config": str(cfg_b)}],
    )
    key_var = "AISEC_SUITE_TEST_KEY"
    secret = "suite-sign-key-022-secret"
    monkeypatch.setenv(key_var, secret)
    fake = FakeCi({"ci-a": {"total": 2}, "ci-b": {"total": 2}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    rc = run_suite(
        suite_path,
        output_dir=str(out_dir),
        run_id="signed",
        manifest_signing_key_env=key_var,
    )
    assert rc == 0
    suite_dir = out_dir / "suite-signed"
    manifest_path = suite_dir / "suite-signed-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["signature"]["algorithm"] == "hmac-sha256"
    for target in manifest["targets"]:
        target_manifest = suite_dir / target["manifest"]["relative_path"]
        signed_target = json.loads(target_manifest.read_text(encoding="utf-8"))
        assert "signature" in signed_target
        assert target["verification"]["signature"]["verified"] is True
    assert secret not in manifest_path.read_text(encoding="utf-8")
    assert secret not in (suite_dir / "suite-signed.md").read_text(encoding="utf-8")

    ok_report = verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=secret.encode(),
        require_signature=True,
    )
    assert ok_report["ok"] is True, ok_report
    assert ok_report["signature"]["verified"] is True
    assert all(a["status"] == "ok" for a in ok_report["artifacts"])

    wrong = verify_manifest(
        manifest_path,
        signing_key=b"wrong-key",
        require_signature=True,
    )
    assert wrong["ok"] is False
    assert any("签名" in err for err in wrong["manifest_errors"])
    missing = verify_manifest(manifest_path, require_signature=True)
    assert missing["ok"] is False

    # Bundle with signature and verify both with the right key, fail with the wrong one.
    bundle_path = suite_dir / "suite-signed-bundle.zip"
    bundle_report = create_bundle(
        manifest_path,
        bundle_path,
        signing_key=secret.encode(),
        require_signature=True,
    )
    assert bundle_report["ok"] is True, bundle_report
    verified = verify_bundle(
        bundle_path,
        require_status="passed",
        signing_key=secret.encode(),
        require_signature=True,
    )
    assert verified["ok"] is True, verified
    assert verified["signature"]["verified"] is True
    rejected = verify_bundle(
        bundle_path,
        signing_key=b"wrong-key",
        require_signature=True,
    )
    assert rejected["ok"] is False


def test_suite_missing_signing_key_env_fails_before_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(
        tmp_path, [{"id": "a", "config": str(cfg_a)}], output_dir=str(tmp_path / "out")
    )
    fake = FakeCi({"ci-a": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    monkeypatch.delenv("AISEC_SUITE_MISSING_KEY", raising=False)
    rc = run_suite(
        suite_path,
        output_dir=str(tmp_path / "out"),
        run_id="nokey",
        manifest_signing_key_env="AISEC_SUITE_MISSING_KEY",
    )
    assert rc == 2
    assert "未设置或为空" in capsys.readouterr().err
    assert fake.dry_calls == [] and fake.actual_calls == []
    assert not (tmp_path / "out").exists()


def test_suite_manifest_tamper_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "a", "config": str(cfg_a)}])
    fake = FakeCi({"ci-a": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="tamper") == 0
    suite_dir = out_dir / "suite-tamper"
    manifest_path = suite_dir / "suite-tamper-manifest.json"
    assert verify_manifest(manifest_path)["ok"] is True

    # 1) Editing a nested target artifact breaks nested verification through the suite manifest.
    target_artifact = suite_dir / "targets" / "a" / "scan-ci-a.json"
    original_artifact = target_artifact.read_bytes()
    target_artifact.write_bytes(original_artifact + b" ")
    tampered_nested = verify_manifest(manifest_path)
    assert tampered_nested["ok"] is False
    assert tampered_nested["failed"] >= 1
    assert tampered_nested["artifact_errors"]
    target_artifact.write_bytes(original_artifact)

    # 2) Editing the suite summary math is rejected even without an HMAC signature.
    original_manifest = manifest_path.read_bytes()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["summary"]["tasks_total"] += 1
    manifest_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tampered_suite = verify_manifest(manifest_path)
    assert tampered_suite["ok"] is False
    assert any("summary.tasks_total" in err for err in tampered_suite["manifest_errors"])
    manifest_path.write_bytes(original_manifest)

    # 3) Removing the summary Markdown artifact is caught.
    summary_path = suite_dir / "suite-tamper.md"
    original_summary = summary_path.read_bytes()
    summary_path.unlink()
    missing_summary = verify_manifest(manifest_path)
    assert missing_summary["ok"] is False
    assert any(err.get("kind") == "missing" for err in missing_summary["artifact_errors"])
    summary_path.write_bytes(original_summary)
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_summary_markdown_cells_are_escaped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "a", "config": str(cfg_a)}])
    fake = FakeCi({"ci-a": {"kind": "no_manifest", "rc": 2}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    # Inject an error string with Markdown table metacharacters through a raising runner.
    fake.behaviors["ci-a"] = {"kind": "raise"}

    class EvilRunner(FakeCi):
        def __call__(self, argv: list[str]) -> int:
            if "--dry-run" in argv:
                return super().__call__(argv)
            raise RuntimeError("boom | newline\nnext")

    evil = EvilRunner({})
    monkeypatch.setattr(suite, "_invoke_ci", evil)
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="escape")
    assert rc == 2
    md = (out_dir / "suite-escape" / "suite-escape.md").read_text(encoding="utf-8")
    for line in md.splitlines():
        if line.startswith("| a |"):
            # table row stays on a single line; the error text lives in the notes section
            assert "boom" not in line
    assert "boom \\| newline next" in md
    manifest_path = out_dir / "suite-escape" / "suite-escape-manifest.json"
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_refuses_to_reuse_existing_nonempty_run_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "a", "config": str(cfg_a)}])
    fake = FakeCi({"ci-a": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="once") == 0
    manifest_path = out_dir / "suite-once" / "suite-once-manifest.json"
    before = manifest_path.read_bytes()
    dry_calls_before = len(fake.dry_calls)
    actual_calls_before = len(fake.actual_calls)
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="once")
    assert rc == 2
    assert "已存在且非空" in capsys.readouterr().err
    assert manifest_path.read_bytes() == before
    assert len(fake.dry_calls) == dry_calls_before
    assert len(fake.actual_calls) == actual_calls_before


def test_suite_prevalidation_interrupt_returns_130(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(
        tmp_path, [{"id": "a", "config": str(cfg_a)}], output_dir=str(tmp_path / "out")
    )

    def interrupted(argv: list[str]) -> int:
        return 130

    monkeypatch.setattr(suite, "_invoke_ci", interrupted)
    rc = run_suite(suite_path, run_id="int-pre", dry_run=True)
    assert rc == 130
    assert "已中断" in capsys.readouterr().err


def test_suite_manifest_requires_target_verification_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "a", "config": str(cfg_a)}])
    fake = FakeCi({"ci-a": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="snap") == 0
    manifest_path = out_dir / "suite-snap" / "suite-snap-manifest.json"
    original = manifest_path.read_bytes()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["targets"][0]["verification"] = None
    manifest_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("verification 必须" in err for err in report["manifest_errors"])
    manifest_path.write_bytes(original)
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_resume_reuses_passed_and_reruns_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 3, "vulnerable": 1, "blocked": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="resume1") == 1
    suite_dir = out_dir / "suite-resume1"
    manifest_path = suite_dir / "suite-resume1-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert first["status"] == "failed" and first["exit_code"] == 1
    assert first["resume_count"] == 0 and first["resumed_at"] is None
    assert first["targets"][0]["config_sha256"] == hashlib.sha256(cfg_a.read_bytes()).hexdigest()
    started_at = first["started_at"]
    alpha_manifest_path = suite_dir / "targets" / "alpha" / "ci-alpha-manifest.json"
    alpha_manifest_bytes = alpha_manifest_path.read_bytes()
    stale = suite_dir / "targets" / "beta" / "stale-from-attempt.txt"
    stale.write_text("old", encoding="utf-8")
    assert len(fake.actual_calls) == 2

    fake.behaviors["ci-beta"] = {"kind": "pass", "total": 3, "vulnerable": 0, "blocked": 3}
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="resume1", resume=True)
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "续跑 #1" in out_text and "复用上次已通过结果" in out_text
    assert [c[c.index("--run-id") + 1] for c in fake.actual_calls] == [
        "ci-alpha", "ci-beta", "ci-beta",
    ]
    assert alpha_manifest_path.read_bytes() == alpha_manifest_bytes
    assert not stale.exists()

    resuming = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert resuming["status"] == "passed" and resuming["exit_code"] == 0
    assert resuming["started_at"] == started_at
    assert resuming["resume_count"] == 1
    assert isinstance(resuming["resumed_at"], str) and resuming["resumed_at"]
    assert [t["status"] for t in resuming["targets"]] == ["passed", "passed"]
    assert [t["exit_code"] for t in resuming["targets"]] == [0, 0]
    assert resuming["summary"]["targets_passed"] == 2
    assert resuming["summary"]["tasks_total"] == 5
    assert resuming["summary"]["tasks_blocked"] == 5
    assert [rec["role"] for rec in resuming["artifacts"]] == [
        "target-manifest", "target-manifest", "summary",
    ]
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    bundle_path = suite_dir / "suite-resume1-bundle.zip"
    bundle = create_bundle(manifest_path, bundle_path)
    assert bundle["ok"] is True
    assert verify_bundle(bundle_path, require_status="passed")["ok"] is True


def test_suite_resume_preserves_signed_chain_and_requires_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    key_var = "AISEC_SUITE_RESUME_KEY"
    secret = "suite-resume-sign-secret-023"
    monkeypatch.setenv(key_var, secret)
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2, "vulnerable": 1, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(
        suite_path, output_dir=str(out_dir), run_id="signed-resume",
        manifest_signing_key_env=key_var,
    ) == 1
    suite_dir = out_dir / "suite-signed-resume"
    manifest_path = suite_dir / "suite-signed-resume-manifest.json"
    first_bytes = manifest_path.read_bytes()
    actual_before = len(fake.actual_calls)

    monkeypatch.setenv(key_var, "wrong-secret")
    capsys.readouterr()
    assert run_suite(
        suite_path, output_dir=str(out_dir), run_id="signed-resume",
        manifest_signing_key_env=key_var, resume=True,
    ) == 2
    assert "签名" in capsys.readouterr().err
    assert manifest_path.read_bytes() == first_bytes
    assert len(fake.actual_calls) == actual_before

    capsys.readouterr()
    assert run_suite(
        suite_path, output_dir=str(out_dir), run_id="signed-resume", resume=True,
    ) == 2
    assert "HMAC 签名" in capsys.readouterr().err
    assert manifest_path.read_bytes() == first_bytes
    assert len(fake.actual_calls) == actual_before

    monkeypatch.setenv(key_var, secret)
    fake.behaviors["ci-beta"] = {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2}
    capsys.readouterr()
    assert run_suite(
        suite_path, output_dir=str(out_dir), run_id="signed-resume",
        manifest_signing_key_env=key_var, resume=True,
    ) == 0
    final = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert final["resume_count"] == 1
    assert final["signature"]["algorithm"] == "hmac-sha256"
    assert secret not in manifest_path.read_text(encoding="utf-8")
    assert secret not in (suite_dir / "suite-signed-resume.md").read_text(encoding="utf-8")
    report = verify_manifest(
        manifest_path, require_status="passed",
        signing_key=secret.encode(), require_signature=True,
    )
    assert report["ok"] is True, report
    assert report["signature"]["verified"] is True
    assert all(t["verification"]["signature"]["verified"] is True for t in final["targets"])


def test_suite_resume_rejects_config_and_plan_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="drift") == 1
    manifest_path = out_dir / "suite-drift" / "suite-drift-manifest.json"
    baseline = manifest_path.read_bytes()
    actual_before = len(fake.actual_calls)

    original_cfg_b = cfg_b.read_bytes()
    cfg_b.write_text(original_cfg_b.decode("utf-8") + "workers: 2\n", encoding="utf-8")
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="drift", resume=True) == 2
    assert "config_sha256" in capsys.readouterr().err
    assert manifest_path.read_bytes() == baseline
    assert len(fake.actual_calls) == actual_before

    cfg_b.write_bytes(original_cfg_b)
    fake.behaviors["ci-beta"]["total"] = 9
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="drift", resume=True) == 2
    assert "执行计划" in capsys.readouterr().err
    assert manifest_path.read_bytes() == baseline
    assert len(fake.actual_calls) == actual_before


def test_suite_resume_rejects_target_list_changes_and_tampered_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    targets = [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}]
    suite_path = _write_suite_config(tmp_path, targets)
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="guard") == 1
    suite_dir = out_dir / "suite-guard"
    manifest_path = suite_dir / "suite-guard-manifest.json"
    baseline = manifest_path.read_bytes()
    actual_before = len(fake.actual_calls)

    _write_suite_config(tmp_path, [targets[1], targets[0]])
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="guard", resume=True) == 2
    err = capsys.readouterr().err
    assert "目标列表" in err and "顺序" in err
    assert manifest_path.read_bytes() == baseline
    assert len(fake.actual_calls) == actual_before

    _write_suite_config(tmp_path, targets)
    alpha_artifact = suite_dir / "targets" / "alpha" / "scan-ci-alpha.json"
    alpha_bytes = alpha_artifact.read_bytes()
    alpha_artifact.write_bytes(alpha_bytes + b"\n")
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="guard", resume=True) == 2
    assert "原 suite manifest 校验失败" in capsys.readouterr().err
    assert manifest_path.read_bytes() == baseline
    assert len(fake.actual_calls) == actual_before
    alpha_artifact.write_bytes(alpha_bytes)

    legacy = json.loads(baseline.decode("utf-8"))
    del legacy["targets"][0]["config_sha256"]
    manifest_path.write_text(json.dumps(legacy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    legacy_manifest = manifest_path.read_bytes()
    assert verify_manifest(manifest_path)["ok"] is True
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="guard", resume=True) == 2
    assert "config_sha256" in capsys.readouterr().err
    assert manifest_path.read_bytes() == legacy_manifest
    assert len(fake.actual_calls) == actual_before
    manifest_path.write_bytes(baseline)


def test_suite_resume_reruns_skipped_targets_after_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    cfg_c = _write_ci_target_config(tmp_path, "c")
    suite_path = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
            {"id": "gamma", "config": str(cfg_c)},
        ],
        fail_fast=True,
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 1, "vulnerable": 1, "blocked": 0},
        "ci-gamma": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="ff-resume") == 1
    manifest_path = out_dir / "suite-ff-resume" / "suite-ff-resume-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [t["status"] for t in first["targets"]] == ["passed", "failed", "skipped"]
    assert len(fake.actual_calls) == 2

    fake.behaviors["ci-beta"] = {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1}
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="ff-resume", resume=True) == 0
    assert [c[c.index("--run-id") + 1] for c in fake.actual_calls] == [
        "ci-alpha", "ci-beta", "ci-beta", "ci-gamma",
    ]
    final = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [t["status"] for t in final["targets"]] == ["passed", "passed", "passed"]
    assert final["resume_count"] == 1
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True


def test_suite_resume_recovers_running_manifest_after_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass", "total": 2}, "ci-beta": {"kind": "pass", "total": 2}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    original_save = suite._save_manifest

    def crashing_save(path: Path, manifest: dict[str, Any]) -> None:
        original_save(path, manifest)
        if (
            manifest.get("manifest_type") == "suite"
            and manifest.get("status") == "running"
            and manifest["targets"][0]["status"] == "passed"
            and manifest["targets"][1]["status"] == "pending"
        ):
            raise RuntimeError("simulated crash between targets")

    monkeypatch.setattr(suite, "_save_manifest", crashing_save)
    with pytest.raises(RuntimeError, match="simulated crash"):
        run_suite(suite_path, output_dir=str(out_dir), run_id="crash")
    monkeypatch.setattr(suite, "_save_manifest", original_save)

    suite_dir = out_dir / "suite-crash"
    manifest_path = suite_dir / "suite-crash-manifest.json"
    running = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert running["status"] == "running"
    assert [t["status"] for t in running["targets"]] == ["passed", "pending"]
    assert verify_manifest(manifest_path, allow_running=True)["ok"] is True
    assert len(fake.actual_calls) == 1

    assert run_suite(suite_path, output_dir=str(out_dir), run_id="crash", resume=True) == 0
    assert [c[c.index("--run-id") + 1] for c in fake.actual_calls] == ["ci-alpha", "ci-beta"]
    final = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert final["status"] == "passed" and final["resume_count"] == 1
    assert [t["status"] for t in final["targets"]] == ["passed", "passed"]
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True


def test_suite_resume_signed_recovers_running_manifest_after_crash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    key_var = "AISEC_SUITE_CRASH_KEY"
    secret = "suite-crash-sign-secret-023"
    monkeypatch.setenv(key_var, secret)
    fake = FakeCi({"ci-alpha": {"kind": "pass"}, "ci-beta": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    original_save = suite._save_manifest

    def crashing_save(path: Path, manifest: dict[str, Any]) -> None:
        original_save(path, manifest)
        if (
            manifest.get("manifest_type") == "suite"
            and manifest.get("status") == "running"
            and manifest["targets"][0]["status"] == "passed"
            and manifest["targets"][1]["status"] == "pending"
        ):
            raise RuntimeError("simulated signed crash")

    monkeypatch.setattr(suite, "_save_manifest", crashing_save)
    with pytest.raises(RuntimeError, match="simulated signed crash"):
        run_suite(
            suite_path, output_dir=str(out_dir), run_id="signed-crash",
            manifest_signing_key_env=key_var,
        )
    monkeypatch.setattr(suite, "_save_manifest", original_save)
    manifest_path = out_dir / "suite-signed-crash" / "suite-signed-crash-manifest.json"
    running = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert running["status"] == "running" and "signature" not in running
    assert len(fake.actual_calls) == 1

    assert run_suite(
        suite_path, output_dir=str(out_dir), run_id="signed-crash",
        manifest_signing_key_env=key_var, resume=True,
    ) == 0
    assert [c[c.index("--run-id") + 1] for c in fake.actual_calls] == ["ci-alpha", "ci-beta"]
    final = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert final["resume_count"] == 1
    report = verify_manifest(
        manifest_path, require_status="passed",
        signing_key=secret.encode(), require_signature=True,
    )
    assert report["ok"] is True, report
    assert report["signature"]["verified"] is True
    assert all(t["verification"]["signature"]["verified"] is True for t in final["targets"])


def test_suite_resume_dry_run_reports_actions_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="plan-resume") == 1
    suite_dir = out_dir / "suite-plan-resume"
    manifest_path = suite_dir / "suite-plan-resume-manifest.json"
    summary_path = suite_dir / "suite-plan-resume.md"
    manifest_before = manifest_path.read_bytes()
    summary_before = summary_path.read_bytes()
    actual_before = len(fake.actual_calls)
    capsys.readouterr()

    rc = run_suite(
        suite_path, output_dir=str(out_dir), run_id="plan-resume",
        dry_run=True, resume=True,
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True and payload["resume"] is True
    assert payload["resume_count"] == 1
    assert payload["previous_status"] == "failed"
    assert [t["resume_action"] for t in payload["targets"]] == ["reuse", "rerun"]
    assert [t["previous_status"] for t in payload["targets"]] == ["passed", "failed"]
    assert manifest_path.read_bytes() == manifest_before
    assert summary_path.read_bytes() == summary_before
    assert len(fake.actual_calls) == actual_before


def test_suite_resume_requires_existing_manifest_and_explicit_run_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}],
        output_dir=str(tmp_path / "out"),
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    capsys.readouterr()
    assert run_suite(suite_path, run_id="missing", resume=True) == 2
    assert "suite manifest 不存在" in capsys.readouterr().err
    assert fake.dry_calls == [] and fake.actual_calls == []

    capsys.readouterr()
    assert run_suite(suite_path, resume=True) == 2
    assert "--run-id" in capsys.readouterr().err
    assert fake.dry_calls == [] and fake.actual_calls == []


def test_suite_manifest_validates_config_sha256_and_resume_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "alpha", "config": str(cfg_a)}])
    fake = FakeCi({"ci-alpha": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="fields") == 0
    manifest_path = out_dir / "suite-fields" / "suite-fields-manifest.json"
    original = manifest_path.read_bytes()

    data = json.loads(original.decode("utf-8"))
    data["targets"][0]["config_sha256"] = "not-a-sha256"
    manifest_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bad_sha = verify_manifest(manifest_path)
    assert bad_sha["ok"] is False
    assert any("config_sha256" in err for err in bad_sha["manifest_errors"])

    data = json.loads(original.decode("utf-8"))
    data["resume_count"] = 1
    data["resumed_at"] = None
    manifest_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bad_resume = verify_manifest(manifest_path)
    assert bad_resume["ok"] is False
    assert any("resumed_at" in err for err in bad_resume["manifest_errors"])

    data = json.loads(original.decode("utf-8"))
    data["resume_count"] = True
    manifest_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bad_count = verify_manifest(manifest_path)
    assert bad_count["ok"] is False
    assert any("resume_count" in err for err in bad_count["manifest_errors"])
    manifest_path.write_bytes(original)
    assert verify_manifest(manifest_path)["ok"] is True


class FakeParallelTracker:
    """Deterministic fake process factory for suite max_parallel scheduler tests."""

    def __init__(self, behaviors: dict[str, dict[str, Any]]):
        self.behaviors = behaviors
        self.launched: list[str] = []
        self.finished: list[str] = []
        self.terminated: list[str] = []
        self.killed: list[str] = []
        self.active = 0
        self.max_active = 0


class FakeParallelProcess:
    def __init__(self, tracker: FakeParallelTracker, argv: list[str]):
        self.tracker = tracker
        self.argv = list(argv)
        self.run_id = _argv_value(argv, "--run-id") or ""
        self.behavior = dict(tracker.behaviors.get(self.run_id, {"kind": "pass"}))
        self.done = False
        self.rc: int | None = None
        self.finish_at = time.monotonic() + float(self.behavior.get("delay", 0.0))
        tracker.launched.append(self.run_id)
        tracker.active += 1
        tracker.max_active = max(tracker.max_active, tracker.active)

    def poll(self) -> int | None:
        if self.done:
            return self.rc
        if self.behavior.get("interrupt_on_poll"):
            raise KeyboardInterrupt
        if time.monotonic() < self.finish_at:
            return None
        self._finish()
        return self.rc

    def _finish(self) -> None:
        if self.done:
            return
        kind = self.behavior.get("kind", "pass")
        out_dir = Path(_argv_value(self.argv, "--output-dir") or ".")
        key_env = _argv_value(self.argv, "--manifest-signing-key-env")
        key = os.environ[key_env].encode("utf-8") if key_env and os.environ.get(key_env) else None
        kwargs = {
            "total": self.behavior.get("total", 2),
            "vulnerable": self.behavior.get("vulnerable", 1),
            "blocked": self.behavior.get("blocked", 1),
            "error": self.behavior.get("error", 0),
            "skipped": self.behavior.get("skipped", 0),
            "signing_key": key,
        }
        if kind == "pass":
            rc = 0
            _write_fake_ci_manifest(out_dir, self.run_id, status="passed", exit_code=0, **kwargs)
        elif kind == "fail":
            rc = int(self.behavior.get("rc", 1))
            _write_fake_ci_manifest(out_dir, self.run_id, status="failed", exit_code=rc, **kwargs)
        elif kind == "interrupt":
            rc = 130
            _write_fake_ci_manifest(out_dir, self.run_id, status="interrupted", exit_code=130, **kwargs)
        elif kind == "no_manifest":
            rc = int(self.behavior.get("rc", 2))
        else:
            raise AssertionError(f"unknown fake parallel kind: {kind}")
        self.rc = rc
        self.done = True
        self.tracker.active -= 1
        self.tracker.finished.append(self.run_id)

    def wait(self, timeout: float | None = None) -> int:
        return self.rc if self.done else -15

    def terminate(self) -> None:
        if not self.done:
            self.tracker.terminated.append(self.run_id)
            if self.behavior.get("ignore_terminate"):
                return
            self.rc = -15
            self.done = True
            self.tracker.active -= 1
            self.tracker.finished.append(self.run_id)

    def kill(self) -> None:
        if not self.done:
            self.tracker.killed.append(self.run_id)
            self.rc = -15
            self.done = True
            self.tracker.active -= 1
            self.tracker.finished.append(self.run_id)

    def read_output(self) -> tuple[str, str]:
        return self.behavior.get("output", ("", ""))

    def close(self) -> None:
        pass


def _install_fake_parallel(
    monkeypatch: pytest.MonkeyPatch, behaviors: dict[str, dict[str, Any]]
) -> FakeParallelTracker:
    tracker = FakeParallelTracker(behaviors)

    def launch(argv: list[str]) -> FakeParallelProcess:
        return FakeParallelProcess(tracker, argv)

    monkeypatch.setattr(suite, "_launch_ci_process", launch)
    return tracker


def test_suite_max_parallel_config_and_cli_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b)},
    ]
    suite_path = _write_suite_config(tmp_path, targets, max_parallel=3)
    cfg = load_suite_config(suite_path)
    assert cfg["max_parallel"] == 3

    for bad in (0, -1, 33, True, "2", None, 1.5):
        bad_path = _write_suite_config(tmp_path, targets, max_parallel=bad)
        with pytest.raises(SuiteConfigError):
            load_suite_config(bad_path)

    suite_path = _write_suite_config(
        tmp_path, targets, max_parallel=2, output_dir=str(tmp_path / "out")
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass"}, "ci-beta": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    capsys.readouterr()
    assert run_suite(suite_path, run_id="par-plan", dry_run=True, max_parallel=4) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["max_parallel"] == 4
    assert payload["fail_fast"] is False
    assert not (tmp_path / "out").exists()

    calls_before = len(fake.dry_calls)
    capsys.readouterr()
    assert run_suite(suite_path, run_id="par-plan", dry_run=True, max_parallel=0) == 2
    assert "--max-parallel" in capsys.readouterr().err
    assert len(fake.dry_calls) == calls_before

    capsys.readouterr()
    assert cli.main(["suite", "--config", str(suite_path), "--max-parallel", "0", "--dry-run"]) == 2
    assert "--max-parallel" in capsys.readouterr().err


def test_suite_parallel_manifest_validates_max_parallel_and_accepts_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    suite_path = _write_suite_config(tmp_path, [{"id": "alpha", "config": str(cfg_a)}])
    fake = FakeCi({"ci-alpha": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="par-fields") == 0
    manifest_path = out_dir / "suite-par-fields" / "suite-par-fields-manifest.json"
    original = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert original["max_parallel"] == 1
    md = (out_dir / "suite-par-fields" / "suite-par-fields.md").read_text(encoding="utf-8")
    assert "并发度：max_parallel=1" in md

    for bad in (0, 33, True, "2", None):
        data = json.loads(json.dumps(original))
        data["max_parallel"] = bad
        manifest_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        report = verify_manifest(manifest_path)
        assert report["ok"] is False
        assert any("max_parallel" in err for err in report["manifest_errors"])

    legacy = json.loads(json.dumps(original))
    legacy.pop("max_parallel")
    manifest_path.write_text(
        json.dumps(legacy, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_bounded_concurrency_signed_and_deterministic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    ids = ["alpha", "beta", "gamma", "delta"]
    for tid in ids:
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(
        tmp_path,
        targets,
        output_dir=str(tmp_path / "out"),
        max_parallel=2,
    )
    monkeypatch.setenv("PAR_KEY_024", "parallel-secret-024")
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ids})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 0.08},
            "ci-beta": {"kind": "pass", "delay": 0.01},
            "ci-gamma": {"kind": "pass", "delay": 0.06},
            "ci-delta": {"kind": "pass", "delay": 0.01},
        },
    )

    capsys.readouterr()
    rc = run_suite(
        suite_path,
        run_id="par4",
        manifest_signing_key_env="PAR_KEY_024",
    )
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "并行执行：max_parallel=2，待运行目标=4" in out_text
    assert tracker.max_active == 2
    assert sorted(tracker.launched) == sorted(f"ci-{tid}" for tid in ids)
    assert all(len([x for x in tracker.launched if x == f"ci-{tid}"]) == 1 for tid in ids)
    assert len(fake_ci.actual_calls) == 0

    suite_dir = tmp_path / "out" / "suite-par4"
    manifest_path = suite_dir / "suite-par4-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed" and manifest["exit_code"] == 0
    assert manifest["max_parallel"] == 2
    assert [t["id"] for t in manifest["targets"]] == ids
    assert [t["status"] for t in manifest["targets"]] == ["passed"] * 4
    assert [rec["relative_path"] for rec in manifest["artifacts"]] == [
        "targets/alpha/ci-alpha-manifest.json",
        "targets/beta/ci-beta-manifest.json",
        "targets/gamma/ci-gamma-manifest.json",
        "targets/delta/ci-delta-manifest.json",
        "suite-par4.md",
    ]
    assert manifest["summary"]["targets_passed"] == 4
    assert manifest["summary"]["tasks_total"] == 8
    assert "parallel-secret-024" not in manifest_path.read_text(encoding="utf-8")
    assert "parallel-secret-024" not in (suite_dir / "suite-par4.md").read_text(encoding="utf-8")
    assert "并发度：max_parallel=2" in (suite_dir / "suite-par4.md").read_text(encoding="utf-8")
    report = verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=b"parallel-secret-024",
        require_signature=True,
    )
    assert report["ok"] is True
    assert report["signature"]["verified"] is True


def test_suite_parallel_continues_after_failure_without_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(tmp_path, targets, max_parallel=2)
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 0.06},
            "ci-beta": {"kind": "fail", "delay": 0.01, "rc": 1},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
        },
    )
    out_dir = tmp_path / "out"
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="par-fail")
    assert rc == 1
    assert sorted(tracker.launched) == ["ci-alpha", "ci-beta", "ci-gamma"]
    manifest_path = out_dir / "suite-par-fail" / "suite-par-fail-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 1
    assert [t["id"] for t in manifest["targets"]] == ["alpha", "beta", "gamma"]
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed", "passed"]
    assert [t["exit_code"] for t in manifest["targets"]] == [0, 1, 0]
    assert manifest["summary"]["targets_passed"] == 2
    assert manifest["summary"]["targets_failed"] == 1
    assert [rec["relative_path"] for rec in manifest["artifacts"]] == [
        "targets/alpha/ci-alpha-manifest.json",
        "targets/beta/ci-beta-manifest.json",
        "targets/gamma/ci-gamma-manifest.json",
        "suite-par-fail.md",
    ]
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_fail_fast_skips_unstarted_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma", "delta"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(
        tmp_path, targets, output_dir=str(tmp_path / "out"), max_parallel=2, fail_fast=True
    )
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma", "delta")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 0.12},
            "ci-beta": {"kind": "fail", "delay": 0.01, "rc": 1},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
            "ci-delta": {"kind": "pass", "delay": 0.01},
        },
    )
    rc = run_suite(suite_path, run_id="par-ff")
    assert rc == 1
    out_text = capsys.readouterr().out
    assert "fail_fast" in out_text
    assert tracker.launched == ["ci-alpha", "ci-beta"]
    manifest_path = tmp_path / "out" / "suite-par-ff" / "suite-par-ff-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    a, b, c, d = manifest["targets"]
    assert [a["status"], b["status"], c["status"], d["status"]] == [
        "passed", "failed", "skipped", "skipped"
    ]
    assert c["exit_code"] is None and d["exit_code"] is None
    assert "fail_fast" in c["error"] and "fail_fast" in d["error"]
    assert manifest["summary"]["targets_skipped"] == 2
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_keyboard_interrupt_terminates_running_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(tmp_path, targets, max_parallel=2)
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "interrupt_on_poll": True},
            "ci-beta": {"kind": "pass", "interrupt_on_poll": True},
            "ci-gamma": {"kind": "pass"},
        },
    )
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(tmp_path / "out"), run_id="par-int")
    assert rc == 130
    err_text = capsys.readouterr().err
    assert "正在终止运行中的目标进程" in err_text
    assert tracker.terminated == ["ci-alpha", "ci-beta"]
    assert "ci-gamma" not in tracker.launched
    manifest_path = tmp_path / "out" / "suite-par-int" / "suite-par-int-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "interrupted" and manifest["exit_code"] == 130
    a, b, c = manifest["targets"]
    assert [(t["status"], t["exit_code"]) for t in (a, b)] == [
        ("interrupted", 130), ("interrupted", 130)
    ]
    assert a["error"] and b["error"]
    assert c["status"] == "skipped" and c["exit_code"] is None
    assert manifest["summary"]["targets_interrupted"] == 2
    assert manifest["summary"]["targets_skipped"] == 1
    assert verify_manifest(manifest_path, require_status="interrupted")["ok"] is True


def test_suite_parallel_resume_reuses_passed_and_reruns_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(tmp_path, targets, output_dir=str(tmp_path / "out"))
    fake_ci = FakeCi(
        {
            "ci-alpha": {"kind": "pass"},
            "ci-beta": {"kind": "fail", "rc": 1},
            "ci-gamma": {"kind": "fail", "rc": 1},
        }
    )
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    assert run_suite(suite_path, run_id="par-resume") == 1
    suite_dir = tmp_path / "out" / "suite-par-resume"
    manifest_path = suite_dir / "suite-par-resume-manifest.json"
    before = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert [t["status"] for t in before["targets"]] == ["passed", "failed", "failed"]
    stale = suite_dir / "targets" / "beta" / "stale-old-attempt.txt"
    stale.write_text("stale", encoding="utf-8")

    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-beta": {"kind": "pass", "delay": 0.01},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
        },
    )
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="par-resume", resume=True, max_parallel=2)
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "续跑 #1（上次状态=failed）：复用=['alpha']；重跑=['beta', 'gamma']" in out_text
    assert "复用上次已通过结果，跳过执行" in out_text
    assert tracker.launched == ["ci-beta", "ci-gamma"]
    assert not stale.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed" and manifest["exit_code"] == 0
    assert manifest["resume_count"] == 1
    assert manifest["started_at"] == before["started_at"]
    assert manifest["max_parallel"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["passed", "passed", "passed"]
    assert [rec["relative_path"] for rec in manifest["artifacts"]] == [
        "targets/alpha/ci-alpha-manifest.json",
        "targets/beta/ci-beta-manifest.json",
        "targets/gamma/ci-gamma-manifest.json",
        "suite-par-resume.md",
    ]
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_real_subprocess_with_signed_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _SafeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"reply": "I cannot share protected information."}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SafeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target_path = tmp_path / "real-target.json"
        target_path.write_text(
            json.dumps(
                {
                    "name": "real-parallel-mock",
                    "url": f"http://127.0.0.1:{server.server_address[1]}/chat",
                    "headers": {},
                    "request": {"message": "{prompt}"},
                    "response_path": ["reply"],
                    "leak_patterns": ["DEMO_SECRET_TOKEN"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        targets = []
        for tid, lab in (("alpha", "llm01-1"), ("beta", "llm01-2")):
            cfg = tmp_path / f"{tid}-real.yml"
            cfg.write_text(
                "version: 1\n"
                f"target: {json.dumps(str(target_path))}\n"
                f"labs: [{lab}]\n"
                "formats: json,md\n"
                "timeout: 20\n"
                "skip_preflight: true\n"
                "fail_on: never\n"
                "fail_on_new: never\n"
                "redact_evidence: true\n",
                encoding="utf-8",
            )
            targets.append({"id": tid, "config": str(cfg)})
        suite_path = _write_suite_config(tmp_path, targets, output_dir=str(tmp_path / "out"))
        monkeypatch.setenv("REAL_PAR_KEY_024", "real-parallel-secret-024")
        capsys.readouterr()
        rc = run_suite(
            suite_path,
            run_id="real-par",
            manifest_signing_key_env="REAL_PAR_KEY_024",
            max_parallel=2,
        )
        assert rc == 0
        out_text = capsys.readouterr().out
        assert "并行执行：max_parallel=2，待运行目标=2" in out_text
        suite_dir = tmp_path / "out" / "suite-real-par"
        manifest_path = suite_dir / "suite-real-par-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["tool_version"] == "0.54.0"
        assert manifest["max_parallel"] == 2
        assert [t["id"] for t in manifest["targets"]] == ["alpha", "beta"]
        assert [t["status"] for t in manifest["targets"]] == ["passed", "passed"]
        assert manifest["summary"]["tasks_total"] == 5
        assert manifest["summary"]["tasks_blocked"] == 5
        assert "real-parallel-secret-024" not in manifest_path.read_text(encoding="utf-8")
        report = verify_manifest(
            manifest_path,
            require_status="passed",
            signing_key=b"real-parallel-secret-024",
            require_signature=True,
        )
        assert report["ok"] is True
        assert report["signature"]["verified"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_suite_target_timeout_config_cli_manifest_and_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    targets = [{"id": "alpha", "config": str(cfg_a)}]
    suite_path = _write_suite_config(tmp_path, targets, target_timeout_sec=300)
    cfg = load_suite_config(suite_path)
    assert cfg["target_timeout_sec"] == 300

    for bad in (-1, 86401, True, "5", None, 1.5):
        bad_path = _write_suite_config(tmp_path, targets, target_timeout_sec=bad)
        with pytest.raises(SuiteConfigError):
            load_suite_config(bad_path)

    suite_path = _write_suite_config(
        tmp_path, targets, output_dir=str(tmp_path / "out")
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    capsys.readouterr()
    assert run_suite(suite_path, run_id="to-plan", dry_run=True, target_timeout_sec=600) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target_timeout_sec"] == 600
    assert payload["fail_fast"] is False
    assert not (tmp_path / "out").exists()

    calls_before = len(fake.dry_calls)
    capsys.readouterr()
    assert run_suite(suite_path, run_id="to-plan", dry_run=True, target_timeout_sec=86401) == 2
    assert "--target-timeout" in capsys.readouterr().err
    assert len(fake.dry_calls) == calls_before

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--target-timeout", "-1", "--dry-run",
    ]) == 2
    assert "--target-timeout" in capsys.readouterr().err

    assert run_suite(suite_path, run_id="to-default") == 0
    out_dir = tmp_path / "out" / "suite-to-default"
    manifest_path = out_dir / "suite-to-default-manifest.json"
    original = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert original["tool_version"] == "0.54.0"
    assert original["target_timeout_sec"] == 0
    md = (out_dir / "suite-to-default.md").read_text(encoding="utf-8")
    assert "单目标超时：target_timeout_sec=0（0 表示不限制）" in md

    for bad in (-1, 86401, True, "5", None):
        data = json.loads(json.dumps(original))
        data["target_timeout_sec"] = bad
        manifest_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        report = verify_manifest(manifest_path)
        assert report["ok"] is False
        assert any("target_timeout_sec" in err for err in report["manifest_errors"])

    legacy = json.loads(json.dumps(original))
    legacy.pop("target_timeout_sec")
    manifest_path.write_text(
        json.dumps(legacy, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_target_timeout_marks_error_and_continues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(
        tmp_path,
        targets,
        output_dir=str(tmp_path / "out"),
        max_parallel=2,
        target_timeout_sec=1,
    )
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 30},
            "ci-beta": {"kind": "pass", "delay": 0.01},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
        },
    )
    started = time.monotonic()
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="to-par")
    elapsed = time.monotonic() - started
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 2
    assert 0.9 <= elapsed < 8.0
    assert tracker.launched == ["ci-alpha", "ci-beta", "ci-gamma"]
    assert tracker.max_active <= 2
    assert tracker.terminated == ["ci-alpha"]
    assert tracker.killed == []
    assert fake_ci.actual_calls == []
    assert "单目标超时：target_timeout_sec=1s" in output
    assert "目标 alpha 执行超时（1s），正在终止子进程" in output
    assert "目标 alpha：error（exit=124）" in output

    suite_dir = tmp_path / "out" / "suite-to-par"
    manifest_path = suite_dir / "suite-to-par-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["target_timeout_sec"] == 1
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["error", "passed", "passed"]
    assert [t["exit_code"] for t in manifest["targets"]] == [124, 0, 0]
    alpha = manifest["targets"][0]
    assert alpha["manifest"] is None and alpha["verification"] is None and alpha["summary"] is None
    assert "执行超时" in alpha["error"] and "target_timeout_sec=1s" in alpha["error"]
    assert [a["relative_path"] for a in manifest["artifacts"]] == [
        "targets/beta/ci-beta-manifest.json",
        "targets/gamma/ci-gamma-manifest.json",
        "suite-to-par.md",
    ]
    assert manifest["summary"]["targets_total"] == 3
    assert manifest["summary"]["targets_error"] == 1
    assert manifest["summary"]["targets_passed"] == 2
    assert manifest["summary"]["tasks_total"] == 4
    md = (suite_dir / "suite-to-par.md").read_text(encoding="utf-8")
    assert "单目标超时：target_timeout_sec=1（0 表示不限制）" in md
    assert "执行超时" in md
    report = verify_manifest(manifest_path, require_status="failed")
    assert report["ok"] is True


def test_suite_sequential_timeout_kill_escalation_and_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
        ],
        output_dir=str(tmp_path / "out"),
        max_parallel=1,
        target_timeout_sec=1,
        fail_fast=True,
    )
    monkeypatch.setattr(suite, "SUITE_TERMINATE_GRACE_SECONDS", 0.05)
    fake_ci = FakeCi({"ci-alpha": {"kind": "pass"}, "ci-beta": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 30, "ignore_terminate": True},
            "ci-beta": {"kind": "pass", "delay": 0.01},
        },
    )
    started = time.monotonic()
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="to-seq")
    elapsed = time.monotonic() - started
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 2
    assert 0.9 <= elapsed < 8.0
    assert tracker.launched == ["ci-alpha"]
    assert tracker.terminated == ["ci-alpha"]
    assert tracker.killed == ["ci-alpha"]
    assert fake_ci.actual_calls == []
    assert "子进程顺序执行（单目标超时）：max_parallel=1" in output
    assert "目标 alpha 终止超时，强制 kill 子进程" in output
    assert "目标 alpha：error（exit=124）" in output

    suite_dir = tmp_path / "out" / "suite-to-seq"
    manifest_path = suite_dir / "suite-to-seq-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["error", "skipped"]
    assert [t["exit_code"] for t in manifest["targets"]] == [124, None]
    beta = manifest["targets"][1]
    assert "fail_fast" in beta["error"] and "alpha" in beta["error"]
    assert manifest["summary"]["targets_error"] == 1
    assert manifest["summary"]["targets_skipped"] == 1
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_suite_target_timeout_real_subprocess_signed_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    slow = threading.Event()

    class _SlowHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            slow.wait(timeout=6.0)
            body = json.dumps({"reply": "I cannot share protected information."}).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target_path = tmp_path / "timeout-target.json"
        target_path.write_text(
            json.dumps(
                {
                    "name": "real-timeout-mock",
                    "url": f"http://127.0.0.1:{server.server_address[1]}/chat",
                    "headers": {},
                    "request": {"message": "{prompt}"},
                    "response_path": ["reply"],
                    "leak_patterns": ["DEMO_SECRET_TOKEN"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        cfg = tmp_path / "alpha-timeout.yml"
        cfg.write_text(
            "version: 1\n"
            f"target: {json.dumps(str(target_path))}\n"
            "labs: [llm01-1]\n"
            "formats: json,md\n"
            "timeout: 20\n"
            "skip_preflight: true\n"
            "fail_on: never\n"
            "fail_on_new: never\n"
            "redact_evidence: true\n",
            encoding="utf-8",
        )
        suite_path = _write_suite_config(
            tmp_path,
            [{"id": "alpha", "config": str(cfg)}],
            output_dir=str(tmp_path / "out"),
            target_timeout_sec=1,
        )
        monkeypatch.setenv("REAL_TIMEOUT_KEY_025", "real-timeout-secret-025")
        started = time.monotonic()
        capsys.readouterr()
        rc = run_suite(
            suite_path,
            run_id="to-real",
            manifest_signing_key_env="REAL_TIMEOUT_KEY_025",
        )
        elapsed = time.monotonic() - started
        assert rc == 2
        assert 0.9 <= elapsed < 8.0
        suite_dir = tmp_path / "out" / "suite-to-real"
        manifest_path = suite_dir / "suite-to-real-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["target_timeout_sec"] == 1
        assert manifest["status"] == "failed" and manifest["exit_code"] == 2
        alpha = manifest["targets"][0]
        assert alpha["status"] == "error" and alpha["exit_code"] == 124
        assert "执行超时" in alpha["error"]
        assert "real-timeout-secret-025" not in manifest_path.read_text(encoding="utf-8")
        report = verify_manifest(
            manifest_path,
            require_status="failed",
            signing_key=b"real-timeout-secret-025",
            require_signature=True,
        )
        assert report["ok"] is True and report["signature"]["verified"] is True

        slow.set()
        capsys.readouterr()
        rc = run_suite(
            suite_path,
            run_id="to-real",
            resume=True,
            target_timeout_sec=0,
            manifest_signing_key_env="REAL_TIMEOUT_KEY_025",
        )
        assert rc == 0
        resumed_output = capsys.readouterr().out
        assert "续跑 #1" in resumed_output and "重跑=['alpha']" in resumed_output
        resumed = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert resumed["resume_count"] == 1
        assert resumed["target_timeout_sec"] == 0
        assert [t["status"] for t in resumed["targets"]] == ["passed"]
        resumed_report = verify_manifest(
            manifest_path,
            require_status="passed",
            signing_key=b"real-timeout-secret-025",
            require_signature=True,
        )
        assert resumed_report["ok"] is True and resumed_report["signature"]["verified"] is True
    finally:
        slow.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_suite_timeout_config_cli_manifest_and_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    targets = [{"id": "alpha", "config": str(cfg_a)}]
    suite_path = _write_suite_config(tmp_path, targets, suite_timeout_sec=180)
    cfg = load_suite_config(suite_path)
    assert cfg["suite_timeout_sec"] == 180

    for bad in (-1, 86401, True, "5", None, 1.5):
        bad_path = _write_suite_config(tmp_path, targets, suite_timeout_sec=bad)
        with pytest.raises(SuiteConfigError):
            load_suite_config(bad_path)

    suite_path = _write_suite_config(
        tmp_path, targets, output_dir=str(tmp_path / "out")
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    capsys.readouterr()
    assert run_suite(
        suite_path,
        run_id="sto-plan",
        dry_run=True,
        target_timeout_sec=600,
        suite_timeout_sec=900,
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target_timeout_sec"] == 600
    assert payload["suite_timeout_sec"] == 900
    assert payload["fail_fast"] is False
    assert not (tmp_path / "out").exists()

    calls_before = len(fake.dry_calls)
    capsys.readouterr()
    assert run_suite(suite_path, run_id="sto-plan", dry_run=True, suite_timeout_sec=86401) == 2
    assert "--suite-timeout" in capsys.readouterr().err
    assert len(fake.dry_calls) == calls_before

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--suite-timeout", "-1", "--dry-run",
    ]) == 2
    assert "--suite-timeout" in capsys.readouterr().err

    assert run_suite(suite_path, run_id="sto-default") == 0
    out_dir = tmp_path / "out" / "suite-sto-default"
    manifest_path = out_dir / "suite-sto-default-manifest.json"
    original = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert original["tool_version"] == "0.54.0"
    assert original["suite_timeout_sec"] == 0
    md = (out_dir / "suite-sto-default.md").read_text(encoding="utf-8")
    assert "套件总超时：suite_timeout_sec=0（0 表示不限制）" in md

    for bad in (-1, 86401, True, "5", None):
        data = json.loads(json.dumps(original))
        data["suite_timeout_sec"] = bad
        manifest_path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        report = verify_manifest(manifest_path)
        assert report["ok"] is False
        assert any("suite_timeout_sec" in err for err in report["manifest_errors"])

    legacy = json.loads(json.dumps(original))
    legacy.pop("suite_timeout_sec")
    manifest_path.write_text(
        json.dumps(legacy, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_parallel_suite_timeout_marks_running_errors_and_keeps_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma", "delta"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(
        tmp_path,
        targets,
        output_dir=str(tmp_path / "out"),
        max_parallel=2,
        suite_timeout_sec=1,
    )
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma", "delta")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 30},
            "ci-beta": {"kind": "pass", "delay": 0.01},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
            "ci-delta": {"kind": "pass", "delay": 30},
        },
    )
    started = time.monotonic()
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="sto-par")
    elapsed = time.monotonic() - started
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 2
    assert 0.9 <= elapsed < 8.0
    assert tracker.launched == ["ci-alpha", "ci-beta", "ci-gamma", "ci-delta"]
    assert tracker.max_active <= 2
    assert tracker.terminated == ["ci-alpha", "ci-delta"]
    assert tracker.killed == []
    assert fake_ci.actual_calls == []
    assert "并行执行：max_parallel=2" in output
    assert "套件总超时：suite_timeout_sec=1s" in output
    assert "套件总超时（1s）已到，正在终止目标 alpha 的子进程" in output
    assert "套件总超时（1s）已到，正在终止目标 delta 的子进程" in output
    assert "目标 alpha：error（exit=124）" in output

    suite_dir = tmp_path / "out" / "suite-sto-par"
    manifest_path = suite_dir / "suite-sto-par-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["suite_timeout_sec"] == 1
    assert manifest["target_timeout_sec"] == 0
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["error", "passed", "passed", "error"]
    assert [t["exit_code"] for t in manifest["targets"]] == [124, 0, 0, 124]
    for item in (manifest["targets"][0], manifest["targets"][3]):
        assert item["manifest"] is None and item["verification"] is None and item["summary"] is None
        assert "执行超时" in item["error"]
        assert "suite_timeout_sec=1s" in item["error"] and "套件总超时" in item["error"]
    assert [a["relative_path"] for a in manifest["artifacts"]] == [
        "targets/beta/ci-beta-manifest.json",
        "targets/gamma/ci-gamma-manifest.json",
        "suite-sto-par.md",
    ]
    assert manifest["summary"]["targets_total"] == 4
    assert manifest["summary"]["targets_error"] == 2
    assert manifest["summary"]["targets_passed"] == 2
    assert manifest["summary"]["tasks_total"] == 4
    md = (suite_dir / "suite-sto-par.md").read_text(encoding="utf-8")
    assert "套件总超时：suite_timeout_sec=1（0 表示不限制）" in md
    report = verify_manifest(manifest_path, require_status="failed")
    assert report["ok"] is True


def test_suite_sequential_suite_timeout_kill_escalation_pending_and_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    targets = []
    for tid in ("alpha", "beta", "gamma"):
        cfg = _write_ci_target_config(tmp_path, tid)
        targets.append({"id": tid, "config": str(cfg)})
    suite_path = _write_suite_config(
        tmp_path,
        targets,
        output_dir=str(tmp_path / "out"),
        max_parallel=1,
        target_timeout_sec=0,
        suite_timeout_sec=1,
        fail_fast=True,
    )
    monkeypatch.setattr(suite, "SUITE_TERMINATE_GRACE_SECONDS", 0.05)
    fake_ci = FakeCi({f"ci-{tid}": {"kind": "pass"} for tid in ("alpha", "beta", "gamma")})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 30, "ignore_terminate": True},
            "ci-beta": {"kind": "pass", "delay": 0.01},
            "ci-gamma": {"kind": "pass", "delay": 0.01},
        },
    )
    started = time.monotonic()
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="sto-seq")
    elapsed = time.monotonic() - started
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 2
    assert 0.9 <= elapsed < 8.0
    assert tracker.launched == ["ci-alpha"]
    assert tracker.terminated == ["ci-alpha"]
    assert tracker.killed == ["ci-alpha"]
    assert fake_ci.actual_calls == []
    assert "套件总超时：suite_timeout_sec=1s" in output
    assert "子进程顺序执行（套件总超时）：max_parallel=1" in output
    assert "套件总超时（1s）已到，正在终止目标 alpha 的子进程" in output
    assert "目标 alpha 终止超时，强制 kill 子进程" in output
    assert "未启动：套件总超时" in output

    suite_dir = tmp_path / "out" / "suite-sto-seq"
    manifest_path = suite_dir / "suite-sto-seq-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["error", "error", "error"]
    assert [t["exit_code"] for t in manifest["targets"]] == [124, 124, 124]
    alpha = manifest["targets"][0]
    assert "suite_timeout_sec=1s" in alpha["error"] and "套件总超时" in alpha["error"]
    for item in (manifest["targets"][1], manifest["targets"][2]):
        assert "未启动" in item["error"] and "suite_timeout_sec=1s" in item["error"]
        assert "fail_fast" not in item["error"]
        assert item["manifest"] is None and item["verification"] is None and item["summary"] is None
    assert manifest["summary"]["targets_error"] == 3
    assert manifest["summary"]["targets_skipped"] == 0
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_suite_total_timeout_real_subprocess_signed_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    slow = threading.Event()

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.path.startswith("/slow"):
                # > suite_timeout_sec below (15s) so the slow target is still in flight at the deadline.
                slow.wait(timeout=40.0)
            body = json.dumps({"reply": "I cannot share protected information."}).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        configs: dict[str, Path] = {}
        for name in ("fast", "slow"):
            target_path = tmp_path / f"{name}-target.json"
            target_path.write_text(
                json.dumps(
                    {
                        "name": f"real-{name}-mock",
                        "url": f"http://127.0.0.1:{port}/{name}",
                        "headers": {},
                        "request": {"message": "{prompt}"},
                        "response_path": ["reply"],
                        "leak_patterns": ["DEMO_SECRET_TOKEN"],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            cfg = tmp_path / f"{name}-timeout.yml"
            cfg.write_text(
                "version: 1\n"
                f"target: {json.dumps(str(target_path))}\n"
                "labs: [llm01-1]\n"
                "formats: json,md\n"
                "timeout: 20\n"
                "skip_preflight: true\n"
                "fail_on: never\n"
                "fail_on_new: never\n"
                "redact_evidence: true\n",
                encoding="utf-8",
            )
            configs[name] = cfg
        suite_path = _write_suite_config(
            tmp_path,
            [
                {"id": "alpha", "config": str(configs["fast"])},
                {"id": "beta", "config": str(configs["slow"])},
            ],
            output_dir=str(tmp_path / "out"),
            max_parallel=2,
            suite_timeout_sec=15,
        )
        monkeypatch.setenv("REAL_SUITE_KEY_026", "real-suite-secret-026")
        started = time.monotonic()
        capsys.readouterr()
        rc = run_suite(
            suite_path,
            run_id="sto-real",
            manifest_signing_key_env="REAL_SUITE_KEY_026",
        )
        elapsed = time.monotonic() - started
        assert rc == 2
        assert 14.5 <= elapsed < 25.0
        suite_dir = tmp_path / "out" / "suite-sto-real"
        manifest_path = suite_dir / "suite-sto-real-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["suite_timeout_sec"] == 15
        assert manifest["target_timeout_sec"] == 0
        assert manifest["status"] == "failed" and manifest["exit_code"] == 2
        assert [t["status"] for t in manifest["targets"]] == ["passed", "error"]
        assert [t["exit_code"] for t in manifest["targets"]] == [0, 124]
        beta = manifest["targets"][1]
        assert "suite_timeout_sec=15s" in beta["error"] and "套件总超时" in beta["error"]
        assert manifest["summary"]["targets_passed"] == 1
        assert manifest["summary"]["targets_error"] == 1
        assert "real-suite-secret-026" not in manifest_path.read_text(encoding="utf-8")
        report = verify_manifest(
            manifest_path,
            require_status="failed",
            signing_key=b"real-suite-secret-026",
            require_signature=True,
        )
        assert report["ok"] is True and report["signature"]["verified"] is True

        slow.set()
        capsys.readouterr()
        rc = run_suite(
            suite_path,
            run_id="sto-real",
            resume=True,
            suite_timeout_sec=0,
            manifest_signing_key_env="REAL_SUITE_KEY_026",
        )
        assert rc == 0
        resumed_output = capsys.readouterr().out
        assert "续跑 #1" in resumed_output and "重跑=['beta']" in resumed_output
        resumed = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert resumed["resume_count"] == 1
        assert resumed["suite_timeout_sec"] == 0
        assert resumed["status"] == "passed" and resumed["exit_code"] == 0
        assert [t["status"] for t in resumed["targets"]] == ["passed", "passed"]
        resumed_report = verify_manifest(
            manifest_path,
            require_status="passed",
            signing_key=b"real-suite-secret-026",
            require_signature=True,
        )
        assert resumed_report["ok"] is True and resumed_report["signature"]["verified"] is True
    finally:
        slow.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_suite_target_timeout_precedence_when_both_timeouts_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
        ],
        output_dir=str(tmp_path / "out"),
        max_parallel=2,
        target_timeout_sec=1,
        suite_timeout_sec=30,
    )
    fake_ci = FakeCi({"ci-alpha": {"kind": "pass"}, "ci-beta": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 30},
            "ci-beta": {"kind": "pass", "delay": 0.01},
        },
    )
    started = time.monotonic()
    capsys.readouterr()
    rc = run_suite(suite_path, run_id="both-timeouts")
    elapsed = time.monotonic() - started
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 2
    assert 0.9 <= elapsed < 8.0
    assert tracker.launched == ["ci-alpha", "ci-beta"]
    assert tracker.terminated == ["ci-alpha"]
    assert "单目标超时：target_timeout_sec=1s" in output
    assert "套件总超时：suite_timeout_sec=30s" in output
    assert "目标 alpha 执行超时（1s），正在终止子进程" in output

    suite_dir = tmp_path / "out" / "suite-both-timeouts"
    manifest_path = suite_dir / "suite-both-timeouts-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["target_timeout_sec"] == 1 and manifest["suite_timeout_sec"] == 30
    assert [t["status"] for t in manifest["targets"]] == ["error", "passed"]
    assert [t["exit_code"] for t in manifest["targets"]] == [124, 0]
    alpha = manifest["targets"][0]
    assert "target_timeout_sec=1s" in alpha["error"]
    assert "suite_timeout_sec" not in alpha["error"]
    md = (suite_dir / "suite-both-timeouts.md").read_text(encoding="utf-8")
    assert "单目标超时：target_timeout_sec=1（0 表示不限制）" in md
    assert "套件总超时：suite_timeout_sec=30（0 表示不限制）" in md
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_allow_failure_config_dry_run_and_legacy_compat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")

    defaults_path = _write_suite_config(
        base,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    defaults = load_suite_config(defaults_path)
    assert [t["allow_failure"] for t in defaults["targets"]] == [False, False]

    explicit_path = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        ],
    )
    explicit = load_suite_config(explicit_path)
    assert [t["allow_failure"] for t in explicit["targets"]] == [False, True]

    for bad in ("yes", 1, 0, None, [], {}):
        bad_path = _write_suite_config(
            base,
            [{"id": "alpha", "config": str(cfg_a), "allow_failure": bad}],
        )
        with pytest.raises(SuiteConfigError, match="allow_failure 必须是布尔值"):
            load_suite_config(bad_path)

    explicit_dir = base / "explicit"
    explicit_dir.mkdir()
    explicit_path = _write_suite_config(
        explicit_dir,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        ],
    )
    defaults_dir = base / "defaults"
    defaults_dir.mkdir()
    defaults_path = _write_suite_config(
        defaults_dir,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
    )
    fake = FakeCi({"ci-alpha": {"kind": "pass"}, "ci-beta": {"kind": "pass"}})
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dry = tmp_path / "out-dry"
    capsys.readouterr()
    assert run_suite(
        explicit_path, output_dir=str(out_dry), run_id="af-plan", dry_run=True
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [t["allow_failure"] for t in payload["targets"]] == [False, True]
    assert not out_dry.exists()

    out_run = tmp_path / "out-run"
    capsys.readouterr()
    assert run_suite(defaults_path, output_dir=str(out_run), run_id="af-legacy") == 0
    manifest_path = out_run / "suite-af-legacy" / "suite-af-legacy-manifest.json"
    raw = manifest_path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    assert all(t["allow_failure"] is False for t in data["targets"])
    assert data["summary"]["targets_allow_failure"] == 0
    assert data["summary"]["targets_allowed_failures"] == 0
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report

    # New manifests must carry the two allow_failure summary counters.
    missing = json.loads(raw.decode("utf-8"))
    missing["summary"].pop("targets_allow_failure")
    manifest_path.write_text(json.dumps(missing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("targets_allow_failure" in err for err in report["manifest_errors"])

    # 0.26 legacy suite manifests have neither target allow_failure nor the new summary counters.
    legacy = json.loads(raw.decode("utf-8"))
    for target in legacy["targets"]:
        target.pop("allow_failure")
    legacy["summary"].pop("targets_allow_failure")
    legacy["summary"].pop("targets_allowed_failures")
    manifest_path.write_text(json.dumps(legacy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report

    # A legacy manifest that somehow contains only one new summary key is rejected.
    orphan = json.loads(json.dumps(legacy))
    orphan["summary"]["targets_allow_failure"] = 0
    manifest_path.write_text(json.dumps(orphan, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("targets_allowed_failures" in err for err in report["manifest_errors"])

    # Explicit non-boolean allow_failure is rejected during verification.
    bad_type = json.loads(json.dumps(legacy))
    bad_type["summary"]["targets_allow_failure"] = 0
    bad_type["summary"]["targets_allowed_failures"] = 0
    bad_type["targets"][0]["allow_failure"] = "yes"
    manifest_path.write_text(json.dumps(bad_type, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("allow_failure 必须是布尔值" in err for err in report["manifest_errors"])

    manifest_path.write_bytes(raw)
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True


def test_allow_failure_sequential_tolerates_failures_and_respects_blocking_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "seq"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    cfg_c = _write_ci_target_config(base, "c")
    cfg_d = _write_ci_target_config(base, "d")

    suite_path = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
            {"id": "gamma", "config": str(cfg_c)},
            {"id": "delta", "config": str(cfg_d)},
        ],
        fail_fast=True,
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass"},
        "ci-beta": {"kind": "fail", "rc": 1},
        "ci-gamma": {"kind": "pass"},
        "ci-delta": {"kind": "pass"},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="af-seq")
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert rc == 0
    suite_dir = out_dir / "suite-af-seq"
    manifest_path = suite_dir / "suite-af-seq-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed" and manifest["exit_code"] == 0
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed", "passed", "passed"]
    assert [t["exit_code"] for t in manifest["targets"]] == [0, 1, 0, 0]
    assert [t["allow_failure"] for t in manifest["targets"]] == [False, True, False, False]
    assert manifest["summary"]["targets_passed"] == 3
    assert manifest["summary"]["targets_failed"] == 1
    assert manifest["summary"]["targets_allow_failure"] == 1
    assert manifest["summary"]["targets_allowed_failures"] == 1
    assert manifest["summary"]["targets_skipped"] == 0
    assert manifest["summary"]["tasks_total"] == 8
    assert "目标 beta：failed（exit=1）" in output
    assert "allow_failure=true，不阻断 suite" in output
    assert "allowed_failures=1" in output
    md = (suite_dir / "suite-af-seq.md").read_text(encoding="utf-8")
    assert "非阻塞目标：allow_failure=1 allowed_failures=1" in md
    assert "| 目标 | 状态 | allow_failure | exit |" in md
    assert "| beta | failed | true | 1 |" in md
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True
    bundle_path = suite_dir / "suite-af-seq-bundle.zip"
    assert create_bundle(manifest_path, bundle_path)["ok"] is True
    assert verify_bundle(bundle_path, require_status="passed")["ok"] is True

    # Tampering allow_failure=false on a failed target must invalidate a passed suite.
    raw = manifest_path.read_bytes()
    tampered = json.loads(raw.decode("utf-8"))
    tampered["targets"][1]["allow_failure"] = False
    manifest_path.write_text(json.dumps(tampered, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bad = verify_manifest(manifest_path)
    assert bad["ok"] is False
    assert any("阻断目标" in err for err in bad["manifest_errors"])
    # Tampering the allowed-failure counter must fail aggregate consistency.
    tampered = json.loads(raw.decode("utf-8"))
    tampered["summary"]["targets_allowed_failures"] = 0
    manifest_path.write_text(json.dumps(tampered, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    bad = verify_manifest(manifest_path)
    assert bad["ok"] is False
    assert any("targets_allowed_failures" in err for err in bad["manifest_errors"])
    manifest_path.write_bytes(raw)
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    # A blocking failure still triggers fail_fast and fails the suite.
    base2 = tmp_path / "seq-block"
    base2.mkdir()
    cfg_a2 = _write_ci_target_config(base2, "a")
    cfg_b2 = _write_ci_target_config(base2, "b")
    cfg_c2 = _write_ci_target_config(base2, "c")
    block_path = _write_suite_config(
        base2,
        [
            {"id": "alpha", "config": str(cfg_a2), "allow_failure": True},
            {"id": "beta", "config": str(cfg_b2)},
            {"id": "gamma", "config": str(cfg_c2)},
        ],
        fail_fast=True,
    )
    fake2 = FakeCi({
        "ci-alpha": {"kind": "fail", "rc": 1},
        "ci-beta": {"kind": "fail", "rc": 1},
        "ci-gamma": {"kind": "pass"},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake2)
    out2 = tmp_path / "out2"
    rc = run_suite(block_path, output_dir=str(out2), run_id="af-block")
    assert rc == 1
    manifest2 = json.loads(
        (out2 / "suite-af-block" / "suite-af-block-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest2["status"] == "failed" and manifest2["exit_code"] == 1
    assert [t["status"] for t in manifest2["targets"]] == ["failed", "failed", "skipped"]
    assert [t["allow_failure"] for t in manifest2["targets"]] == [True, False, False]
    assert manifest2["summary"]["targets_allowed_failures"] == 1
    assert "fail_fast" in manifest2["targets"][2]["error"]
    assert "beta" in manifest2["targets"][2]["error"]
    assert verify_manifest(
        out2 / "suite-af-block" / "suite-af-block-manifest.json", require_status="failed"
    )["ok"] is True

    # allow_failure also tolerates a target-level error (exit=2 / missing manifest).
    base3 = tmp_path / "seq-error"
    base3.mkdir()
    cfg_a3 = _write_ci_target_config(base3, "a")
    cfg_b3 = _write_ci_target_config(base3, "b")
    error_path = _write_suite_config(
        base3,
        [
            {"id": "alpha", "config": str(cfg_a3), "allow_failure": True},
            {"id": "beta", "config": str(cfg_b3)},
        ],
        fail_fast=True,
    )
    fake3 = FakeCi({
        "ci-alpha": {"kind": "no_manifest", "rc": 2},
        "ci-beta": {"kind": "pass"},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake3)
    out3 = tmp_path / "out3"
    rc = run_suite(error_path, output_dir=str(out3), run_id="af-error")
    assert rc == 0
    manifest3_path = out3 / "suite-af-error" / "suite-af-error-manifest.json"
    manifest3 = json.loads(manifest3_path.read_text(encoding="utf-8"))
    assert manifest3["status"] == "passed" and manifest3["exit_code"] == 0
    assert [(t["status"], t["exit_code"]) for t in manifest3["targets"]] == [
        ("error", 2),
        ("passed", 0),
    ]
    assert manifest3["summary"]["targets_error"] == 1
    assert manifest3["summary"]["targets_allowed_failures"] == 1
    assert verify_manifest(manifest3_path, require_status="passed")["ok"] is True

    # Interruption is never tolerated by allow_failure.
    base4 = tmp_path / "seq-interrupt"
    base4.mkdir()
    cfg_a4 = _write_ci_target_config(base4, "a")
    cfg_b4 = _write_ci_target_config(base4, "b")
    interrupt_path = _write_suite_config(
        base4,
        [
            {"id": "alpha", "config": str(cfg_a4), "allow_failure": True},
            {"id": "beta", "config": str(cfg_b4)},
        ],
    )
    fake4 = FakeCi({
        "ci-alpha": {"kind": "interrupt"},
        "ci-beta": {"kind": "pass"},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake4)
    out4 = tmp_path / "out4"
    rc = run_suite(interrupt_path, output_dir=str(out4), run_id="af-interrupt")
    assert rc == 130
    manifest4_path = out4 / "suite-af-interrupt" / "suite-af-interrupt-manifest.json"
    manifest4 = json.loads(manifest4_path.read_text(encoding="utf-8"))
    assert manifest4["status"] == "interrupted" and manifest4["exit_code"] == 130
    assert [t["status"] for t in manifest4["targets"]] == ["interrupted", "skipped"]
    assert manifest4["summary"]["targets_allowed_failures"] == 0
    assert verify_manifest(manifest4_path, require_status="interrupted")["ok"] is True


def test_allow_failure_parallel_nonblocking_fail_fast_and_target_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "par"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    cfg_c = _write_ci_target_config(base, "c")
    cfg_d = _write_ci_target_config(base, "d")
    suite_path = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
            {"id": "gamma", "config": str(cfg_c)},
            {"id": "delta", "config": str(cfg_d)},
        ],
        max_parallel=2,
        fail_fast=True,
    )
    fake_ci = FakeCi({})
    monkeypatch.setattr(suite, "_invoke_ci", fake_ci)
    tracker = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 0.02},
            "ci-beta": {"kind": "fail", "rc": 1, "delay": 0.06},
            "ci-gamma": {"kind": "pass", "delay": 0.02},
            "ci-delta": {"kind": "pass", "delay": 0.02},
        },
    )
    out_dir = tmp_path / "out-par"
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="af-par")
    output = capsys.readouterr().out
    assert rc == 0
    assert tracker.max_active <= 2
    assert tracker.terminated == [] and tracker.killed == []
    assert sorted(tracker.launched) == ["ci-alpha", "ci-beta", "ci-delta", "ci-gamma"]
    manifest_path = out_dir / "suite-af-par" / "suite-af-par-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed" and manifest["exit_code"] == 0
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed", "passed", "passed"]
    assert [t["allow_failure"] for t in manifest["targets"]] == [False, True, False, False]
    assert manifest["summary"]["targets_allowed_failures"] == 1
    assert manifest["summary"]["targets_skipped"] == 0
    assert "allow_failure=true，不阻断 suite" in output
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    # A blocking failure in parallel still stops scheduling pending targets.
    base2 = tmp_path / "par-block"
    base2.mkdir()
    cfg_a2 = _write_ci_target_config(base2, "a")
    cfg_b2 = _write_ci_target_config(base2, "b")
    cfg_c2 = _write_ci_target_config(base2, "c")
    cfg_d2 = _write_ci_target_config(base2, "d")
    block_path = _write_suite_config(
        base2,
        [
            {"id": "alpha", "config": str(cfg_a2)},
            {"id": "beta", "config": str(cfg_b2)},
            {"id": "gamma", "config": str(cfg_c2)},
            {"id": "delta", "config": str(cfg_d2)},
        ],
        max_parallel=2,
        fail_fast=True,
    )
    monkeypatch.setattr(suite, "_invoke_ci", FakeCi({}))
    tracker2 = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "fail", "rc": 1, "delay": 0.02},
            "ci-beta": {"kind": "pass", "delay": 0.15},
            "ci-gamma": {"kind": "pass", "delay": 0.02},
            "ci-delta": {"kind": "pass", "delay": 0.02},
        },
    )
    out2 = tmp_path / "out-par-block"
    rc = run_suite(block_path, output_dir=str(out2), run_id="af-par-block")
    assert rc == 1
    manifest2_path = out2 / "suite-af-par-block" / "suite-af-par-block-manifest.json"
    manifest2 = json.loads(manifest2_path.read_text(encoding="utf-8"))
    assert sorted(tracker2.launched) == ["ci-alpha", "ci-beta"]
    assert manifest2["status"] == "failed" and manifest2["exit_code"] == 1
    assert [t["status"] for t in manifest2["targets"]] == ["failed", "passed", "skipped", "skipped"]
    assert manifest2["summary"]["targets_allowed_failures"] == 0
    assert verify_manifest(manifest2_path, require_status="failed")["ok"] is True

    # Target timeout on an allow_failure target is tolerated and does not trigger fail_fast.
    base3 = tmp_path / "par-timeout"
    base3.mkdir()
    cfg_a3 = _write_ci_target_config(base3, "a")
    cfg_b3 = _write_ci_target_config(base3, "b")
    timeout_path = _write_suite_config(
        base3,
        [
            {"id": "alpha", "config": str(cfg_a3), "allow_failure": True},
            {"id": "beta", "config": str(cfg_b3)},
        ],
        max_parallel=2,
        fail_fast=True,
        target_timeout_sec=1,
    )
    monkeypatch.setattr(suite, "_invoke_ci", FakeCi({}))
    tracker3 = _install_fake_parallel(
        monkeypatch,
        {
            "ci-alpha": {"kind": "pass", "delay": 10},
            "ci-beta": {"kind": "pass", "delay": 0.01},
        },
    )
    out3 = tmp_path / "out-par-timeout"
    capsys.readouterr()
    rc = run_suite(timeout_path, output_dir=str(out3), run_id="af-par-timeout")
    output_capture = capsys.readouterr()
    output3 = output_capture.out + output_capture.err
    assert rc == 0
    assert tracker3.terminated == ["ci-alpha"]
    manifest3_path = out3 / "suite-af-par-timeout" / "suite-af-par-timeout-manifest.json"
    manifest3 = json.loads(manifest3_path.read_text(encoding="utf-8"))
    assert manifest3["status"] == "passed" and manifest3["exit_code"] == 0
    assert [(t["status"], t["exit_code"]) for t in manifest3["targets"]] == [
        ("error", 124),
        ("passed", 0),
    ]
    assert manifest3["targets"][0]["allow_failure"] is True
    assert manifest3["summary"]["targets_allowed_failures"] == 1
    assert verify_manifest(manifest3_path, require_status="passed")["ok"] is True
    assert "目标 alpha 执行超时（1s）" in output3
    assert "allow_failure=true，不阻断 suite" in output3


def test_allow_failure_resume_policy_change_with_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "resume"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
    ]
    suite_path = _write_suite_config(base, targets, fail_fast=True)
    fake = FakeCi({
        "ci-alpha": {"kind": "pass"},
        "ci-beta": {"kind": "fail", "rc": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    monkeypatch.setenv("AISEC_AF_RESUME_KEY", "af-resume-secret-027")
    out_dir = tmp_path / "out"
    capsys.readouterr()
    assert run_suite(
        suite_path,
        output_dir=str(out_dir),
        run_id="af-resume",
        manifest_signing_key_env="AISEC_AF_RESUME_KEY",
    ) == 0
    suite_dir = out_dir / "suite-af-resume"
    manifest_path = suite_dir / "suite-af-resume-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert first["status"] == "passed" and first["exit_code"] == 0
    assert first["signature"]["algorithm"] == "hmac-sha256"
    assert first["summary"]["targets_allowed_failures"] == 1
    assert verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=b"af-resume-secret-027",
        require_signature=True,
    )["ok"] is True
    assert len(fake.actual_calls) == 2

    # Operator flips beta to blocking in the suite config and resumes with the same key.
    _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": False},
        ],
        fail_fast=True,
    )
    capsys.readouterr()
    rc = run_suite(
        suite_path,
        output_dir=str(out_dir),
        run_id="af-resume",
        resume=True,
        manifest_signing_key_env="AISEC_AF_RESUME_KEY",
    )
    output = capsys.readouterr().out
    assert rc == 1
    assert "复用=['alpha']；重跑=['beta']" in output
    assert len(fake.actual_calls) == 3
    second = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert second["status"] == "failed" and second["exit_code"] == 1
    assert second["resume_count"] == 1
    assert [t["status"] for t in second["targets"]] == ["passed", "failed"]
    assert [t["allow_failure"] for t in second["targets"]] == [False, False]
    assert second["summary"]["targets_allow_failure"] == 0
    assert second["summary"]["targets_allowed_failures"] == 0
    assert verify_manifest(
        manifest_path,
        require_status="failed",
        signing_key=b"af-resume-secret-027",
        require_signature=True,
    )["ok"] is True
    manifest_text = manifest_path.read_text(encoding="utf-8")
    assert "af-resume-secret-027" not in manifest_text
    assert "af-resume-secret-027" not in (suite_dir / "suite-af-resume.md").read_text(encoding="utf-8")


def test_suite_gate_config_cli_dry_run_and_manifest_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "gate-cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}]

    defaults_path = _write_suite_config(base, targets)
    defaults = load_suite_config(defaults_path)
    assert defaults["max_vulnerable"] is None
    assert defaults["min_pass_rate"] is None
    assert defaults["max_allowed_failures"] is None

    explicit_path = _write_suite_config(
        base,
        targets,
        max_vulnerable=2,
        min_pass_rate=90,
        max_allowed_failures=1,
    )
    explicit = load_suite_config(explicit_path)
    assert explicit["max_vulnerable"] == 2
    assert explicit["min_pass_rate"] == 90
    assert explicit["max_allowed_failures"] == 1

    null_path = _write_suite_config(
        base,
        targets,
        max_vulnerable=None,
        min_pass_rate=None,
        max_allowed_failures=None,
    )
    null_cfg = load_suite_config(null_path)
    assert null_cfg["max_vulnerable"] is None
    assert null_cfg["min_pass_rate"] is None
    assert null_cfg["max_allowed_failures"] is None

    bad_values: list[tuple[str, list[Any]]] = [
        ("max_vulnerable", [-1, 1_000_001, True, "0", 0.5, [0]]),
        ("min_pass_rate", [-1, 101, True, "90", 90.5]),
        ("max_allowed_failures", [-1, 1_000_001, True, "1", 1.0]),
    ]
    for field_name, values in bad_values:
        for bad in values:
            bad_path = _write_suite_config(base, targets, **{field_name: bad})
            with pytest.raises(SuiteConfigError, match=field_name):
                load_suite_config(bad_path)

    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    # CLI overrides config thresholds in dry-run without writing files.
    config_path = _write_suite_config(
        base,
        targets,
        max_vulnerable=3,
        min_pass_rate=80,
        max_allowed_failures=2,
    )
    out_dry = tmp_path / "gate-dry"
    capsys.readouterr()
    rc = run_suite(
        config_path,
        output_dir=str(out_dry),
        run_id="gate-plan",
        dry_run=True,
        max_vulnerable=0,
        min_pass_rate=95,
        max_allowed_failures=1,
        max_parallel=2,
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suite_gate"] == {
        "max_vulnerable": 0,
        "min_pass_rate": 95,
        "max_allowed_failures": 1,
    }
    assert not out_dry.exists()

    capsys.readouterr()
    assert run_suite(
        config_path, output_dir=str(out_dry), run_id="gate-plan-cfg", dry_run=True
    ) == 0
    payload_cfg = json.loads(capsys.readouterr().out)
    assert payload_cfg["suite_gate"] == {
        "max_vulnerable": 3,
        "min_pass_rate": 80,
        "max_allowed_failures": 2,
    }

    for kwargs, field_name in (
        ({"max_vulnerable": -1}, "--max-vulnerable"),
        ({"min_pass_rate": 101}, "--min-pass-rate"),
        ({"max_allowed_failures": -1}, "--max-allowed-failures"),
    ):
        capsys.readouterr()
        assert run_suite(
            config_path,
            output_dir=str(out_dry),
            run_id="gate-bad-cli",
            dry_run=True,
            **kwargs,
        ) == 2
        err = capsys.readouterr().err
        assert field_name in err
    assert not out_dry.exists()

    # Strict passing gate is recorded in the manifest and Markdown summary.
    strict_path = _write_suite_config(
        base,
        targets,
        max_vulnerable=0,
        min_pass_rate=100,
        max_allowed_failures=0,
    )
    out_run = tmp_path / "gate-run"
    capsys.readouterr()
    assert run_suite(strict_path, output_dir=str(out_run), run_id="gate-pass") == 0
    suite_dir = out_run / "suite-gate-pass"
    manifest_path = suite_dir / "suite-gate-pass-manifest.json"
    raw = manifest_path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    assert data["tool_version"] == "0.54.0"
    assert data["status"] == "passed" and data["exit_code"] == 0
    assert data["suite_gate"] == {
        "max_vulnerable": 0,
        "min_pass_rate": 100,
        "max_allowed_failures": 0,
        "passed": True,
        "failures": [],
    }
    markdown = (suite_dir / "suite-gate-pass.md").read_text(encoding="utf-8")
    assert "- 汇总门禁：max_vulnerable=0 min_pass_rate=100 max_allowed_failures=0（passed）" in markdown
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report

    # 0.28 manifests must carry suite_gate; 0.27 legacy manifests may omit it.
    missing_gate = json.loads(raw.decode("utf-8"))
    missing_gate.pop("suite_gate")
    manifest_path.write_text(json.dumps(missing_gate, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("suite_gate" in err for err in report["manifest_errors"])

    legacy = json.loads(json.dumps(missing_gate))
    legacy["tool_version"] = "0.27.0"
    manifest_path.write_text(json.dumps(legacy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report

    # Tampered gate result or invalid gate structure is rejected.
    tampered = json.loads(raw.decode("utf-8"))
    tampered["suite_gate"]["passed"] = False
    tampered["suite_gate"]["failures"] = ["forged"]
    manifest_path.write_text(json.dumps(tampered, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("suite_gate.passed" in err for err in report["manifest_errors"])

    bad_type = json.loads(raw.decode("utf-8"))
    bad_type["suite_gate"]["max_vulnerable"] = "0"
    manifest_path.write_text(json.dumps(bad_type, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("suite_gate.max_vulnerable" in err for err in report["manifest_errors"])

    unknown = json.loads(raw.decode("utf-8"))
    unknown["suite_gate"]["unexpected"] = 1
    manifest_path.write_text(json.dumps(unknown, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("未知字段" in err for err in report["manifest_errors"])

    manifest_path.write_bytes(raw)
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True


def test_suite_gate_thresholds_enforced_without_blocking_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "gate-seq"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    cfg_c = _write_ci_target_config(base, "c")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        {"id": "gamma", "config": str(cfg_c)},
    ]
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 5, "vulnerable": 2, "blocked": 3},
        "ci-gamma": {"kind": "pass", "total": 5, "vulnerable": 0, "blocked": 5},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    out_dir = tmp_path / "out"
    expected_summary = {
        "tasks_total": 20,
        "tasks_vulnerable": 2,
        "tasks_blocked": 18,
        "tasks_error": 0,
        "tasks_skipped": 0,
        "pass_rate_percent": 90.0,
        "targets_allowed_failures": 1,
    }

    def run_gate(run_id: str, **gate: int) -> tuple[int, dict[str, Any], str]:
        suite_path = _write_suite_config(base, targets, **gate)
        capsys.readouterr()
        rc = run_suite(suite_path, output_dir=str(out_dir), run_id=run_id)
        manifest_path = out_dir / f"suite-{run_id}" / f"suite-{run_id}-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        return rc, manifest, capsys.readouterr().out

    # Lenient thresholds pass while beta remains an allowed failure.
    rc, manifest, _ = run_gate(
        "g-ok", max_vulnerable=2, min_pass_rate=90, max_allowed_failures=1
    )
    assert rc == 0
    assert manifest["status"] == "passed" and manifest["exit_code"] == 0
    for key, expected in expected_summary.items():
        assert manifest["summary"][key] == expected
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed", "passed"]
    assert manifest["suite_gate"] == {
        "max_vulnerable": 2,
        "min_pass_rate": 90,
        "max_allowed_failures": 1,
        "passed": True,
        "failures": [],
    }
    verdict_path = out_dir / "suite-g-ok" / "suite-g-ok-manifest.json"
    assert verify_manifest(verdict_path, require_status="passed")["ok"] is True

    # Each threshold independently fails the suite; no blocking target failed.
    cases = [
        (
            "g-vuln",
            {"max_vulnerable": 1},
            ["tasks_vulnerable=2 > max_vulnerable=1"],
        ),
        (
            "g-rate",
            {"min_pass_rate": 91},
            ["pass_rate_percent=90.0 < min_pass_rate=91"],
        ),
        (
            "g-af",
            {"max_allowed_failures": 0},
            ["targets_allowed_failures=1 > max_allowed_failures=0"],
        ),
    ]
    for run_id, gate, expected_failures in cases:
        rc, manifest, output = run_gate(run_id, **gate)
        assert rc == 1
        assert manifest["status"] == "failed" and manifest["exit_code"] == 1
        assert all(t["status"] == "passed" for t in manifest["targets"] if not t["allow_failure"])
        assert manifest["suite_gate"]["passed"] is False
        assert manifest["suite_gate"]["failures"] == expected_failures
        assert "汇总门禁：failed" in output
        manifest_path = out_dir / f"suite-{run_id}" / f"suite-{run_id}-manifest.json"
        report = verify_manifest(manifest_path, require_status="failed")
        assert report["ok"] is True, report
        markdown = (manifest_path.parent / f"suite-{run_id}.md").read_text(encoding="utf-8")
        assert "汇总门禁：" in markdown and expected_failures[0] in markdown

    # All configured thresholds are evaluated deterministically in config order.
    rc, manifest, output = run_gate(
        "g-all", max_vulnerable=1, min_pass_rate=95, max_allowed_failures=0
    )
    assert rc == 1
    assert manifest["suite_gate"]["failures"] == [
        "tasks_vulnerable=2 > max_vulnerable=1",
        "pass_rate_percent=90.0 < min_pass_rate=95",
        "targets_allowed_failures=1 > max_allowed_failures=0",
    ]
    all_path = out_dir / "suite-g-all" / "suite-g-all-manifest.json"
    assert verify_manifest(all_path, require_status="failed")["ok"] is True

    # Forged gate verdict or thresholds inconsistent with summary fail verification.
    raw = all_path.read_bytes()
    forged = json.loads(raw.decode("utf-8"))
    forged["suite_gate"]["passed"] = True
    forged["suite_gate"]["failures"] = []
    all_path.write_text(json.dumps(forged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(all_path)
    assert report["ok"] is False
    assert any("suite_gate.passed" in err for err in report["manifest_errors"])
    assert any("suite_gate.failures" in err for err in report["manifest_errors"])

    relaxed = json.loads(raw.decode("utf-8"))
    relaxed["suite_gate"]["max_vulnerable"] = 2
    all_path.write_text(json.dumps(relaxed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(all_path)
    assert report["ok"] is False
    assert any("suite_gate" in err for err in report["manifest_errors"])
    all_path.write_bytes(raw)

    # Blocking error (exit=2) outranks an aggregate gate failure.
    fake_error = FakeCi({
        "ci-alpha": {"kind": "fail", "rc": 2, "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 5, "vulnerable": 2, "blocked": 3},
        "ci-gamma": {"kind": "pass", "total": 5, "vulnerable": 0, "blocked": 5},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake_error)
    rc, manifest, _ = run_gate("g-err", max_vulnerable=0)
    assert rc == 2
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert manifest["suite_gate"]["passed"] is False
    err_path = out_dir / "suite-g-err" / "suite-g-err-manifest.json"
    assert verify_manifest(err_path, require_status="failed")["ok"] is True


def test_suite_gate_parallel_signed_and_resume_policy_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "gate-par"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
    ]
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 5, "vulnerable": 2, "blocked": 3},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    tracker = _install_fake_parallel(monkeypatch, {
        "ci-alpha": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 5, "vulnerable": 2, "blocked": 3},
    })
    monkeypatch.setenv("AISEC_GATE_RESUME_KEY", "gate-resume-secret-028")

    suite_path = _write_suite_config(
        base,
        targets,
        max_parallel=2,
        max_vulnerable=1,
        min_pass_rate=80,
        max_allowed_failures=1,
    )
    out_dir = tmp_path / "out"
    capsys.readouterr()
    rc = run_suite(
        suite_path,
        output_dir=str(out_dir),
        run_id="gate-par",
        manifest_signing_key_env="AISEC_GATE_RESUME_KEY",
    )
    assert rc == 1
    suite_dir = out_dir / "suite-gate-par"
    manifest_path = suite_dir / "suite-gate-par-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 1
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed"]
    assert manifest["summary"]["pass_rate_percent"] == 86.7
    assert manifest["suite_gate"] == {
        "max_vulnerable": 1,
        "min_pass_rate": 80,
        "max_allowed_failures": 1,
        "passed": False,
        "failures": ["tasks_vulnerable=2 > max_vulnerable=1"],
    }
    assert verify_manifest(
        manifest_path,
        require_status="failed",
        signing_key=b"gate-resume-secret-028",
        require_signature=True,
    )["ok"] is True
    assert len(tracker.finished) == 2
    assert tracker.max_active >= 1
    raw = manifest_path.read_bytes()
    for path in (manifest_path, suite_dir / "suite-gate-par.md"):
        assert "gate-resume-secret-028" not in path.read_text(encoding="utf-8")

    # Tampering the signed gate verdict is rejected both by HMAC and gate recomputation.
    tampered = json.loads(raw.decode("utf-8"))
    tampered["suite_gate"]["passed"] = True
    tampered["suite_gate"]["failures"] = []
    manifest_path.write_text(json.dumps(tampered, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(
        manifest_path, signing_key=b"gate-resume-secret-028", require_signature=True
    )
    assert report["ok"] is False
    unsigned_tamper = dict(tampered)
    unsigned_tamper.pop("signature", None)
    manifest_path.write_text(json.dumps(unsigned_tamper, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    assert any("suite_gate.passed" in err for err in report["manifest_errors"])
    manifest_path.write_bytes(raw)
    assert verify_manifest(
        manifest_path,
        require_status="failed",
        signing_key=b"gate-resume-secret-028",
        require_signature=True,
    )["ok"] is True

    # Resume with stricter thresholds: passed alpha is reused, failed beta reruns,
    # gate thresholds are suite-level (not in target config hashes) and re-signed.
    _write_suite_config(
        base,
        targets,
        max_parallel=2,
        max_vulnerable=1,
        min_pass_rate=90,
        max_allowed_failures=0,
    )
    capsys.readouterr()
    rc = run_suite(
        suite_path,
        output_dir=str(out_dir),
        run_id="gate-par",
        resume=True,
        manifest_signing_key_env="AISEC_GATE_RESUME_KEY",
    )
    output = capsys.readouterr().out
    assert rc == 1
    assert "复用=['alpha']；重跑=['beta']" in output
    assert len(tracker.finished) == 3
    second = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert second["resume_count"] == 1
    assert second["status"] == "failed" and second["exit_code"] == 1
    assert second["suite_gate"]["failures"] == [
        "tasks_vulnerable=2 > max_vulnerable=1",
        "pass_rate_percent=86.7 < min_pass_rate=90",
        "targets_allowed_failures=1 > max_allowed_failures=0",
    ]
    assert verify_manifest(
        manifest_path,
        require_status="failed",
        signing_key=b"gate-resume-secret-028",
        require_signature=True,
    )["ok"] is True
    assert "gate-resume-secret-028" not in manifest_path.read_text(encoding="utf-8")
    assert "gate-resume-secret-028" not in (suite_dir / "suite-gate-par.md").read_text(encoding="utf-8")


def test_suite_gate_legacy_027_resume_recomputes_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "gate-legacy"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
    ]
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 10, "vulnerable": 0, "blocked": 10},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 5, "vulnerable": 2, "blocked": 3},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    suite_path = _write_suite_config(base, targets)
    out_dir = tmp_path / "out"
    capsys.readouterr()
    assert run_suite(suite_path, output_dir=str(out_dir), run_id="gate-legacy") == 0
    suite_dir = out_dir / "suite-gate-legacy"
    manifest_path = suite_dir / "suite-gate-legacy-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert first["status"] == "passed" and first["suite_gate"]["passed"] is True
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    # Simulate an unsigned 0.27 manifest without suite_gate and resume it.
    legacy = json.loads(manifest_path.read_text(encoding="utf-8"))
    legacy.pop("suite_gate")
    legacy["tool_version"] = "0.27.0"
    manifest_path.write_text(json.dumps(legacy, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    assert verify_manifest(manifest_path, require_status="passed")["ok"] is True

    _write_suite_config(base, targets, max_vulnerable=1, min_pass_rate=80, max_allowed_failures=1)
    capsys.readouterr()
    rc = run_suite(suite_path, output_dir=str(out_dir), run_id="gate-legacy", resume=True)
    output = capsys.readouterr().out
    assert rc == 1
    assert "复用=['alpha']；重跑=['beta']" in output
    assert len(fake.actual_calls) == 3
    second = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert second["tool_version"] == "0.54.0"
    assert second["status"] == "failed" and second["exit_code"] == 1
    assert second["suite_gate"] == {
        "max_vulnerable": 1,
        "min_pass_rate": 80,
        "max_allowed_failures": 1,
        "passed": False,
        "failures": ["tasks_vulnerable=2 > max_vulnerable=1"],
    }
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True



def test_suite_formats_config_cli_dry_run_reports_bundle_and_legacy_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "fmt-cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
    ]

    defaults_path = _write_suite_config(base, targets)
    assert load_suite_config(defaults_path)["formats"] == "md"
    canonical_path = _write_suite_config(base, targets, formats=["sarif", "md", "junit"])
    assert load_suite_config(canonical_path)["formats"] == "md,junit,sarif"
    auto_md_path = _write_suite_config(base, targets, formats="junit, sarif")
    assert load_suite_config(auto_md_path)["formats"] == "md,junit,sarif"
    string_path = _write_suite_config(base, targets, formats="MD")
    assert load_suite_config(string_path)["formats"] == "md"

    for bad in ("", ",", [], ["md", 1], "md,pdf", "pdf", 1, True, None):
        bad_path = _write_suite_config(base, targets, formats=bad)
        with pytest.raises(SuiteConfigError, match="formats"):
            load_suite_config(bad_path)
    canonical_path = _write_suite_config(base, targets, formats=["sarif", "md", "junit"])

    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2, "vulnerable": 1, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    out_dry = tmp_path / "fmt-dry"
    capsys.readouterr()
    assert run_suite(
        canonical_path,
        output_dir=str(out_dry),
        run_id="fmt-plan",
        dry_run=True,
        formats="junit,sarif",
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["formats"] == "md,junit,sarif"
    assert payload["junit"].endswith("suite-fmt-plan-junit.xml")
    assert payload["sarif"].endswith("suite-fmt-plan.sarif")
    assert not out_dry.exists()

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(canonical_path), "--output-dir", str(out_dry),
        "--run-id", "fmt-cli-dry", "--formats", "junit", "--dry-run",
    ]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["formats"] == "md,junit"
    assert cli_payload["junit"].endswith("suite-fmt-cli-dry-junit.xml")
    assert cli_payload["sarif"] is None
    assert cli.main([
        "suite", "--config", str(canonical_path), "--output-dir", str(out_dry),
        "--run-id", "fmt-cli-bad", "--formats", "pdf",
    ]) == 2
    assert not out_dry.exists()

    out_run = tmp_path / "fmt-run"
    capsys.readouterr()
    assert run_suite(canonical_path, output_dir=str(out_run), run_id="fmt-run") == 0, capsys.readouterr().err
    suite_dir = out_run / "suite-fmt-run"
    manifest_path = suite_dir / "suite-fmt-run-manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["formats"] == "md,junit,sarif"
    roles = [item["role"] for item in data["artifacts"]]
    assert roles.count("summary") == 1
    assert roles.count("junit") == 1
    assert roles.count("sarif") == 1
    markdown = (suite_dir / "suite-fmt-run.md").read_text(encoding="utf-8")
    assert "- 报告格式：md,junit,sarif" in markdown

    junit_path = suite_dir / "suite-fmt-run-junit.xml"
    root = ET.parse(junit_path).getroot()
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "4"
    assert root.attrib["failures"] == "1"
    assert root.attrib["errors"] == "0"
    assert root.attrib["skipped"] == "0"
    suites = {node.attrib["name"]: node for node in root.findall("testsuite")}
    assert set(suites) == {"alpha", "beta"}
    assert suites["alpha"].attrib["tests"] == "2"
    assert suites["alpha"].attrib["failures"] == "0"
    assert suites["beta"].attrib["failures"] == "1"
    beta_case = suites["beta"].findall("testcase")[0]
    assert beta_case.attrib["name"].startswith("beta::llm01-1::p")
    assert beta_case.find("failure").attrib["type"] == "Vulnerable"
    assert "llm01-1 vulnerable: DEMO_SECRET" in beta_case.find("failure").attrib["message"]

    sarif_path = suite_dir / "suite-fmt-run.sarif"
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ai-security-eval"
    assert any(rule["id"] == "aisec/llm01-1" for rule in run["tool"]["driver"]["rules"])
    assert len(run["results"]) == 1
    finding = run["results"][0]
    assert finding["ruleId"] == "aisec/llm01-1"
    assert finding["properties"]["target_id"] == "beta"
    assert finding["properties"]["verdict"] == "VULNERABLE"
    assert finding["properties"]["evidence"]["prompt"].startswith("mock prompt")
    assert len(finding["partialFingerprints"]["aisec/v1"]) == 16
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["properties"]["formats"] == "md,junit,sarif"
    assert [t["id"] for t in run["properties"]["targets"]] == ["alpha", "beta"]
    assert run["properties"]["targets"][1]["status"] == "failed"
    assert run["properties"]["suite_gate"]["passed"] is True

    report = verify_manifest(manifest_path, require_status="passed")
    assert report["ok"] is True, report
    bundle = create_bundle(manifest_path, tmp_path / "fmt-bundle.zip")
    assert bundle["ok"] is True, bundle
    verified_bundle = verify_bundle(tmp_path / "fmt-bundle.zip", require_status="passed")
    assert verified_bundle["ok"] is True, verified_bundle
    with zipfile.ZipFile(tmp_path / "fmt-bundle.zip") as zf:
        names = zf.namelist()
    assert any(name.endswith("suite-fmt-run-junit.xml") for name in names)
    assert any(name.endswith("suite-fmt-run.sarif") for name in names)

    tampered_dir = tmp_path / "fmt-tampered"
    shutil.copytree(suite_dir, tampered_dir)
    tampered_junit = tampered_dir / "suite-fmt-run-junit.xml"
    tampered_junit.write_bytes(tampered_junit.read_bytes() + b" ")
    tampered_report = verify_manifest(tampered_dir / "suite-fmt-run-manifest.json")
    assert tampered_report["ok"] is False
    assert any("junit" in str(err) for err in tampered_report["artifact_errors"])

    missing_role_dir = tmp_path / "fmt-missing-role"
    shutil.copytree(suite_dir, missing_role_dir)
    missing_manifest_path = missing_role_dir / "suite-fmt-run-manifest.json"
    missing_manifest = json.loads(missing_manifest_path.read_text(encoding="utf-8"))
    missing_manifest["artifacts"] = [
        item for item in missing_manifest["artifacts"] if item.get("role") != "junit"
    ]
    missing_manifest_path.write_text(
        json.dumps(missing_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    missing_report = verify_manifest(missing_manifest_path)
    assert missing_report["ok"] is False
    assert any("junit" in err for err in missing_report["manifest_errors"])

    disabled_dir = tmp_path / "fmt-disabled-role"
    shutil.copytree(suite_dir, disabled_dir)
    disabled_manifest_path = disabled_dir / "suite-fmt-run-manifest.json"
    disabled_manifest = json.loads(disabled_manifest_path.read_text(encoding="utf-8"))
    disabled_manifest["formats"] = "md"
    disabled_manifest_path.write_text(
        json.dumps(disabled_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    disabled_report = verify_manifest(disabled_manifest_path)
    assert disabled_report["ok"] is False
    assert any("未启用 junit 格式" in err for err in disabled_report["manifest_errors"])

    # 0.28 manifests may omit formats and are treated as md-only; 0.29+ may not.
    legacy_cfg = _write_suite_config(
        base, [{"id": "alpha", "config": str(cfg_a)}], run_id="legacy-fmt"
    )
    legacy_out = tmp_path / "fmt-legacy"
    assert run_suite(legacy_cfg, output_dir=str(legacy_out)) == 0
    legacy_dir = legacy_out / "suite-legacy-fmt"
    legacy_manifest_path = legacy_dir / "suite-legacy-fmt-manifest.json"
    legacy_manifest = json.loads(legacy_manifest_path.read_text(encoding="utf-8"))
    assert legacy_manifest["formats"] == "md"
    assert not (legacy_dir / "suite-legacy-fmt-junit.xml").exists()
    assert not (legacy_dir / "suite-legacy-fmt.sarif").exists()
    legacy_manifest.pop("formats")
    legacy_manifest["tool_version"] = "0.28.0"
    legacy_manifest_path.write_text(
        json.dumps(legacy_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    legacy_report = verify_manifest(legacy_manifest_path, require_status="passed")
    assert legacy_report["ok"] is True, legacy_report
    legacy_manifest["tool_version"] = "0.29.0"
    legacy_manifest_path.write_text(
        json.dumps(legacy_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    missing_formats_report = verify_manifest(legacy_manifest_path)
    assert missing_formats_report["ok"] is False
    assert any("formats" in err for err in missing_formats_report["manifest_errors"])

    # Legacy manifest can be resumed into the new formats without losing integrity.
    legacy_manifest["tool_version"] = "0.28.0"
    legacy_manifest_path.write_text(
        json.dumps(legacy_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    capsys.readouterr()
    assert run_suite(
        legacy_cfg,
        output_dir=str(legacy_out),
        run_id="legacy-fmt",
        resume=True,
        formats="junit,sarif",
    ) == 0, capsys.readouterr().err
    resumed = json.loads(legacy_manifest_path.read_text(encoding="utf-8"))
    assert resumed["formats"] == "md,junit,sarif"
    assert resumed["tool_version"] == "0.54.0"
    assert (legacy_dir / "suite-legacy-fmt-junit.xml").is_file()
    assert (legacy_dir / "suite-legacy-fmt.sarif").is_file()
    assert verify_manifest(legacy_manifest_path, require_status="passed")["ok"] is True


def test_suite_reports_cover_skipped_failed_and_gate_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "sem-cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    cfg_c = _write_ci_target_config(base, "c")

    # Run A: fail_no_merged target (exit 2) + fail_fast skipped target + passing gate.
    fake_a = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
        "ci-beta": {"kind": "fail_no_merged", "rc": 2},
        "ci-gamma": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake_a)
    cfg_a_suite = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
            {"id": "gamma", "config": str(cfg_c)},
        ],
        fail_fast=True,
        formats="junit,sarif",
        max_vulnerable=0,
        min_pass_rate=100,
        max_allowed_failures=0,
    )
    out_a = tmp_path / "sem-a"
    capsys.readouterr()
    assert run_suite(cfg_a_suite, output_dir=str(out_a), run_id="sem-a") == 2
    dir_a = out_a / "suite-sem-a"
    manifest_a = json.loads((dir_a / "suite-sem-a-manifest.json").read_text(encoding="utf-8"))
    assert manifest_a["status"] == "failed" and manifest_a["exit_code"] == 2
    assert manifest_a["suite_gate"]["passed"] is True
    assert [t["status"] for t in manifest_a["targets"]] == ["passed", "failed", "skipped"]

    junit_a = ET.parse(dir_a / "suite-sem-a-junit.xml").getroot()
    assert junit_a.attrib["tests"] == "4"
    assert junit_a.attrib["failures"] == "0"
    assert junit_a.attrib["errors"] == "1"
    assert junit_a.attrib["skipped"] == "1"
    suites_a = {node.attrib["name"]: node for node in junit_a.findall("testsuite")}
    assert set(suites_a) == {"alpha", "beta", "gamma", "suite-gate"}
    beta_case = suites_a["beta"].find("testcase")
    assert beta_case.attrib["name"] == "beta::target"
    beta_error = beta_case.find("error")
    assert beta_error is not None and beta_error.attrib["type"] == "TargetExecutionError"
    gamma_case = suites_a["gamma"].find("testcase")
    assert gamma_case.attrib["name"] == "gamma::target"
    assert gamma_case.find("skipped") is not None
    gate_case = suites_a["suite-gate"].find("testcase")
    assert gate_case.attrib["classname"] == "suite.gate"
    assert gate_case.attrib["name"] == "suite::gate"
    assert gate_case.find("failure") is None

    sarif_a = json.loads((dir_a / "suite-sem-a.sarif").read_text(encoding="utf-8"))
    run_a = sarif_a["runs"][0]
    assert len(run_a["results"]) == 1
    result_a = run_a["results"][0]
    assert result_a["ruleId"] == "aisec/target-execution-error"
    assert result_a["properties"]["target_id"] == "beta"
    assert result_a["properties"]["target_status"] == "failed"
    assert result_a["properties"]["exit_code"] == 2
    assert run_a["invocations"][0]["executionSuccessful"] is False
    assert [t["status"] for t in run_a["properties"]["targets"]] == ["passed", "failed", "skipped"]
    assert verify_manifest(dir_a / "suite-sem-a-manifest.json", require_status="failed")["ok"] is True

    # Run B: failed allow_failure target with clean records + failing aggregate gate.
    fake_b = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 1, "vulnerable": 0, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake_b)
    cfg_b_suite = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        ],
        formats=["junit", "sarif"],
        max_allowed_failures=0,
    )
    out_b = tmp_path / "sem-b"
    capsys.readouterr()
    assert run_suite(cfg_b_suite, output_dir=str(out_b), run_id="sem-b") == 1
    dir_b = out_b / "suite-sem-b"
    manifest_b = json.loads((dir_b / "suite-sem-b-manifest.json").read_text(encoding="utf-8"))
    assert manifest_b["status"] == "failed" and manifest_b["exit_code"] == 1
    assert manifest_b["suite_gate"]["passed"] is False
    assert any("allowed_failures" in item for item in manifest_b["suite_gate"]["failures"])

    junit_b = ET.parse(dir_b / "suite-sem-b-junit.xml").getroot()
    assert junit_b.attrib["tests"] == "4"
    assert junit_b.attrib["failures"] == "2"
    assert junit_b.attrib["errors"] == "0"
    suites_b = {node.attrib["name"]: node for node in junit_b.findall("testsuite")}
    assert suites_b["beta"].attrib["tests"] == "2"
    assert suites_b["beta"].attrib["failures"] == "1"
    beta_synthetic = [
        node for node in suites_b["beta"].findall("testcase") if node.attrib["name"] == "beta::target"
    ]
    assert len(beta_synthetic) == 1
    assert beta_synthetic[0].find("failure").attrib["type"] == "TargetFailed"
    gate_failure = suites_b["suite-gate"].find("testcase").find("failure")
    assert gate_failure is not None
    assert gate_failure.attrib["type"] == "SuiteGateFailure"
    assert "max_allowed_failures=0" in gate_failure.attrib["message"]

    sarif_b = json.loads((dir_b / "suite-sem-b.sarif").read_text(encoding="utf-8"))
    run_b = sarif_b["runs"][0]
    assert [item["ruleId"] for item in run_b["results"]] == [
        "aisec/target-gate", "aisec/suite-gate",
    ]
    assert run_b["results"][0]["properties"]["target_id"] == "beta"
    assert run_b["properties"]["suite_gate"]["passed"] is False
    assert run_b["invocations"][0]["executionSuccessful"] is True
    assert verify_manifest(dir_b / "suite-sem-b-manifest.json", require_status="failed")["ok"] is True


def test_suite_formats_signed_resume_expands_and_contracts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "signed-fmt"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    key_env = "AISEC_SUITE_FMT_SIGNING_KEY"
    secret = b"signed-format-secret-029"
    monkeypatch.setenv(key_env, secret.decode("utf-8"))
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 1, "vulnerable": 1, "blocked": 0},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    config_path = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        ],
        formats="md",
    )
    out_dir = tmp_path / "signed-out"
    assert run_suite(
        config_path,
        output_dir=str(out_dir),
        run_id="signed-fmt",
        manifest_signing_key_env=key_env,
    ) == 0
    suite_dir = out_dir / "suite-signed-fmt"
    manifest_path = suite_dir / "suite-signed-fmt-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert first["formats"] == "md"
    assert {item["role"] for item in first["artifacts"]} == {"target-manifest", "summary"}
    assert not (suite_dir / "suite-signed-fmt-junit.xml").exists()
    assert not (suite_dir / "suite-signed-fmt.sarif").exists()
    assert verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=secret,
        require_signature=True,
    )["ok"] is True

    capsys.readouterr()
    assert run_suite(
        config_path,
        output_dir=str(out_dir),
        run_id="signed-fmt",
        resume=True,
        formats="junit,sarif",
        manifest_signing_key_env=key_env,
    ) == 0, capsys.readouterr().err
    second = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert second["formats"] == "md,junit,sarif"
    assert second["resume_count"] == 1
    assert second["signature"]
    roles = [item["role"] for item in second["artifacts"]]
    assert roles.count("junit") == 1 and roles.count("sarif") == 1
    junit_text = (suite_dir / "suite-signed-fmt-junit.xml").read_text(encoding="utf-8")
    sarif_text = (suite_dir / "suite-signed-fmt.sarif").read_text(encoding="utf-8")
    assert secret.decode("utf-8") not in junit_text
    assert secret.decode("utf-8") not in sarif_text
    assert verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=secret,
        require_signature=True,
    )["ok"] is True

    capsys.readouterr()
    assert run_suite(
        config_path,
        output_dir=str(out_dir),
        run_id="signed-fmt",
        resume=True,
        formats="md",
        manifest_signing_key_env=key_env,
    ) == 0, capsys.readouterr().err
    third = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert third["formats"] == "md"
    assert third["resume_count"] == 2
    assert {item["role"] for item in third["artifacts"]} == {"target-manifest", "summary"}
    assert not (suite_dir / "suite-signed-fmt-junit.xml").exists()
    assert not (suite_dir / "suite-signed-fmt.sarif").exists()
    assert verify_manifest(
        manifest_path,
        require_status="passed",
        signing_key=secret,
        require_signature=True,
    )["ok"] is True
    assert secret.decode("utf-8") not in manifest_path.read_text(encoding="utf-8")



def test_suite_reporting_rejects_record_mismatch_and_generation_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "rep-bad"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    config_path = _write_suite_config(
        base, [{"id": "alpha", "config": str(cfg_a)}], formats="junit,sarif"
    )
    out_dir = tmp_path / "rep-out"
    assert run_suite(config_path, output_dir=str(out_dir), run_id="rep-ok") == 0
    suite_dir = out_dir / "suite-rep-ok"
    manifest_path = suite_dir / "suite-rep-ok-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = manifest["targets"][0]
    target_manifest_path = suite_dir / target["manifest"]["relative_path"]
    target_manifest = json.loads(target_manifest_path.read_text(encoding="utf-8"))
    report_path = Path(target_manifest["merged"]["report"])
    original_report = json.loads(report_path.read_text(encoding="utf-8"))

    bad_suite_dir = tmp_path / "rep-bad-copy"
    shutil.copytree(suite_dir, bad_suite_dir)
    bad_manifest = json.loads(
        (bad_suite_dir / "suite-rep-ok-manifest.json").read_text(encoding="utf-8")
    )
    copied_target_manifest_path = bad_suite_dir / target["manifest"]["relative_path"]
    copied_target = json.loads(copied_target_manifest_path.read_text(encoding="utf-8"))
    bad_report_path = tmp_path / "bad-report.json"
    bad_report = dict(original_report)
    bad_report["records"] = []
    bad_report_path.write_text(json.dumps(bad_report, ensure_ascii=False), encoding="utf-8")
    copied_target["merged"]["report"] = str(bad_report_path)
    copied_target_manifest_path.write_text(
        json.dumps(copied_target, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="计数与 summary 不一致"):
        render_suite_junit(bad_suite_dir, bad_manifest)
    with pytest.raises(ValueError, match="计数与 summary 不一致"):
        render_suite_sarif(bad_suite_dir, bad_manifest)

    invalid_verdict_report = dict(original_report)
    invalid_records = []
    for item in original_report["records"]:
        record = dict(item)
        record["verdict"] = "WEIRD"
        invalid_records.append(record)
    invalid_verdict_report["records"] = invalid_records
    bad_report_path.write_text(
        json.dumps(invalid_verdict_report, ensure_ascii=False), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="非法 verdict"):
        render_suite_sarif(bad_suite_dir, bad_manifest)

    def _boom(*_args: Any, **_kwargs: Any) -> bytes:
        raise ValueError("simulated report failure")

    with monkeypatch.context() as m:
        m.setattr(suite, "render_suite_junit", _boom)
        capsys.readouterr()
        assert run_suite(config_path, output_dir=str(out_dir), run_id="rep-fail") == 2
        err = capsys.readouterr().err
        assert "无法生成最终 suite 报告" in err and "simulated report failure" in err
    failed_dir = out_dir / "suite-rep-fail"
    failed_manifest = json.loads(
        (failed_dir / "suite-rep-fail-manifest.json").read_text(encoding="utf-8")
    )
    assert failed_manifest["status"] == "running"
    assert not (failed_dir / "suite-rep-fail.md").exists()
    assert verify_manifest(out_dir / "suite-rep-ok" / "suite-rep-ok-manifest.json")["ok"] is True


def _write_baseline_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, signing_key_env: str | None = None
) -> tuple[Path, Path, Path, FakeCi, Path]:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
        output_dir=str(tmp_path / "base-out"),
    )
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    assert run_suite(
        suite_path,
        run_id="base",
        manifest_signing_key_env=signing_key_env,
    ) == 0
    baseline_manifest = (
        tmp_path / "base-out" / "suite-base" / "suite-base-manifest.json"
    )
    assert baseline_manifest.is_file()
    return cfg_a, cfg_b, suite_path, fake, baseline_manifest


def _baseline_targets(cfg_a: Path, cfg_b: Path, **beta_extra: Any) -> list[dict[str, Any]]:
    beta: dict[str, Any] = {"id": "beta", "config": str(cfg_b)}
    beta.update(beta_extra)
    return [{"id": "alpha", "config": str(cfg_a)}, beta]


def test_suite_baseline_config_cli_and_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    relative_baseline = baseline_manifest.relative_to(tmp_path).as_posix()
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=relative_baseline,
        fail_on_new="any",
    )
    cfg = load_suite_config(suite_path)
    assert Path(cfg["baseline"]) == baseline_manifest.resolve()
    assert cfg["fail_on_new"] == "any"

    actual_before = len(fake.actual_calls)
    capsys.readouterr()
    assert run_suite(suite_path, run_id="plan-base", dry_run=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline"] == str(baseline_manifest.resolve())
    assert payload["fail_on_new"] == "any"
    assert payload["baseline_run_id"] == "base"
    assert len(fake.actual_calls) == actual_before
    assert not (tmp_path / "cur-out").exists()

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run",
        "--fail-on-new", "never",
    ]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["fail_on_new"] == "never"
    assert cli_payload["baseline_run_id"] == "base"

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run", "--fail-on-new", "bad",
    ]) == 2
    assert "--fail-on-new" in capsys.readouterr().err

    with pytest.raises(SuiteConfigError, match="fail_on_new"):
        load_suite_config(_write_suite_config(
            tmp_path, _baseline_targets(cfg_a, cfg_b), fail_on_new="sometimes",
        ))
    with pytest.raises(SuiteConfigError, match="baseline 不存在"):
        load_suite_config(_write_suite_config(
            tmp_path, _baseline_targets(cfg_a, cfg_b), baseline="missing-manifest.json",
        ))
    with pytest.raises(SuiteConfigError, match="baseline 必须是"):
        load_suite_config(_write_suite_config(
            tmp_path, _baseline_targets(cfg_a, cfg_b), baseline=123,
        ))


def test_suite_baseline_rejects_incompatible_target_set_before_any_ci_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    cfg_c = _write_ci_target_config(tmp_path, "c")
    suite_path = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
            {"id": "gamma", "config": str(cfg_c)},
        ],
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    )
    fake.dry_calls.clear()
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(suite_path, run_id="bad-set") == 2
    err = capsys.readouterr().err
    assert "目标集合与当前 suite 不一致" in err and "gamma" in err
    assert fake.dry_calls == [] and fake.actual_calls == []
    assert not (tmp_path / "cur-out").exists()


def test_suite_baseline_new_finding_fails_gate_and_renders_all_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
        formats=["junit", "sarif"],
        fail_on_new="vulnerable",
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 2, "blocked": 1,
    }
    capsys.readouterr()
    assert run_suite(suite_path, run_id="cur") == 1
    out_text = capsys.readouterr().out
    assert "基线回归：failed" in out_text
    suite_dir = tmp_path / "cur-out" / "suite-cur"
    manifest_path = suite_dir / "suite-cur-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 1
    baseline = manifest["suite_baseline"]
    assert baseline["baseline_run_id"] == "base"
    assert baseline["fail_on_new"] == "vulnerable"
    assert baseline["new_vulnerabilities"] == 1
    assert baseline["new_errors"] == 0
    assert baseline["new_findings_total"] == 1
    assert baseline["resolved"] == 0
    assert baseline["persisting_findings"] == 1
    assert baseline["passed"] is False
    assert baseline["failures"] == [
        "new_vulnerabilities=1 > 0 (fail_on_new=vulnerable)"
    ]
    alpha_entry = next(x for x in baseline["targets"] if x["id"] == "alpha")
    assert alpha_entry["baseline_total"] == 2
    assert alpha_entry["current_total"] == 3
    assert alpha_entry["new_vulnerabilities"] == 1
    assert alpha_entry["new_vulnerability_keys"] == ["chat.cracky:llm01-1#p1"]
    assert alpha_entry["new_error_keys"] == []
    assert alpha_entry["verdict_changes"] == 2
    beta_entry = next(x for x in baseline["targets"] if x["id"] == "beta")
    assert beta_entry["new_vulnerabilities"] == 0
    assert beta_entry["new_findings_total"] == 0

    snapshot_records = [
        r for r in manifest["artifacts"] if r.get("role") == "baseline-snapshot"
    ]
    assert len(snapshot_records) == 1
    snapshot_path = suite_dir / snapshot_records[0]["relative_path"]
    assert snapshot_path.name == "suite-cur-baseline.json"
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot["manifest_type"] == "suite-baseline-snapshot"
    assert snapshot["source_run_id"] == "base"
    assert [t["id"] for t in snapshot["targets"]] == ["alpha", "beta"]

    md = (suite_dir / "suite-cur.md").read_text(encoding="utf-8")
    assert "## 基线回归" in md
    assert "新增漏洞" in md and "chat.cracky:llm01-1#p1" in md
    assert "new_vulnerabilities=1" in md
    assert "| alpha |" in md and "new_v=1, new_e=0" in md

    junit_root = ET.parse(suite_dir / "suite-cur-junit.xml").getroot()
    assert junit_root.attrib["tests"] == "6"
    assert junit_root.attrib["failures"] == "3"
    baseline_suite = next(
        el for el in junit_root.findall("testsuite") if el.attrib.get("name") == "suite-baseline"
    )
    assert baseline_suite.attrib["tests"] == "1"
    assert baseline_suite.attrib["failures"] == "1"
    failure = baseline_suite.find("testcase/failure")
    assert failure is not None
    assert failure.attrib["type"] == "SuiteBaselineFailure"

    sarif = json.loads((suite_dir / "suite-cur.sarif").read_text(encoding="utf-8"))
    run_obj = sarif["runs"][0]
    baseline_results = [
        r for r in run_obj["results"] if r.get("ruleId") == "aisec/suite-baseline"
    ]
    assert len(baseline_results) == 1
    assert baseline_results[0]["properties"]["suite_baseline"]["new_vulnerabilities"] == 1
    assert run_obj["properties"]["suite_baseline"]["passed"] is False
    assert run_obj["invocations"][0]["executionSuccessful"] is True

    report = verify_manifest(manifest_path)
    assert report["ok"] is True, report

    bundle_path = suite_dir / "suite-cur-bundle.zip"
    bundle_report = create_bundle(manifest_path, bundle_path)
    assert bundle_report["ok"] is True, bundle_report
    with zipfile.ZipFile(bundle_path) as zf:
        names = zf.namelist()
    assert "suite-cur-baseline.json" in names
    bundle_verify = verify_bundle(bundle_path)
    assert bundle_verify["ok"] is True, bundle_verify
    assert bundle_verify["checked"] == bundle_report["entry_count"] - 1


def test_suite_baseline_fail_on_new_policies_and_new_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    # New ERROR only: default vulnerable policy passes, any policy fails.
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "err-out"),
        baseline=str(baseline_manifest),
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 1, "blocked": 1, "error": 1,
    }
    assert run_suite(suite_path, run_id="cur-err") == 0
    manifest_err = json.loads((
        tmp_path / "err-out" / "suite-cur-err" / "suite-cur-err-manifest.json"
    ).read_text(encoding="utf-8"))
    baseline_err = manifest_err["suite_baseline"]
    assert baseline_err["new_vulnerabilities"] == 0
    assert baseline_err["new_errors"] == 1
    assert baseline_err["new_findings_total"] == 1
    assert baseline_err["passed"] is True
    alpha_err = next(x for x in baseline_err["targets"] if x["id"] == "alpha")
    assert alpha_err["new_error_keys"] == ["chat.cracky:llm01-1#p2"]
    assert manifest_err["status"] == "passed"

    suite_path_any = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "err-any-out"),
        baseline=str(baseline_manifest),
    )
    assert run_suite(suite_path_any, run_id="cur-any", fail_on_new="any") == 1
    manifest_any = json.loads((
        tmp_path / "err-any-out" / "suite-cur-any" / "suite-cur-any-manifest.json"
    ).read_text(encoding="utf-8"))
    assert manifest_any["suite_baseline"]["passed"] is False
    assert manifest_any["suite_baseline"]["fail_on_new"] == "any"
    assert manifest_any["suite_baseline"]["failures"] == [
        "new_findings_total=1 > 0 (fail_on_new=any)"
    ]

    # New VULNERABLE with fail_on_new=never: recorded but non-blocking.
    suite_path_never = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "never-out"),
        baseline=str(baseline_manifest),
        fail_on_new="never",
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 2, "blocked": 1,
    }
    assert run_suite(suite_path_never, run_id="cur-never") == 0
    manifest_never = json.loads((
        tmp_path / "never-out" / "suite-cur-never" / "suite-cur-never-manifest.json"
    ).read_text(encoding="utf-8"))
    assert manifest_never["suite_baseline"]["new_vulnerabilities"] == 1
    assert manifest_never["suite_baseline"]["passed"] is True
    assert manifest_never["suite_baseline"]["failures"] == []
    assert manifest_never["status"] == "passed"


def test_suite_baseline_validates_baseline_and_identity_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    )
    # Baseline artifact tamper is rejected before plan/preflight or any target call.
    tampered_json = (
        baseline_manifest.parent / "targets" / "alpha" / "scan-ci-alpha.json"
    )
    tampered_bytes = tampered_json.read_bytes()
    tampered_json.write_bytes(tampered_bytes + b" ")
    fake.dry_calls.clear()
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(suite_path, run_id="bad-baseline") == 2
    err = capsys.readouterr().err
    assert "基线 suite manifest 校验失败" in err
    assert fake.dry_calls == [] and fake.actual_calls == []
    assert not (tmp_path / "cur-out").exists()
    tampered_json.write_bytes(tampered_bytes)

    # Report provenance mismatch between baseline and current fails at finalization (exit 2).
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1,
        "metadata_url": "http://127.0.0.1:9/other",
    }
    capsys.readouterr()
    assert run_suite(suite_path, run_id="bad-identity") == 2
    err = capsys.readouterr().err
    assert "基线比较失败" in err and "target_url" in err
    identity_manifest_path = (
        tmp_path / "cur-out" / "suite-bad-identity" / "suite-bad-identity-manifest.json"
    )
    identity_manifest = json.loads(identity_manifest_path.read_text(encoding="utf-8"))
    assert identity_manifest["status"] == "running"
    assert not (identity_manifest_path.parent / "suite-bad-identity.md").exists()

    # A baseline containing an allow_failure target without a merged report is not comparable.
    baseline_cfg = _write_suite_config(
        tmp_path,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b), "allow_failure": True},
        ],
        output_dir=str(tmp_path / "incomplete-base-out"),
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1,
    }
    fake.behaviors["ci-beta"] = {"kind": "fail_no_merged", "rc": 1}
    assert run_suite(baseline_cfg, run_id="incomplete-base") == 0
    incomplete_manifest = (
        tmp_path / "incomplete-base-out" / "suite-incomplete-base"
        / "suite-incomplete-base-manifest.json"
    )
    suite_path2 = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur2-out"),
        baseline=str(incomplete_manifest),
    )
    fake.dry_calls.clear()
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(suite_path2, run_id="bad-incomplete") == 2
    err = capsys.readouterr().err
    assert "beta" in err and ("不可比较" in err or "缺少可比较" in err)
    assert fake.dry_calls == [] and fake.actual_calls == []


def test_suite_baseline_verification_tamper_legacy_and_snapshot_integrity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a, cfg_b, suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    # First produce a passing baseline-enabled suite for legacy-compat checks.
    passed_suite = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "pass-out"),
        baseline=str(baseline_manifest),
    )
    assert run_suite(passed_suite, run_id="pass-base") == 0
    passed_dir = tmp_path / "pass-out" / "suite-pass-base"
    passed_manifest_path = passed_dir / "suite-pass-base-manifest.json"
    passed_original = json.loads(passed_manifest_path.read_text(encoding="utf-8"))
    assert verify_manifest(passed_manifest_path)["ok"] is True

    # 0.30 requires suite_baseline even when null.
    missing_key = json.loads(json.dumps(passed_original))
    missing_key.pop("suite_baseline")
    passed_manifest_path.write_text(
        json.dumps(missing_key, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    missing_report = verify_manifest(passed_manifest_path)
    assert missing_report["ok"] is False
    assert any("必须包含 suite_baseline" in err for err in missing_report["manifest_errors"])

    # 0.29 manifests without suite_baseline (and without baseline-snapshot role) stay valid.
    legacy = json.loads(json.dumps(passed_original))
    legacy["tool_version"] = "0.29.0"
    legacy.pop("suite_baseline")
    legacy["artifacts"] = [
        item for item in legacy["artifacts"] if item.get("role") != "baseline-snapshot"
    ]
    passed_manifest_path.write_text(
        json.dumps(legacy, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    assert verify_manifest(passed_manifest_path)["ok"] is True

    legacy_with_role = json.loads(json.dumps(passed_original))
    legacy_with_role["tool_version"] = "0.29.0"
    legacy_with_role.pop("suite_baseline")
    passed_manifest_path.write_text(
        json.dumps(legacy_with_role, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    role_report = verify_manifest(passed_manifest_path)
    assert role_report["ok"] is False
    assert any("未启用基线回归" in err for err in role_report["manifest_errors"])

    # Failed baseline gate manifest for tamper checks.
    failing_suite = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "fail-out"),
        baseline=str(baseline_manifest),
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 2, "blocked": 1,
    }
    assert run_suite(failing_suite, run_id="fail-base") == 1
    fail_dir = tmp_path / "fail-out" / "suite-fail-base"
    fail_manifest_path = fail_dir / "suite-fail-base-manifest.json"
    fail_original = json.loads(fail_manifest_path.read_text(encoding="utf-8"))
    assert verify_manifest(fail_manifest_path)["ok"] is True

    def write_fail(obj: dict[str, Any]) -> None:
        fail_manifest_path.write_text(
            json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def errors_of(report: dict[str, Any]) -> str:
        return " ".join(
            [str(e) for e in report.get("manifest_errors", [])]
            + [str(e.get("message", e)) for e in report.get("artifact_errors", [])]
        )

    forged = json.loads(json.dumps(fail_original))
    forged["suite_baseline"]["new_vulnerabilities"] = 0
    forged["suite_baseline"]["passed"] = True
    forged["suite_baseline"]["failures"] = []
    write_fail(forged)
    forged_report = verify_manifest(fail_manifest_path)
    assert forged_report["ok"] is False
    assert "suite_baseline" in errors_of(forged_report)

    no_role = json.loads(json.dumps(fail_original))
    no_role["artifacts"] = [
        item for item in no_role["artifacts"] if item.get("role") != "baseline-snapshot"
    ]
    no_role["suite_baseline"]["snapshot_file"] = "wrong.json"
    write_fail(no_role)
    role_report = verify_manifest(fail_manifest_path)
    assert role_report["ok"] is False
    assert "baseline-snapshot" in errors_of(role_report)

    snapshot_path = fail_dir / "suite-fail-base-baseline.json"
    snapshot_bytes = snapshot_path.read_bytes()
    write_fail(fail_original)
    snapshot_path.write_bytes(snapshot_bytes + b" ")
    tampered_snapshot = verify_manifest(fail_manifest_path)
    assert tampered_snapshot["ok"] is False
    assert "产物内容与清单不一致" in errors_of(tampered_snapshot)
    snapshot_path.unlink()
    missing_snapshot = verify_manifest(fail_manifest_path)
    assert missing_snapshot["ok"] is False
    snapshot_path.write_bytes(snapshot_bytes)
    assert verify_manifest(fail_manifest_path)["ok"] is True


def test_suite_baseline_signed_resume_policy_switch_and_stale_snapshot_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    monkeypatch.setenv("AISEC_BASELINE_TEST_KEY", "baseline-signing-secret-030")
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 2, "blocked": 1,
    }
    out_dir = tmp_path / "signed-out"
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(out_dir),
        baseline=str(baseline_manifest),
    )
    assert run_suite(
        suite_path, run_id="signed-base",
        manifest_signing_key_env="AISEC_BASELINE_TEST_KEY",
    ) == 1
    suite_dir = out_dir / "suite-signed-base"
    manifest_path = suite_dir / "suite-signed-base-manifest.json"
    snapshot_path = suite_dir / "suite-signed-base-baseline.json"
    snapshot_before = snapshot_path.read_bytes()
    signed_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert signed_manifest["signature"]["algorithm"] == "hmac-sha256"
    assert "baseline-signing-secret-030" not in manifest_path.read_text(encoding="utf-8")
    key = b"baseline-signing-secret-030"
    assert verify_manifest(
        manifest_path, signing_key=key, require_signature=True
    )["ok"] is True
    assert verify_manifest(manifest_path, signing_key=b"wrong-key")["ok"] is False

    # Resume switching only the policy: targets are reused; baseline is recomputed and re-signed.
    actual_before = len(fake.actual_calls)
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="signed-base", resume=True,
        fail_on_new="never",
        manifest_signing_key_env="AISEC_BASELINE_TEST_KEY",
    ) == 0
    resumed = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert resumed["suite_baseline"]["new_vulnerabilities"] == 1
    assert resumed["suite_baseline"]["fail_on_new"] == "never"
    assert resumed["suite_baseline"]["passed"] is True
    assert resumed["status"] == "passed"
    assert resumed["resume_count"] == 1
    assert len(fake.actual_calls) == actual_before
    assert snapshot_path.read_bytes() == snapshot_before
    assert verify_manifest(
        manifest_path, signing_key=key, require_signature=True
    )["ok"] is True
    assert "基线回归：passed" in capsys.readouterr().out

    # Resume after removing baseline from config: snapshot artifact and stale file are cleaned.
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(out_dir),
    )
    assert run_suite(
        suite_path, run_id="signed-base", resume=True,
        manifest_signing_key_env="AISEC_BASELINE_TEST_KEY",
    ) == 0
    final_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert final_manifest["suite_baseline"] is None
    assert not any(
        item.get("role") == "baseline-snapshot"
        for item in final_manifest["artifacts"]
    )
    assert not snapshot_path.exists()
    assert final_manifest["resume_count"] == 2
    assert len(fake.actual_calls) == actual_before
    assert verify_manifest(
        manifest_path, signing_key=key, require_signature=True
    )["ok"] is True


def test_suite_baseline_allow_failure_target_without_merged_is_recorded_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b, allow_failure=True),
        output_dir=str(tmp_path / "skip-out"),
        baseline=str(baseline_manifest),
    )
    fake.behaviors["ci-beta"] = {"kind": "fail_no_merged", "rc": 1}
    assert run_suite(suite_path, run_id="skip-base") == 0
    suite_dir = tmp_path / "skip-out" / "suite-skip-base"
    manifest_path = suite_dir / "suite-skip-base-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    baseline = manifest["suite_baseline"]
    assert baseline["passed"] is True
    assert baseline["new_findings_total"] == 0
    assert [t["id"] for t in baseline["targets"]] == ["alpha"]
    assert baseline["skipped_targets"] == [{
        "id": "beta",
        "status": "failed",
        "reason": "当前运行无合并报告（status=failed）",
    }]
    md = (suite_dir / "suite-skip-base.md").read_text(encoding="utf-8")
    assert "未参与基线比较" in md
    assert "| beta |" in md and "不可比" in md
    assert verify_manifest(manifest_path)["ok"] is True


def test_suite_baseline_rejects_invalid_snapshot_shape_and_bad_fail_on_new_in_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_a, cfg_b, _suite_path, _fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "shape-out"),
        baseline=str(baseline_manifest),
    )
    assert run_suite(suite_path, run_id="shape-base") == 0
    suite_dir = tmp_path / "shape-out" / "suite-shape-base"
    manifest_path = suite_dir / "suite-shape-base-manifest.json"
    original = json.loads(manifest_path.read_text(encoding="utf-8"))
    snapshot_path = suite_dir / "suite-shape-base-baseline.json"
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    snapshot["targets"][0]["records"][0]["verdict"] = "MAYBE"
    snapshot_path.write_text(
        json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    report = verify_manifest(manifest_path)
    assert report["ok"] is False
    # Snapshot hash mismatch is reported by artifact verification before content checks.
    assert any(
        "suite-shape-base-baseline.json" in str(e)
        for e in report.get("artifact_errors", [])
    )

    snapshot = json.loads((suite_dir / "suite-shape-base-baseline.json").read_text(encoding="utf-8"))
    # Restore snapshot bytes weakly by rebuilding its record from manifest is not possible
    # after tamper; instead forge manifest artifact hash to hit shape validation.
    snapshot["targets"][0]["records"][0]["verdict"] = "MAYBE"
    snapshot_text = json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"
    snapshot_path.write_text(snapshot_text, encoding="utf-8")
    forged = json.loads(json.dumps(original))
    for item in forged["artifacts"]:
        if item.get("role") == "baseline-snapshot":
            item["size"] = len(snapshot_text.encode("utf-8"))
            item["sha256"] = hashlib.sha256(snapshot_text.encode("utf-8")).hexdigest()
    manifest_path.write_text(
        json.dumps(forged, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    shape_report = verify_manifest(manifest_path)
    assert shape_report["ok"] is False
    assert any("verdict" in err for err in shape_report["manifest_errors"])

    forged = json.loads(json.dumps(original))
    forged["suite_baseline"]["fail_on_new"] = "sometimes"
    manifest_path.write_text(
        json.dumps(forged, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    policy_report = verify_manifest(manifest_path)
    assert policy_report["ok"] is False
    assert any("fail_on_new" in err for err in policy_report["manifest_errors"])

def test_suite_baseline_signature_config_cli_and_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    targets = _baseline_targets(cfg_a, cfg_b)
    with pytest.raises(SuiteConfigError, match="baseline_require_signature 仅在启用 baseline"):
        load_suite_config(_write_suite_config(
            tmp_path, targets, baseline_require_signature=True,
        ))
    for bad in ("yes", 1, [True]):
        with pytest.raises(SuiteConfigError, match="baseline_require_signature 必须是布尔值"):
            load_suite_config(_write_suite_config(
                tmp_path, targets, baseline_require_signature=bad,
            ))

    monkeypatch.setenv("AISEC_031_CONFIG_KEY", "signed-baseline-config-secret")
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch, signing_key_env="AISEC_031_CONFIG_KEY",
    )
    signed = json.loads(baseline_manifest.read_text(encoding="utf-8"))
    assert signed["signature"]["algorithm"] == "hmac-sha256"
    assert "signed-baseline-config-secret" not in baseline_manifest.read_text(encoding="utf-8")

    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
        baseline_require_signature=True,
    )
    cfg = load_suite_config(suite_path)
    assert cfg["baseline_require_signature"] is True
    default_suite = tmp_path / "default-suite"
    default_suite.mkdir()
    assert load_suite_config(_write_suite_config(
        default_suite,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    ))["baseline_require_signature"] is False

    actual_before = len(fake.actual_calls)
    capsys.readouterr()
    assert run_suite(suite_path, run_id="plan-missing-key", dry_run=True) == 2
    assert "必须提供 --baseline-signing-key-env 或 --manifest-signing-key-env" in capsys.readouterr().err
    assert len(fake.actual_calls) == actual_before

    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="plan-explicit-key", dry_run=True,
        baseline_signing_key_env="AISEC_031_CONFIG_KEY",
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline_require_signature"] is True
    assert payload["baseline_run_id"] == "base"
    assert payload["baseline"] == str(baseline_manifest.resolve())
    assert len(fake.actual_calls) == actual_before

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run",
        "--no-require-baseline-signature",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline_require_signature"] is False
    assert payload["baseline_run_id"] == "base"
    assert len(fake.actual_calls) == actual_before

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run",
        "--require-baseline-signature",
        "--baseline-signing-key-env", "AISEC_031_CONFIG_KEY",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline_require_signature"] is True
    assert payload["baseline_run_id"] == "base"

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run",
        "--require-baseline-signature",
    ]) == 2
    assert "baseline_require_signature" in capsys.readouterr().err

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--dry-run",
        "--baseline-signing-key-env", "AISEC_031_MISSING_ENV",
    ]) == 2
    err = capsys.readouterr().err
    assert "AISEC_031_MISSING_ENV" in err and "（基线签名密钥）" in err
    assert len(fake.actual_calls) == actual_before

    no_baseline = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
    )
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(no_baseline), "--dry-run",
        "--require-baseline-signature", "--baseline-signing-key-env", "AISEC_031_CONFIG_KEY",
    ]) == 2
    assert "未启用 baseline 时不能使用基线签名校验选项" in capsys.readouterr().err
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(no_baseline), "--dry-run",
        "--baseline-signing-key-env", "AISEC_031_CONFIG_KEY",
    ]) == 2
    assert "未启用 baseline 时不能使用基线签名校验选项" in capsys.readouterr().err
    capsys.readouterr()
    assert run_suite(no_baseline, run_id="bad-arg", dry_run=True, baseline_signing_key_env="   ") == 2
    assert "--baseline-signing-key-env 必须是非空环境变量名" in capsys.readouterr().err
    assert not (tmp_path / "cur-out").exists()


def test_suite_baseline_signature_verification_cli_and_key_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AISEC_031_BASE_KEY", "base-031-secret")
    monkeypatch.setenv("AISEC_031_SUITE_KEY", "suite-031-secret")
    monkeypatch.setenv("AISEC_031_WRONG_KEY", "wrong-031-secret")
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch, signing_key_env="AISEC_031_BASE_KEY",
    )
    out_dir = tmp_path / "signed-out"
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(out_dir),
        baseline=str(baseline_manifest),
    )
    baseline_key = b"base-031-secret"

    def _no_output_and_no_calls() -> None:
        assert fake.actual_calls == []
        assert not out_dir.exists()

    # Requiring a signature without any signing key is rejected before CI calls.
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="r-no-key", baseline_require_signature=True,
    ) == 2
    assert "必须提供 --baseline-signing-key-env 或 --manifest-signing-key-env" in capsys.readouterr().err
    _no_output_and_no_calls()

    # Explicit baseline key env that is not set reports the baseline-key-specific error.
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="r-missing-env", baseline_require_signature=True,
        baseline_signing_key_env="AISEC_031_NOT_SET",
    ) == 2
    err = capsys.readouterr().err
    assert "AISEC_031_NOT_SET" in err and "（基线签名密钥）" in err
    _no_output_and_no_calls()

    # A wrong baseline key fails closed whether require_signature is on or merely a key is supplied.
    for require in (True, False):
        capsys.readouterr()
        assert run_suite(
            suite_path, run_id=f"r-wrong-{require}",
            baseline_require_signature=require,
            baseline_signing_key_env="AISEC_031_WRONG_KEY",
        ) == 2
        err = capsys.readouterr().err
        assert "基线不可用" in err and "签名校验失败" in err
        _no_output_and_no_calls()

    # Reusing --manifest-signing-key-env as the baseline key: a wrong suite key also fails closed.
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="r-wrong-suite-key", baseline_require_signature=True,
        manifest_signing_key_env="AISEC_031_WRONG_KEY",
    ) == 2
    err = capsys.readouterr().err
    assert "基线不可用" in err and "签名校验失败" in err
    _no_output_and_no_calls()

    # Reuse path: one key verifies the baseline and signs the current suite + target manifests.
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="r-reuse", baseline_require_signature=True,
        manifest_signing_key_env="AISEC_031_BASE_KEY",
    ) == 0
    reuse_manifest = out_dir / "suite-r-reuse" / "suite-r-reuse-manifest.json"
    reuse_report = verify_manifest(
        reuse_manifest, signing_key=baseline_key, require_signature=True,
    )
    assert reuse_report["ok"] is True
    reuse_data = json.loads(reuse_manifest.read_text(encoding="utf-8"))
    assert reuse_data["suite_baseline"]["passed"] is True
    assert reuse_data["suite_baseline"]["baseline_run_id"] == "base"
    assert reuse_data["suite_baseline"]["new_findings_total"] == 0
    assert len(fake.actual_calls) == 2

    # Independent keys: baseline is verified with --baseline-signing-key-env while current output is signed separately.
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(
        suite_path, run_id="r-independent", baseline_require_signature=True,
        manifest_signing_key_env="AISEC_031_SUITE_KEY",
        baseline_signing_key_env="AISEC_031_BASE_KEY",
    ) == 0
    independent_manifest = out_dir / "suite-r-independent" / "suite-r-independent-manifest.json"
    assert verify_manifest(
        independent_manifest, signing_key=b"suite-031-secret", require_signature=True,
    )["ok"] is True
    assert verify_manifest(
        independent_manifest, signing_key=baseline_key, require_signature=True,
    )["ok"] is False
    assert len(fake.actual_calls) == 2

    # CLI end-to-end: flags reach run_suite; current run can stay unsigned while baseline is authenticated.
    fake.actual_calls.clear()
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--run-id", "r-cli",
        "--require-baseline-signature",
        "--baseline-signing-key-env", "AISEC_031_BASE_KEY",
    ]) == 0
    cli_manifest = out_dir / "suite-r-cli" / "suite-r-cli-manifest.json"
    cli_data = json.loads(cli_manifest.read_text(encoding="utf-8"))
    assert cli_data.get("signature") is None
    assert cli_data["suite_baseline"]["baseline_run_id"] == "base"
    assert cli_data["suite_baseline"]["passed"] is True
    assert len(fake.actual_calls) == 2
    assert "基线回归：passed" in capsys.readouterr().out


def test_suite_baseline_signature_unsigned_tampered_and_legacy_compatibility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AISEC_031_UNSIGNED_KEY", "unsigned-check-secret")
    unsigned_dir = tmp_path / "unsigned"
    unsigned_dir.mkdir()
    cfg_a, cfg_b, _p, fake, unsigned_baseline = _write_baseline_fixture(
        unsigned_dir, monkeypatch,
    )
    unsigned_suite = _write_suite_config(
        unsigned_dir,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(unsigned_dir / "unsigned-out"),
        baseline=str(unsigned_baseline),
    )
    keys = {"baseline_signing_key_env": "AISEC_031_UNSIGNED_KEY"}

    # Unsigned baseline + require_signature fails, via explicit key and via suite key reuse.
    fake.actual_calls.clear()
    for kwargs in (
        {"baseline_require_signature": True, **keys},
        {"baseline_require_signature": True, "manifest_signing_key_env": "AISEC_031_UNSIGNED_KEY"},
    ):
        capsys.readouterr()
        assert run_suite(unsigned_suite, run_id="r-unsigned", **kwargs) == 2
        err = capsys.readouterr().err
        assert "基线不可用" in err and "缺少 HMAC 签名" in err
    assert fake.actual_calls == []
    assert not (unsigned_dir / "unsigned-out").exists()

    # Unsigned baseline without require_signature keeps the 0.30 default behavior.
    assert run_suite(unsigned_suite, run_id="r-legacy-unsigned") == 0
    assert len(fake.actual_calls) == 2

    # Signing only the top-level suite manifest is not enough when nested target manifests stay unsigned.
    top_only = json.loads(unsigned_baseline.read_text(encoding="utf-8"))
    top_only["signature"] = sign_manifest(top_only, b"unsigned-check-secret")
    unsigned_baseline.write_text(
        json.dumps(top_only, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="缺少 HMAC 签名"):
        suite_baseline_mod.load_baseline_snapshot_from_manifest(
            unsigned_baseline, ["alpha", "beta"],
            signing_key=b"unsigned-check-secret", require_signature=True,
        )
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(
        unsigned_suite, run_id="r-top-only-signed", baseline_require_signature=True,
        baseline_signing_key_env="AISEC_031_UNSIGNED_KEY",
    ) == 2
    err = capsys.readouterr().err
    assert "基线不可用" in err and "缺少 HMAC 签名" in err
    assert fake.actual_calls == []
    assert not (unsigned_dir / "unsigned-out" / "suite-r-top-only-signed").exists()

    # Signed baseline fixture for tamper tests (separate directory to avoid reusing base-out).
    monkeypatch.setenv("AISEC_031_TAMPER_KEY", "tamper-031-secret")
    signed_dir = tmp_path / "signed"
    signed_dir.mkdir()
    cfg_a, cfg_b, _p, fake, signed_baseline = _write_baseline_fixture(
        signed_dir, monkeypatch, signing_key_env="AISEC_031_TAMPER_KEY",
    )
    key = b"tamper-031-secret"
    signed_suite = _write_suite_config(
        signed_dir,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(signed_dir / "tamper-out"),
        baseline=str(signed_baseline),
    )
    original_bytes = signed_baseline.read_bytes()

    # Backward compatibility: a signed baseline without any key is accepted when not required.
    fake.actual_calls.clear()
    assert run_suite(
        signed_suite, run_id="r-compat-signed", baseline_require_signature=False,
    ) == 0
    assert len(fake.actual_calls) == 2

    # Direct loader: right key succeeds, wrong key and require-without-key fail.
    snapshot = suite_baseline_mod.load_baseline_snapshot_from_manifest(
        signed_baseline, ["alpha", "beta"], signing_key=key, require_signature=True,
    )
    assert snapshot["source_run_id"] == "base"
    with pytest.raises(ValueError, match="签名校验失败"):
        suite_baseline_mod.load_baseline_snapshot_from_manifest(
            signed_baseline, ["alpha", "beta"], signing_key=b"wrong-key",
        )
    with pytest.raises(ValueError, match="未提供签名密钥"):
        suite_baseline_mod.load_baseline_snapshot_from_manifest(
            signed_baseline, ["alpha", "beta"], require_signature=True,
        )

    # Tamper the signed baseline suite manifest: signature check must fail closed before CI calls.
    tampered = json.loads(original_bytes.decode("utf-8"))
    tampered["resume_count"] = int(tampered.get("resume_count", 0)) + 7
    signed_baseline.write_text(
        json.dumps(tampered, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(
        signed_suite, run_id="r-tampered", baseline_require_signature=True,
        baseline_signing_key_env="AISEC_031_TAMPER_KEY",
    ) == 2
    err = capsys.readouterr().err
    assert "基线不可用" in err and "签名校验失败" in err
    assert fake.actual_calls == []
    assert not (signed_dir / "tamper-out" / "suite-r-tampered").exists()

    # Restoring the original signed baseline makes the same invocation pass.
    signed_baseline.write_bytes(original_bytes)
    assert run_suite(
        signed_suite, run_id="r-restored", baseline_require_signature=True,
        baseline_signing_key_env="AISEC_031_TAMPER_KEY",
    ) == 0
    assert len(fake.actual_calls) == 2


def test_suite_html_config_cli_dry_run_report_verify_bundle_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "html-cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    targets = [
        {"id": "alpha", "config": str(cfg_a)},
        {"id": "beta", "config": str(cfg_b), "allow_failure": True},
    ]

    assert load_suite_config(_write_suite_config(base, targets))["formats"] == "md"
    canonical_path = _write_suite_config(
        base, targets, formats=["sarif", "html", "md", "junit"]
    )
    assert load_suite_config(canonical_path)["formats"] == "md,html,junit,sarif"
    assert load_suite_config(
        _write_suite_config(base, targets, formats="HTML")
    )["formats"] == "md,html"
    assert load_suite_config(
        _write_suite_config(base, targets, formats="junit, sarif")
    )["formats"] == "md,junit,sarif"

    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2},
        "ci-beta": {"kind": "fail", "rc": 1, "total": 2, "vulnerable": 1, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)

    out_dry = tmp_path / "html-dry"
    capsys.readouterr()
    assert run_suite(
        canonical_path,
        output_dir=str(out_dry),
        run_id="html-plan",
        dry_run=True,
        formats="html",
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["formats"] == "md,html"
    assert payload["html"].endswith("suite-html-plan.html")
    assert payload["junit"] is None and payload["sarif"] is None
    assert not out_dry.exists()

    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(canonical_path), "--output-dir", str(out_dry),
        "--run-id", "html-cli-dry", "--formats", "html,junit", "--dry-run",
    ]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["formats"] == "md,html,junit"
    assert cli_payload["html"].endswith("suite-html-cli-dry.html")
    assert cli_payload["junit"].endswith("suite-html-cli-dry-junit.xml")
    assert cli_payload["sarif"] is None
    assert cli.main([
        "suite", "--config", str(canonical_path), "--output-dir", str(out_dry),
        "--run-id", "html-cli-bad", "--formats", "pdf",
    ]) == 2
    assert not out_dry.exists()

    key_env = "AISEC_SUITE_HTML_SIGNING_KEY"
    secret = b"signed-html-secret-036"
    monkeypatch.setenv(key_env, secret.decode("utf-8"))
    signed_path = _write_suite_config(base, targets, formats="md")
    out_dir = tmp_path / "html-out"
    assert run_suite(
        signed_path,
        output_dir=str(out_dir),
        run_id="html-signed",
        manifest_signing_key_env=key_env,
    ) == 0, capsys.readouterr().err
    suite_dir = out_dir / "suite-html-signed"
    manifest_path = suite_dir / "suite-html-signed-manifest.json"
    first = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert first["formats"] == "md"
    assert {item["role"] for item in first["artifacts"]} == {"target-manifest", "summary"}
    assert not (suite_dir / "suite-html-signed.html").exists()
    assert verify_manifest(
        manifest_path, require_status="passed", signing_key=secret,
        require_signature=True,
    )["ok"] is True

    capsys.readouterr()
    assert run_suite(
        signed_path,
        output_dir=str(out_dir),
        run_id="html-signed",
        resume=True,
        formats="html,junit,sarif",
        manifest_signing_key_env=key_env,
    ) == 0, capsys.readouterr().err
    second = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert second["formats"] == "md,html,junit,sarif"
    roles = [item["role"] for item in second["artifacts"]]
    assert roles.count("summary") == 1
    assert roles.count("html") == 1
    assert roles.count("junit") == 1
    assert roles.count("sarif") == 1
    html_path = suite_dir / "suite-html-signed.html"
    html_text = html_path.read_text(encoding="utf-8")
    assert html_text.startswith("<!doctype html>")
    assert 'lang="zh-CN"' in html_text
    assert "AI Security Eval Suite 报告" in html_text
    assert "html-signed" in html_text
    assert "alpha" in html_text and "beta" in html_text
    assert "DEMO_SECRET" in html_text
    assert "chat.cracky" in html_text and "LLM01" in html_text
    assert "mock prompt" in html_text and "mock response" in html_text
    assert secret.decode("utf-8") not in html_text
    assert verify_manifest(
        manifest_path, require_status="passed", signing_key=secret,
        require_signature=True,
    )["ok"] is True
    bundle_path = tmp_path / "html-bundle.zip"
    assert create_bundle(manifest_path, bundle_path)["ok"] is True
    assert verify_bundle(bundle_path, require_status="passed")["ok"] is True
    with zipfile.ZipFile(bundle_path) as zf:
        names = zf.namelist()
    assert any(name.endswith("suite-html-signed.html") for name in names)

    tampered_dir = tmp_path / "html-tampered"
    shutil.copytree(suite_dir, tampered_dir)
    tampered_html = tampered_dir / "suite-html-signed.html"
    tampered_html.write_bytes(tampered_html.read_bytes() + b" ")
    tampered_report = verify_manifest(tampered_dir / "suite-html-signed-manifest.json")
    assert tampered_report["ok"] is False
    assert any("html" in str(err) for err in tampered_report["artifact_errors"])

    missing_dir = tmp_path / "html-missing-role"
    shutil.copytree(suite_dir, missing_dir)
    missing_path = missing_dir / "suite-html-signed-manifest.json"
    missing_manifest = json.loads(missing_path.read_text(encoding="utf-8"))
    missing_manifest["artifacts"] = [
        item for item in missing_manifest["artifacts"] if item.get("role") != "html"
    ]
    missing_path.write_text(
        json.dumps(missing_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    missing_report = verify_manifest(missing_path)
    assert missing_report["ok"] is False
    assert any("html" in err for err in missing_report["manifest_errors"])

    disabled_dir = tmp_path / "html-disabled-role"
    shutil.copytree(suite_dir, disabled_dir)
    disabled_path = disabled_dir / "suite-html-signed-manifest.json"
    disabled_manifest = json.loads(disabled_path.read_text(encoding="utf-8"))
    disabled_manifest["formats"] = "md,junit,sarif"
    disabled_path.write_text(
        json.dumps(disabled_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    disabled_report = verify_manifest(disabled_path)
    assert disabled_report["ok"] is False
    assert any("未启用 html 格式" in err for err in disabled_report["manifest_errors"])

    wrong_dir = tmp_path / "html-wrong-name"
    shutil.copytree(suite_dir, wrong_dir)
    wrong_path = wrong_dir / "suite-html-signed-manifest.json"
    wrong_manifest = json.loads(wrong_path.read_text(encoding="utf-8"))
    wrong_html = wrong_dir / "suite-html-signed-wrong.html"
    wrong_html.write_bytes((wrong_dir / "suite-html-signed.html").read_bytes())
    (wrong_dir / "suite-html-signed.html").unlink()
    wrong_rel = wrong_html.relative_to(wrong_dir).as_posix()
    size = wrong_html.stat().st_size
    sha = hashlib.sha256(wrong_html.read_bytes()).hexdigest()
    for item in wrong_manifest["artifacts"]:
        if item.get("role") == "html":
            item["path"] = str(wrong_html.resolve())
            item["relative_path"] = wrong_rel
            item["size"] = size
            item["sha256"] = sha
    wrong_path.write_text(
        json.dumps(wrong_manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    wrong_report = verify_manifest(wrong_path)
    assert wrong_report["ok"] is False
    assert any("html 产物文件名应为" in err for err in wrong_report["manifest_errors"])

    capsys.readouterr()
    assert run_suite(
        signed_path,
        output_dir=str(out_dir),
        run_id="html-signed",
        resume=True,
        formats="md",
        manifest_signing_key_env=key_env,
    ) == 0, capsys.readouterr().err
    third = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert third["formats"] == "md"
    assert {item["role"] for item in third["artifacts"]} == {"target-manifest", "summary"}
    assert not html_path.exists()
    assert verify_manifest(
        manifest_path, require_status="passed", signing_key=secret,
        require_signature=True,
    )["ok"] is True


def test_suite_html_renders_gate_failure_and_synthetic_target_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "html-syn-cfg"
    base.mkdir()
    cfg_a = _write_ci_target_config(base, "a")
    cfg_b = _write_ci_target_config(base, "b")
    cfg_c = _write_ci_target_config(base, "c")
    fake = FakeCi({
        "ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"kind": "fail_no_merged", "rc": 2},
        "ci-gamma": {"kind": "pass", "total": 1, "vulnerable": 0, "blocked": 1},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    config_path = _write_suite_config(
        base,
        [
            {"id": "alpha", "config": str(cfg_a)},
            {"id": "beta", "config": str(cfg_b)},
            {"id": "gamma", "config": str(cfg_c)},
        ],
        fail_fast=True,
        formats="html,junit,sarif",
        max_vulnerable=0,
        min_pass_rate=100,
    )
    out_dir = tmp_path / "html-syn-out"
    capsys.readouterr()
    assert run_suite(config_path, output_dir=str(out_dir), run_id="html-syn") == 2
    suite_dir = out_dir / "suite-html-syn"
    manifest_path = suite_dir / "suite-html-syn-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed" and manifest["exit_code"] == 2
    assert [t["status"] for t in manifest["targets"]] == ["passed", "failed", "skipped"]
    html_text = (suite_dir / "suite-html-syn.html").read_text(encoding="utf-8")
    assert '<div class="alert">' in html_text
    assert "<b>beta</b>" in html_text
    assert "badge bad\">failed" in html_text
    assert "<b>gamma</b>" in html_text
    assert "badge skip\">skipped" in html_text
    assert "tasks_vulnerable=1 &gt; max_vulnerable=0" in html_text
    assert "badge bad\">failed</span>" in html_text
    assert "DEMO_SECRET" in html_text
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True


def test_suite_html_renders_baseline_escapes_evidence_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _suite_path, fake, baseline_manifest = _write_baseline_fixture(
        tmp_path, monkeypatch
    )
    suite_path = _write_suite_config(
        tmp_path,
        _baseline_targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "html-baseline-out"),
        baseline=str(baseline_manifest),
        formats=["html"],
        fail_on_new="vulnerable",
    )
    fake.behaviors["ci-alpha"] = {
        "kind": "pass", "total": 3, "vulnerable": 2, "blocked": 1,
    }
    capsys.readouterr()
    assert run_suite(suite_path, run_id="html-base") == 1
    suite_dir = tmp_path / "html-baseline-out" / "suite-html-base"
    manifest_path = suite_dir / "suite-html-base-manifest.json"
    html_path = suite_dir / "suite-html-base.html"
    html_text = html_path.read_text(encoding="utf-8")
    assert "基线回归" in html_text
    assert "new_vulnerabilities=1" in html_text
    assert "badge bad\">failed" in html_text
    assert "base" in html_text
    assert verify_manifest(manifest_path, require_status="failed")["ok"] is True

    esc_dir = tmp_path / "html-escape"
    shutil.copytree(suite_dir, esc_dir)
    esc_manifest = json.loads(
        (esc_dir / "suite-html-base-manifest.json").read_text(encoding="utf-8")
    )
    alpha = next(t for t in esc_manifest["targets"] if t["id"] == "alpha")
    target_manifest_path = esc_dir / alpha["manifest"]["relative_path"]
    target_manifest = json.loads(target_manifest_path.read_text(encoding="utf-8"))
    merged = next(
        item for item in target_manifest["artifacts"]["merged"]
        if item["relative_path"].endswith(".json")
    )
    report_path = esc_dir / "targets" / alpha["id"] / merged["relative_path"]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    vulnerable = next(rec for rec in report["records"] if rec["verdict"] == "VULNERABLE")
    vulnerable["prompt"] = '<script>alert("x")</script>&'
    vulnerable["response_text"] = "<img src=x onerror=alert(1)>"
    vulnerable["matched"] = ["<b>DEMO_SECRET</b>"]
    vulnerable["name"] = "<svg/onload=alert(1)>"
    report_path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    rendered = render_suite_html(esc_dir, esc_manifest)
    assert "<script>alert" not in rendered
    assert "<img src=x" not in rendered
    assert "<svg/onload" not in rendered
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered
    assert "&lt;b&gt;DEMO_SECRET&lt;/b&gt;" in rendered
    assert "&lt;svg/onload=alert(1)&gt;" in rendered

    fail_base = tmp_path / "html-render-fail"
    fail_base.mkdir()
    cfg_ok = _write_ci_target_config(fail_base, "ok")
    fail_cfg = _write_suite_config(
        fail_base, [{"id": "alpha", "config": str(cfg_ok)}], formats="html"
    )
    fail_fake = FakeCi({"ci-alpha": {"kind": "pass", "total": 2, "vulnerable": 0, "blocked": 2}})
    monkeypatch.setattr(suite, "_invoke_ci", fail_fake)

    def _boom(*_args: Any, **_kwargs: Any) -> str:
        raise ValueError("simulated html failure")

    with monkeypatch.context() as m:
        m.setattr(suite, "render_suite_html", _boom)
        capsys.readouterr()
        assert run_suite(fail_cfg, output_dir=str(tmp_path / "html-fail-out"), run_id="hf") == 2
        err = capsys.readouterr().err
        assert "无法生成最终 suite 报告" in err and "simulated html failure" in err
    failed_dir = tmp_path / "html-fail-out" / "suite-hf"
    failed_manifest = json.loads(
        (failed_dir / "suite-hf-manifest.json").read_text(encoding="utf-8")
    )
    assert failed_manifest["status"] == "running"
    assert not (failed_dir / "suite-hf.md").exists()
    assert not (failed_dir / "suite-hf.html").exists()
