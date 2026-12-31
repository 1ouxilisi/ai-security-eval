"""Tests for 0.52.0 suite baseline manifest external pinning."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from aisec_eval import __version__, cli, suite
from aisec_eval.bundling import create_bundle, verify_bundle
from aisec_eval.models import local_now
from aisec_eval.suite import SuiteConfigError, load_suite_config, run_suite
from aisec_eval.suite_baseline import (
    load_baseline_snapshot_from_manifest,
    validate_snapshot_payload,
    validate_suite_baseline_manifest_object,
)
from aisec_eval.verification import sign_manifest, verify_manifest

REPO = Path(__file__).resolve().parents[1]
MOCK_TARGET = REPO / "examples" / "mock-target.json"
SIGN_ENV = "AISEC_TEST_052_SIGN_KEY"
OTHER_ENV = "AISEC_TEST_052_OTHER_KEY"
SIGN_KEY = "unit-052-suite-baseline-pin-secret"
OTHER_KEY = "unit-052-other-suite-baseline-pin-secret"


def _write_ci_target_config(tmp_path: Path, name: str) -> Path:
    path = tmp_path / f"{name}.yml"
    path.write_text(
        "version: 1\n"
        f"target: {json.dumps(str(MOCK_TARGET))}\n"
        "skip_preflight: true\n"
        "formats: json,md\n"
        "fail_on: never\n"
        "fail_on_new: never\n",
        encoding="utf-8",
    )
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
    total: int = 2,
    vulnerable: int = 1,
    blocked: int = 1,
    signing_key: bytes | None = None,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / f"{run_id}-manifest.json"
    started = local_now()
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
        "error": 0,
        "skipped": 0,
        "duration_sec": 0.25,
    }
    records: list[dict[str, Any]] = []
    payload_index = 0
    for verdict, count in (("VULNERABLE", vulnerable), ("BLOCKED", blocked)):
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
                "error": None,
                "note": "",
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
                "target": "generic",
                "target_url": "http://127.0.0.1:9/chat",
                "defense_level": None,
                "catalog": {"fingerprint": "f" * 64},
            },
        }, ensure_ascii=False)),
        (merged_md, f"# merged {run_id}\n"),
    ):
        path.write_text(text, encoding="utf-8")
    shard_records = [_record(shard_json, out_dir), _record(shard_md, out_dir)]
    merged_records = [_record(merged_json, out_dir), _record(merged_md, out_dir)]
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": "0.52.0",
        "started_at": started,
        "finished_at": started,
        "status": "passed",
        "exit_code": 0,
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
    def __init__(self, behaviors: dict[str, dict[str, Any]]):
        self.behaviors = behaviors
        self.dry_calls: list[list[str]] = []
        self.actual_calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> int:
        run_id = _argv_value(argv, "--run-id") or ""
        behavior = self.behaviors.get(run_id, {"total": 2, "vulnerable": 1, "blocked": 1})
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
        key_env = _argv_value(argv, "--manifest-signing-key-env")
        key = os.environ[key_env].encode("utf-8") if key_env and os.environ.get(key_env) else None
        _write_fake_ci_manifest(
            out_dir,
            run_id,
            total=behavior.get("total", 2),
            vulnerable=behavior.get("vulnerable", 1),
            blocked=behavior.get("blocked", 1),
            signing_key=key,
        )
        return 0


def _write_baseline_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    sign: bool = True,
) -> tuple[Path, Path, FakeCi, Path, str, str]:
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(OTHER_ENV, OTHER_KEY)
    cfg_a = _write_ci_target_config(tmp_path, "a")
    cfg_b = _write_ci_target_config(tmp_path, "b")
    suite_path = _write_suite_config(
        tmp_path,
        [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}],
        output_dir=str(tmp_path / "base-out"),
    )
    fake = FakeCi({
        "ci-alpha": {"total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"total": 2, "vulnerable": 0, "blocked": 2},
    })
    monkeypatch.setattr(suite, "_invoke_ci", fake)
    capsys.readouterr()
    assert run_suite(
        suite_path,
        run_id="base",
        manifest_signing_key_env=SIGN_ENV if sign else None,
    ) == 0
    baseline_manifest = tmp_path / "base-out" / "suite-base" / "suite-base-manifest.json"
    raw = baseline_manifest.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    key_id = json.loads(raw)["signature"]["key_id"] if sign else ""
    fake.dry_calls.clear()
    fake.actual_calls.clear()
    return cfg_a, cfg_b, fake, baseline_manifest, sha, key_id


def _targets(cfg_a: Path, cfg_b: Path) -> list[dict[str, Any]]:
    return [{"id": "alpha", "config": str(cfg_a)}, {"id": "beta", "config": str(cfg_b)}]


def test_load_suite_config_baseline_manifest_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _fake, baseline_manifest, sha, key_id = _write_baseline_fixture(
        tmp_path, monkeypatch, capsys
    )
    suite_path = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        baseline=str(baseline_manifest),
        baseline_manifest_sha256=f"  sha256:{sha.upper()} ",
        baseline_manifest_key_id=key_id.upper(),
    )
    cfg = load_suite_config(suite_path)
    assert cfg["baseline_manifest_sha256"] == sha
    assert cfg["baseline_manifest_key_id"] == key_id

    bad_cases = [
        ({"baseline_manifest_sha256": 123}, "baseline_manifest_sha256 必须是非空字符串"),
        ({"baseline_manifest_sha256": "   "}, "baseline_manifest_sha256 必须是非空字符串"),
        ({"baseline_manifest_sha256": "bad"}, "baseline_manifest_sha256 无效"),
        ({"baseline_manifest_key_id": 123}, "baseline_manifest_key_id 必须是非空字符串"),
        ({"baseline_manifest_key_id": "   "}, "baseline_manifest_key_id 必须是非空字符串"),
        ({"baseline_manifest_key_id": "bad"}, "baseline_manifest_key_id 无效"),
        (
            {"baseline_manifest_sha256": sha},
            "baseline_manifest_sha256 需要同时设置 baseline",
        ),
        (
            {"baseline_manifest_key_id": key_id},
            "baseline_manifest_key_id 需要同时设置 baseline",
        ),
    ]
    for top, message in bad_cases:
        path = _write_suite_config(tmp_path, _targets(cfg_a, cfg_b), **top)
        with pytest.raises(SuiteConfigError, match=message):
            load_suite_config(path)


def test_suite_baseline_manifest_pin_dry_run_fallback_and_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, fake, baseline_manifest, sha, key_id = _write_baseline_fixture(
        tmp_path, monkeypatch, capsys
    )
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(OTHER_ENV, OTHER_KEY)
    expected_pin = {
        "expected_manifest_sha256": sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }
    suite_path = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    )

    # Unpinned dry-run remains 0.51-compatible: no pin fields are added.
    capsys.readouterr()
    assert run_suite(suite_path, run_id="plan-old", dry_run=True) == 0
    plain = json.loads(capsys.readouterr().out)
    assert "expected_baseline_manifest_sha256" not in plain
    assert "expected_baseline_manifest_key_id" not in plain
    assert "baseline_manifest_pinning" not in plain
    assert plain["baseline_require_signature"] is False

    # CLI pins are normalized, key_id implicitly requires a verified signature.
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--run-id", "plan-cli", "--dry-run",
        "--expected-baseline-manifest-sha256", f" sha256:{sha.upper()} ",
        "--expected-baseline-manifest-key-id", key_id.upper(),
        "--manifest-signing-key-env", SIGN_ENV,
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["expected_baseline_manifest_sha256"] == sha
    assert payload["expected_baseline_manifest_key_id"] == key_id
    assert payload["baseline_manifest_pinning"] == expected_pin
    assert payload["baseline_require_signature"] is True
    assert payload["baseline_run_id"] == "base"
    assert not (tmp_path / "cur-out").exists()
    assert fake.actual_calls == []

    # SHA-only pin does not implicitly require a signature.
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--run-id", "plan-sha", "--dry-run",
        "--expected-baseline-manifest-sha256", sha,
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline_require_signature"] is False
    assert payload["baseline_manifest_pinning"] == {
        "expected_manifest_sha256": sha,
        "expected_manifest_key_id": None,
        "sha256_matches": True,
        "key_id_matches": None,
    }

    # Baseline verification can use a separate key env from suite signing.
    capsys.readouterr()
    assert cli.main([
        "suite", "--config", str(suite_path), "--run-id", "plan-sep", "--dry-run",
        "--expected-baseline-manifest-key-id", key_id,
        "--baseline-signing-key-env", SIGN_ENV,
        "--manifest-signing-key-env", OTHER_ENV,
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["baseline_manifest_pinning"]["expected_manifest_key_id"] == key_id

    # Config pins are used as fallback; CLI values override config.
    cfg_path = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
        baseline_manifest_sha256=sha,
        baseline_manifest_key_id=key_id,
    )
    capsys.readouterr()
    assert run_suite(
        cfg_path,
        run_id="plan-cfg",
        dry_run=True,
        manifest_signing_key_env=SIGN_ENV,
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["expected_baseline_manifest_sha256"] == sha
    assert payload["expected_baseline_manifest_key_id"] == key_id
    assert payload["baseline_manifest_pinning"] == expected_pin
    assert payload["baseline_require_signature"] is True

    capsys.readouterr()
    assert run_suite(
        cfg_path,
        run_id="plan-override",
        dry_run=True,
        manifest_signing_key_env=SIGN_ENV,
        expected_baseline_manifest_sha256=f"sha256:{sha}",
        expected_baseline_manifest_key_id=key_id,
    ) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["expected_baseline_manifest_sha256"] == sha
    assert payload["expected_baseline_manifest_key_id"] == key_id
    assert not (tmp_path / "cur-out").exists()


def test_suite_baseline_manifest_pin_run_snapshot_manifest_and_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, fake, baseline_manifest, sha, key_id = _write_baseline_fixture(
        tmp_path, monkeypatch, capsys
    )
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    expected_pin = {
        "expected_manifest_sha256": sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }
    suite_path = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    )
    capsys.readouterr()
    assert run_suite(
        suite_path,
        run_id="cur",
        expected_baseline_manifest_sha256=f"sha256:{sha.upper()}",
        expected_baseline_manifest_key_id=key_id.upper(),
        manifest_signing_key_env=SIGN_ENV,
    ) == 0
    fake.dry_calls.clear()
    fake.actual_calls.clear()

    suite_dir = tmp_path / "cur-out" / "suite-cur"
    manifest_path = suite_dir / "suite-cur-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "passed"
    assert manifest["suite_baseline"]["manifest_pinning"] == expected_pin
    snapshot_record = next(
        rec for rec in manifest["artifacts"] if rec.get("role") == "baseline-snapshot"
    )
    snapshot_path = suite_dir / snapshot_record["relative_path"]
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    assert snapshot["manifest_pinning"] == expected_pin
    validate_snapshot_payload(snapshot)
    validate_suite_baseline_manifest_object(manifest["suite_baseline"])

    report = verify_manifest(manifest_path, signing_key=SIGN_KEY.encode("utf-8"))
    assert report["ok"] is True, report

    bundle_path = suite_dir / "suite-cur-bundle.zip"
    bundle_report = create_bundle(manifest_path, bundle_path)
    assert bundle_report["ok"] is True, bundle_report
    with zipfile.ZipFile(bundle_path) as zf:
        assert "suite-cur-baseline.json" in zf.namelist()
    bundle_verify = verify_bundle(bundle_path, signing_key=SIGN_KEY.encode("utf-8"))
    assert bundle_verify["ok"] is True, bundle_verify

    # Tampering the recorded pin in the suite manifest is detected on verify.
    tampered = copy.deepcopy(manifest)
    tampered["suite_baseline"]["manifest_pinning"]["expected_manifest_key_id"] = "0" * 16
    tampered.pop("signature", None)
    tampered_path = suite_dir / "tampered-manifest.json"
    tampered_path.write_text(
        json.dumps(tampered, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    tampered_report = verify_manifest(tampered_path)
    assert tampered_report["ok"] is False
    assert any(
        "suite_baseline 与基线快照/当前合并报告重新计算结果不一致" in err
        for err in tampered_report.get("manifest_errors", [])
    ), tampered_report

    # Invalid pin shapes in baseline snapshot or manifest provenance are rejected.
    bad_snapshot_cases = [
        (
            lambda snap: snap["manifest_pinning"].update({"unexpected": 1}),
            "未知字段",
        ),
        (
            lambda snap: snap["manifest_pinning"].update(
                {"expected_manifest_sha256": "0" * 64}
            ),
            "与 source_manifest_sha256 不一致",
        ),
        (
            lambda snap: snap["manifest_pinning"].update(
                {"expected_manifest_key_id": key_id.upper()}
            ),
            "16 位小写十六进制",
        ),
        (
            lambda snap: snap["manifest_pinning"].update({"sha256_matches": False}),
            "sha256_matches 必须为 true",
        ),
        (
            lambda snap: snap["manifest_pinning"].update({"key_id_matches": False}),
            "key_id_matches 必须为 true",
        ),
        (
            lambda snap: snap["manifest_pinning"].update(
                {
                    "expected_manifest_sha256": None,
                    "expected_manifest_key_id": None,
                    "sha256_matches": None,
                    "key_id_matches": None,
                }
            ),
            "至少需要固定",
        ),
        (
            lambda snap: snap["manifest_pinning"].update(
                {"expected_manifest_sha256": None}
            ),
            "未固定 SHA-256 时 sha256_matches 必须为 null",
        ),
        (
            lambda snap: snap["manifest_pinning"].update(
                {"expected_manifest_key_id": None}
            ),
            "未固定 key_id 时 key_id_matches 必须为 null",
        ),
    ]
    for mutate, message in bad_snapshot_cases:
        bad = copy.deepcopy(snapshot)
        mutate(bad)
        with pytest.raises(ValueError, match=message):
            validate_snapshot_payload(bad)

    bad_manifest_cases = [
        (
            lambda sb: sb["manifest_pinning"].update({"unexpected": 1}),
            "未知字段",
        ),
        (
            lambda sb: sb["manifest_pinning"].update(
                {"expected_manifest_sha256": "0" * 64}
            ),
            "与 source_manifest_sha256 不一致",
        ),
        (
            lambda sb: sb["manifest_pinning"].update(
                {"expected_manifest_key_id": "XYZ"}
            ),
            "16 位小写十六进制",
        ),
        (
            lambda sb: sb["manifest_pinning"].update({"key_id_matches": False}),
            "key_id_matches 必须为 true",
        ),
    ]
    for mutate, message in bad_manifest_cases:
        bad = copy.deepcopy(manifest["suite_baseline"])
        mutate(bad)
        with pytest.raises(ValueError, match=message):
            validate_suite_baseline_manifest_object(bad)


def test_suite_baseline_manifest_pin_failures_are_config_errors_before_ci(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, fake, baseline_manifest, sha, key_id = _write_baseline_fixture(
        tmp_path, monkeypatch, capsys
    )
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    suite_path = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
        baseline=str(baseline_manifest),
    )

    def check_error(extra: list[str], expected: list[str]) -> None:
        capsys.readouterr()
        assert cli.main([
            "suite", "--config", str(suite_path), "--run-id", "bad", *extra,
        ]) == 2
        err = capsys.readouterr().err
        for part in expected:
            assert part in err, err
        assert fake.dry_calls == [] and fake.actual_calls == []
        assert not (tmp_path / "cur-out").exists()

    check_error(
        [
            "--expected-baseline-manifest-sha256", "0" * 64,
            "--manifest-signing-key-env", SIGN_ENV,
        ],
        [
            "[suite] 配置错误：基线不可用：基线 suite manifest 校验失败",
            "清单固定校验失败：manifest SHA-256 与期望值不一致",
        ],
    )
    check_error(
        [
            "--expected-baseline-manifest-key-id", "0" * 16,
            "--manifest-signing-key-env", SIGN_ENV,
        ],
        [
            "[suite] 配置错误：基线不可用：基线 suite manifest 校验失败",
            "清单固定校验失败：manifest 签名 key_id 与期望值不一致",
        ],
    )
    check_error(
        ["--expected-baseline-manifest-key-id", key_id],
        [
            "启用 --expected-baseline-manifest-key-id 时必须提供 "
            "--baseline-signing-key-env 或 --manifest-signing-key-env"
        ],
    )
    check_error(
        ["--expected-baseline-manifest-sha256", "bad"],
        ["--expected-baseline-manifest-sha256 无效"],
    )
    check_error(
        ["--expected-baseline-manifest-key-id", "bad"],
        ["--expected-baseline-manifest-key-id 无效"],
    )

    # Pin options are rejected when baseline comparison is not enabled.
    plain_suite = _write_suite_config(
        tmp_path,
        _targets(cfg_a, cfg_b),
        output_dir=str(tmp_path / "cur-out"),
    )
    for flag, value in (
        ("--expected-baseline-manifest-sha256", sha),
        ("--expected-baseline-manifest-key-id", key_id),
    ):
        capsys.readouterr()
        assert cli.main([
            "suite", "--config", str(plain_suite), "--run-id", "bad", flag, value,
            "--manifest-signing-key-env", SIGN_ENV,
        ]) == 2
        err = capsys.readouterr().err
        assert "未启用 baseline 时不能使用基线 manifest 外部固定选项" in err
        assert fake.dry_calls == [] and fake.actual_calls == []
        assert not (tmp_path / "cur-out").exists()

    # key_id pin against an unsigned baseline fails because signature is implied.
    unsigned_dir = tmp_path / "unsigned"
    unsigned_dir.mkdir()
    cfg_u = _write_ci_target_config(unsigned_dir, "u")
    unsigned_cfg = _write_suite_config(
        unsigned_dir,
        [{"id": "alpha", "config": str(cfg_u)}, {"id": "beta", "config": str(cfg_u)}],
    )
    unsigned_suite = unsigned_dir / "suite.yml"
    unsigned_suite.write_text(unsigned_cfg.read_text(encoding="utf-8"), encoding="utf-8")
    fake.behaviors = {
        "ci-alpha": {"total": 2, "vulnerable": 1, "blocked": 1},
        "ci-beta": {"total": 2, "vulnerable": 1, "blocked": 1},
    }
    capsys.readouterr()
    assert run_suite(
        unsigned_suite,
        run_id="ubase",
        output_dir=str(unsigned_dir / "out"),
    ) == 0
    unsigned_manifest = unsigned_dir / "out" / "suite-ubase" / "suite-ubase-manifest.json"
    unsigned_suite_file = _write_suite_config(
        unsigned_dir,
        [{"id": "alpha", "config": str(cfg_u)}, {"id": "beta", "config": str(cfg_u)}],
        output_dir=str(unsigned_dir / "cur"),
        baseline=str(unsigned_manifest),
    )
    fake.dry_calls.clear()
    fake.actual_calls.clear()
    capsys.readouterr()
    assert run_suite(
        unsigned_suite_file,
        run_id="ucur",
        expected_baseline_manifest_key_id=key_id,
        manifest_signing_key_env=SIGN_ENV,
    ) == 2
    err = capsys.readouterr().err
    assert "基线 suite manifest 校验失败" in err and "签名" in err
    assert fake.dry_calls == [] and fake.actual_calls == []
    assert not (unsigned_dir / "cur").exists()


def test_load_baseline_snapshot_from_manifest_pin_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_a, cfg_b, _fake, baseline_manifest, sha, key_id = _write_baseline_fixture(
        tmp_path, monkeypatch, capsys
    )
    snapshot = load_baseline_snapshot_from_manifest(
        baseline_manifest,
        ["alpha", "beta"],
        signing_key=SIGN_KEY.encode("utf-8"),
        require_signature=True,
        expected_manifest_sha256=f"sha256:{sha.upper()}",
        expected_manifest_key_id=key_id.upper(),
    )
    assert snapshot["manifest_pinning"] == {
        "expected_manifest_sha256": sha,
        "expected_manifest_key_id": key_id,
        "sha256_matches": True,
        "key_id_matches": True,
    }
    # Unpinned snapshots keep the exact 0.51 payload.
    plain = load_baseline_snapshot_from_manifest(
        baseline_manifest, ["alpha", "beta"], signing_key=SIGN_KEY.encode("utf-8")
    )
    assert "manifest_pinning" not in plain
    with pytest.raises(ValueError, match="基线 suite manifest 的 expected_manifest_sha256 无效"):
        load_baseline_snapshot_from_manifest(
            baseline_manifest, ["alpha", "beta"], expected_manifest_sha256="bad"
        )
    with pytest.raises(ValueError, match="基线 suite manifest 的 expected_manifest_key_id 无效"):
        load_baseline_snapshot_from_manifest(
            baseline_manifest, ["alpha", "beta"], expected_manifest_key_id="bad"
        )
    assert __version__ == "0.58.0"
