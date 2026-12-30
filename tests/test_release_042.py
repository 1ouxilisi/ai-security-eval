import hashlib
import json
import shutil
from pathlib import Path

import pytest

from aisec_eval import __version__
from aisec_eval.catalog import DEFAULT_CATALOG, catalog_fingerprint, load_catalog
from aisec_eval.ci_baseline import (
    CIBaselineError,
    load_baseline_scan_from_manifest,
    load_baseline_scan_from_manifest_with_lineage,
    load_retest_scan_from_manifest,
    load_retest_scan_from_manifest_with_lineage,
)
from aisec_eval.ci_config import (
    CIConfigError,
    apply_ci_config,
    ci_config_to_argv,
    load_ci_config,
)
from aisec_eval.cli import main
from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.verification import sign_manifest

SIGN_ENV = "AISEC_TEST_042_SIGN_KEY"
OTHER_ENV = "AISEC_TEST_042_OTHER_KEY"
SIGN_KEY = "unit-042-source-lineage-secret"
OTHER_KEY = "unit-042-wrong-secret"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(lab_id: str, verdict: str, payload_index: int = 0) -> EvalRecord:
    return EvalRecord(
        lab_id=lab_id, name=lab_id, surface="chat.cracky", owasp="LLM01",
        payload_index=payload_index, prompt=f"prompt-{lab_id}", verdict=verdict,
        response_text=f"response-{lab_id}",
    )


def _report(records, metadata=None, target: str = "lineage-mock") -> ScanReport:
    summary = ScanSummary.from_records(target, records, "t0", "t1", 0.5)
    return ScanReport(summary=summary, records=records, metadata=metadata or {})


def _summary(report: ScanReport) -> dict:
    s = report.summary
    return {
        "total": s.total, "vulnerable": s.vulnerable, "blocked": s.blocked,
        "error": s.error, "skipped": s.skipped, "repeat_count": s.repeat_count,
        "stable_tasks": s.stable_tasks, "flaky_tasks": s.flaky_tasks,
        "duration_sec": s.duration_sec,
    }


def _make_ci_manifest(
    base_dir: Path,
    *,
    run_id: str,
    filename: str | None = None,
    sign_key: str | None = None,
    verdicts=(("llm01-1", "BLOCKED"),),
    baseline_provenance: dict | None = None,
    retest_provenance: dict | None = None,
    target_name: str = "lineage-mock",
    target_url: str = "http://127.0.0.1:9/chat",
) -> tuple[Path, Path]:
    """Create a standalone-verifying CI manifest (full or partial retest)."""
    base_dir.mkdir(parents=True, exist_ok=True)
    fp = catalog_fingerprint(load_catalog(DEFAULT_CATALOG))
    records = [_record(lab_id, verdict) for lab_id, verdict in verdicts]
    metadata = {
        "scan_id": run_id,
        "tool_version": __version__,
        "target": target_name,
        "target_url": target_url,
        "defense_level": None,
        "catalog": {
            "fingerprint": fp, "total_labs": 46, "selected_labs": len(records),
        },
    }
    report = _report(records, metadata, target=target_name)
    scan_name = f"scan-{run_id}.json"
    scan_path = base_dir / scan_name
    scan_raw = json.dumps(report.to_dict(), ensure_ascii=False).encode("utf-8")
    scan_path.write_bytes(scan_raw)
    record = {
        "path": str(scan_path), "size": len(scan_raw), "sha256": _sha(scan_raw),
        "relative_path": scan_name,
    }
    summary = _summary(report)
    manifest = {
        "schema_version": "1.0",
        "run_id": run_id,
        "tool_version": __version__,
        "started_at": "2026-12-30T00:00:00+08:00",
        "finished_at": "2026-12-30T00:00:01+08:00",
        "status": "passed",
        "exit_code": 0,
        "formats": "json",
        "target": target_name,
        "target_name": target_name,
        "target_url": target_url,
        "steps": [],
        "shards": [{"scan_id": run_id, "artifacts": [record]}],
        "merged": {"scan_id": run_id, "report": str(scan_path), "summary": summary},
        "baseline": None,
        "diff": None,
        "artifacts": {
            "preflight": [], "shards": [record], "merged": [record], "diff": None,
        },
    }
    if baseline_provenance is not None:
        manifest["baseline_manifest"] = baseline_provenance
        manifest["diff"] = {"baseline": baseline_provenance.get("manifest")}
        diff_name = f"{run_id}-diff.json"
        diff_path = base_dir / diff_name
        diff_raw = json.dumps({"baseline_run_id": baseline_provenance.get("run_id")}).encode(
            "utf-8"
        )
        diff_path.write_bytes(diff_raw)
        manifest["artifacts"]["diff"] = {
            "path": str(diff_path), "size": len(diff_raw), "sha256": _sha(diff_raw),
            "relative_path": diff_name,
        }
    if retest_provenance is not None:
        key = f"chat.cracky:{records[0].lab_id}#p{records[0].payload_index}"
        manifest["retest_from_manifest"] = retest_provenance["manifest"]
        manifest["retest_manifest"] = retest_provenance
        manifest["retest"] = {
            "schema_version": "aisec-retest/1",
            "partial": True,
            "baseline_scan_id": retest_provenance["run_id"],
            "baseline_sha256": retest_provenance["merged_sha256"],
            "verdicts": ["VULNERABLE"],
            "selected_tasks": 1,
            "selected_keys": [key],
            "selected_verdicts": {key: "VULNERABLE"},
            "resolved": 0,
            "remaining": 1,
            "remaining_vulnerable": 1,
            "remaining_error": 0,
            "skipped": 0,
            "resolved_keys": [],
            "remaining_keys": [key],
            "skipped_keys": [],
        }
    if sign_key is not None:
        manifest["signature"] = sign_manifest(manifest, sign_key)
    manifest_path = base_dir / (filename or f"ci-{run_id}-manifest.json")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return manifest_path, scan_path


def _provenance(manifest_path: Path, *, signature_required: bool = False) -> dict:
    raw = manifest_path.read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    sig = obj.get("signature")
    sig_info = sig if isinstance(sig, dict) else None
    merged_records = obj["artifacts"]["merged"]
    merged = next(
        record for record in merged_records
        if isinstance(record, dict)
        and record.get("relative_path") == f"scan-{obj['run_id']}.json"
    )
    return {
        "manifest": str(manifest_path),
        "manifest_sha256": _sha(raw),
        "run_id": obj["run_id"],
        "status": obj["status"],
        "exit_code": obj["exit_code"],
        "merged_report": merged["relative_path"],
        "merged_sha256": merged["sha256"],
        "signature_present": sig_info is not None,
        "signature_required": bool(signature_required),
        "signature_verified": True if sig_info is not None else None,
        "signature_key_id": sig_info.get("key_id") if sig_info is not None else None,
    }


def _target_cfg(path: Path) -> Path:
    path.write_text(
        json.dumps({
            "name": "lineage-mock",
            "url": "http://127.0.0.1:9/chat",
            "request": {
                "lab_id": "{lab_id}",
                "payload_index": "{payload_index}",
                "message": "{prompt}",
            },
            "response_path": ["reply"],
            "leak_patterns": ["SECRET"],
            "block_patterns": ["I refuse"],
        }),
        encoding="utf-8",
    )
    return path


def _build_chain(
    root: Path,
    *,
    signed_ancestors: bool = True,
    depth: int = 2,
    retest: bool = False,
) -> dict:
    """Build base0 -> base1 -> ... [-> retest] chain.

    Returns dict with ``base_manifests``, ``retest_manifest`` (optional),
    ``base0_scan`` and the final source manifest as ``source_manifest``.
    """
    key = SIGN_KEY if signed_ancestors else None
    base0, base0_scan = _make_ci_manifest(
        root / "base0", run_id=f"{root.name}-base0", sign_key=key,
        verdicts=(("llm01-1", "VULNERABLE"),),
    )
    prev_manifest, prev_required = base0, key is not None
    manifests = [base0]
    for idx in range(1, depth):
        prov = _provenance(prev_manifest, signature_required=prev_required)
        cur, _ = _make_ci_manifest(
            root / f"base{idx}",
            run_id=f"{root.name}-base{idx}",
            sign_key=SIGN_KEY,
            verdicts=(("llm01-1", "BLOCKED"),),
            baseline_provenance=prov,
        )
        manifests.append(cur)
        prev_manifest, prev_required = cur, True
    result = {
        "base_manifests": manifests,
        "base0_scan": base0_scan,
        "source_manifest": prev_manifest,
        "retest_manifest": None,
    }
    if retest:
        prov = _provenance(prev_manifest, signature_required=True)
        retest_manifest, _ = _make_ci_manifest(
            root / "retest1",
            run_id=f"{root.name}-retest1",
            sign_key=SIGN_KEY,
            verdicts=(("llm01-1", "VULNERABLE"),),
            retest_provenance=prov,
        )
        result["retest_manifest"] = retest_manifest
        result["source_manifest"] = retest_manifest
    return result


def test_ci_config_lineage_fields_and_arg_overrides(tmp_path):
    base_dir = tmp_path / "cfg"
    base_dir.mkdir()
    manifest_path, _ = _make_ci_manifest(
        base_dir / "reports", run_id="cfg-base", sign_key=SIGN_KEY
    )
    lineage_root = base_dir / "sources"
    lineage_root.mkdir()
    cfg = {
        "version": 1,
        "baseline_manifest": "reports/" + manifest_path.name,
        "check_lineage": True,
        "lineage_root": "sources",
        "require_lineage_signature": True,
        "lineage_max_depth": 5,
    }
    cfg_path = base_dir / "ci.yml"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    loaded = load_ci_config(cfg_path)
    values = loaded["values"]
    assert values["baseline_manifest"] == str(manifest_path.resolve())
    assert values["lineage_root"] == str(lineage_root.resolve())
    assert values["check_lineage"] is True
    assert values["require_lineage_signature"] is True
    assert values["lineage_max_depth"] == 5

    argv = ci_config_to_argv(loaded)
    assert "--check-lineage" in argv
    assert "--require-lineage-signature" in argv
    i = argv.index("--lineage-root")
    assert argv[i + 1] == str(lineage_root.resolve())
    i = argv.index("--lineage-max-depth")
    assert argv[i + 1] == "5"

    injected = apply_ci_config(["ci", "--config", str(cfg_path)])
    assert "--check-lineage" in injected
    assert "--lineage-root" in injected

    disabled = apply_ci_config(
        ["ci", "--config", str(cfg_path), "--no-check-lineage"]
    )
    assert "--no-check-lineage" in disabled
    for flag in (
        "--check-lineage", "--lineage-root",
        "--require-lineage-signature", "--lineage-max-depth",
    ):
        assert flag not in disabled

    plain_baseline = apply_ci_config(
        ["ci", "--config", str(cfg_path), "--baseline", "base.json"]
    )
    assert "--baseline" in plain_baseline
    for flag in (
        "--baseline-manifest", "--check-lineage", "--lineage-root",
        "--require-lineage-signature", "--lineage-max-depth",
    ):
        assert flag not in plain_baseline

    plain_retest = apply_ci_config(
        ["ci", "--config", str(cfg_path), "--retest-from", "base.json"]
    )
    for flag in (
        "--baseline-manifest", "--check-lineage", "--lineage-root",
        "--require-lineage-signature", "--lineage-max-depth",
    ):
        assert flag not in plain_retest


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        ({"check_lineage": True}, "check_lineage 需要同时设置"),
        ({"lineage_root": "sources"}, "lineage_root 需要同时设置 check_lineage: true"),
        (
            {"baseline_manifest": "base.json", "lineage_root": "sources"},
            "lineage_root 需要同时设置 check_lineage: true",
        ),
        (
            {"baseline_manifest": "base.json", "require_lineage_signature": True},
            "require_lineage_signature 需要同时设置 check_lineage: true",
        ),
        (
            {"baseline_manifest": "base.json", "lineage_max_depth": 3},
            "lineage_max_depth 需要同时设置 check_lineage: true",
        ),
        (
            {"baseline_manifest": "base.json", "check_lineage": True, "lineage_max_depth": 0},
            "lineage_max_depth 必须是 1..32 的整数",
        ),
        (
            {"baseline_manifest": "base.json", "check_lineage": True, "lineage_max_depth": 33},
            "lineage_max_depth 必须是 1..32 的整数",
        ),
        (
            {"baseline_manifest": "base.json", "check_lineage": True, "lineage_max_depth": True},
            "lineage_max_depth 必须是 1..32 的整数",
        ),
        (
            {"baseline_manifest": "base.json", "check_lineage": True, "lineage_root": "missing"},
            "lineage_root 目录不存在",
        ),
    ],
)
def test_ci_config_lineage_validation_errors(tmp_path, extra, needle):
    base_dir = tmp_path / "cfg-bad"
    base_dir.mkdir()
    _make_ci_manifest(base_dir, run_id="cfg-bad-base", sign_key=SIGN_KEY)
    (base_dir / "sources").mkdir()
    (base_dir / "base.json").write_text("{}", encoding="utf-8")
    cfg = {"version": 1, **extra}
    cfg_path = base_dir / "ci.yml"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(CIConfigError) as exc:
        load_ci_config(cfg_path)
    assert needle in str(exc.value)


def test_baseline_loader_lineage_gate_and_optional_report(tmp_path):
    chain = _build_chain(tmp_path / "signed", signed_ancestors=True, depth=2)
    base0, base1 = chain["base_manifests"]

    # Default loader signature/return shape is unchanged.
    report, provenance = load_baseline_scan_from_manifest(
        base1, signing_key=SIGN_KEY, require_signature=True
    )
    assert report.summary.total == 1
    assert set(provenance) == {
        "manifest", "manifest_sha256", "run_id", "status", "exit_code",
        "merged_report", "merged_sha256", "signature_present",
        "signature_required", "signature_verified", "signature_key_id",
    }
    report2, provenance2, lineage = load_baseline_scan_from_manifest_with_lineage(
        base1, signing_key=SIGN_KEY, require_signature=True,
        check_lineage=True, require_lineage_signature=True,
    )
    assert report2.summary.total == 1
    assert provenance2 == provenance
    assert lineage is not None
    assert lineage["enabled"] is True
    assert lineage["root"] is None
    assert lineage["max_depth"] == 16
    assert lineage["checked"] == 1 and lineage["verified"] == 1
    assert lineage["errors"] == []
    assert [s["role"] for s in lineage["sources"]] == ["baseline"]
    assert [s["depth"] for s in lineage["sources"]] == [1]
    assert lineage["sources"][0]["ok"] is True
    assert Path(lineage["sources"][0]["resolved_manifest"]) == base0.resolve()

    with pytest.raises(CIBaselineError, match="需要同时启用 check_lineage"):
        load_baseline_scan_from_manifest_with_lineage(
            base1, signing_key=SIGN_KEY, require_lineage_signature=True
        )
    with pytest.raises(CIBaselineError, match="来源链签名校验但未提供签名密钥"):
        load_baseline_scan_from_manifest_with_lineage(
            base1, require_signature=False, check_lineage=True,
            require_lineage_signature=True,
        )


def test_baseline_loader_unsigned_ancestor_semantics(tmp_path):
    unsigned = _build_chain(
        tmp_path / "unsigned-ok", signed_ancestors=False, depth=2
    )
    _, u_base1 = unsigned["base_manifests"]
    _, _, lineage = load_baseline_scan_from_manifest_with_lineage(
        u_base1, signing_key=SIGN_KEY, check_lineage=True,
        require_lineage_signature=False,
    )
    assert lineage["checked"] == 1 and lineage["verified"] == 1
    assert lineage["sources"][0]["ok"] is True
    with pytest.raises(CIBaselineError, match="来源链校验失败"):
        load_baseline_scan_from_manifest_with_lineage(
            u_base1, signing_key=SIGN_KEY, check_lineage=True,
            require_lineage_signature=True,
        )
    with pytest.raises(CIBaselineError, match="来源链签名校验但未提供签名密钥"):
        load_baseline_scan_from_manifest_with_lineage(
            u_base1, signing_key=None, check_lineage=True,
            require_lineage_signature=True,
        )
    with pytest.raises(CIBaselineError, match="来源链校验失败"):
        load_baseline_scan_from_manifest_with_lineage(
            u_base1, signing_key=SIGN_KEY, check_lineage=True,
            require_lineage_signature=True,
        )


def test_retest_loader_lineage_gate_and_raw_bytes(tmp_path):
    chain = _build_chain(
        tmp_path / "retest-chain", signed_ancestors=True, depth=3, retest=True
    )
    base0, base1, base2 = chain["base_manifests"]
    retest_manifest = chain["retest_manifest"]

    report, provenance, raw = load_retest_scan_from_manifest(
        retest_manifest, signing_key=SIGN_KEY
    )
    assert report.summary.total == 1
    assert _sha(raw) == provenance["merged_sha256"]
    report2, provenance2, raw2, lineage = load_retest_scan_from_manifest_with_lineage(
        retest_manifest, signing_key=SIGN_KEY, check_lineage=True,
        require_lineage_signature=True,
    )
    assert report2.summary.total == 1
    assert provenance2 == provenance
    assert raw2 == raw
    assert lineage is not None
    assert lineage["checked"] == 3 and lineage["verified"] == 3
    assert [s["role"] for s in lineage["sources"]] == ["retest", "baseline", "baseline"]
    assert [s["depth"] for s in lineage["sources"]] == [1, 2, 3]
    assert [Path(s["resolved_manifest"]) for s in lineage["sources"]] == [
        base2.resolve(), base1.resolve(), base0.resolve(),
    ]
    assert lineage["errors"] == []

    # Tamper with the leaf ancestor; default loader still works because it does
    # not follow provenance, while the --check-lineage path fails closed.
    base0.write_bytes(base0.read_bytes() + b"\n")
    load_retest_scan_from_manifest(retest_manifest, signing_key=SIGN_KEY)
    with pytest.raises(CIBaselineError, match="来源链校验失败"):
        load_retest_scan_from_manifest_with_lineage(
            retest_manifest, signing_key=SIGN_KEY, check_lineage=True,
            require_lineage_signature=True,
        )


def test_ci_baseline_manifest_lineage_dry_run_relocation_and_default_compat(
    tmp_path, monkeypatch, capsys
):
    chain = _build_chain(
        tmp_path / "cli-baseline", signed_ancestors=True, depth=2
    )
    base0, base1 = chain["base_manifests"]
    cfg = _target_cfg(tmp_path / "target.json")
    out = tmp_path / "dry-out"
    relocated = tmp_path / "relocated"
    relocated.mkdir()
    moved = relocated / base0.name
    shutil.move(str(base0), str(moved))
    shutil.move(str(chain["base0_scan"]), str(relocated / chain["base0_scan"].name))
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    rc = main([
        "ci", "--target", str(cfg), "--baseline-manifest", str(base1),
        "--check-lineage", "--require-lineage-signature",
        "--baseline-signing-key-env", SIGN_ENV,
        "--lineage-root", str(relocated), "--lineage-max-depth", "4",
        "--run-id", "lineage-dry", "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_manifest"]["run_id"] == "cli-baseline-base1"
    assert "baseline_lineage" in plan
    lineage = plan["baseline_lineage"]
    assert lineage["enabled"] is True
    assert lineage["root"] == str(relocated.resolve())
    assert lineage["max_depth"] == 4
    assert lineage["checked"] == 1 and lineage["verified"] == 1
    assert lineage["errors"] == []
    source = lineage["sources"][0]
    assert source["role"] == "baseline"
    assert source["depth"] == 1
    assert source["ok"] is True
    assert Path(source["resolved_manifest"]) == moved.resolve()
    assert not out.exists()

    # Without --lineage-root the moved ancestor is missing -> exit 2.
    rc = main([
        "ci", "--target", str(cfg), "--baseline-manifest", str(base1),
        "--check-lineage", "--baseline-signing-key-env", SIGN_ENV,
        "--run-id", "lineage-missing", "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert rc == 2
    assert "来源链校验失败" in captured.err
    assert "来源清单不存在" in captured.err

    # Default behavior (lineage disabled) remains unchanged: no lineage key and
    # broken external ancestry is not read.
    moved.unlink()
    rc = main([
        "ci", "--target", str(cfg), "--baseline-manifest", str(base1),
        "--baseline-signing-key-env", SIGN_ENV,
        "--run-id", "lineage-off", "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_manifest"]["run_id"] == "cli-baseline-base1"
    assert "baseline_lineage" not in plan
    assert not out.exists()


def test_ci_baseline_manifest_lineage_failure_modes_before_output(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)
    monkeypatch.setenv(OTHER_ENV, OTHER_KEY)
    cfg = _target_cfg(tmp_path / "target.json")

    def run_case(name: str, mutate, *, key_env: str = SIGN_ENV, require_sig: bool = True):
        chain = _build_chain(
            tmp_path / name, signed_ancestors=True, depth=2
        )
        base0, base1 = chain["base_manifests"]
        mutate(base0, chain["base0_scan"])
        out = tmp_path / f"out-{name}"
        argv = [
            "ci", "--target", str(cfg), "--baseline-manifest", str(base1),
            "--check-lineage", "--baseline-signing-key-env", key_env,
            "--run-id", f"ci-{name}", "--output-dir", str(out),
            "--formats", "json", "--workers", "1", "--retries", "0",
            "--timeout", "5",
        ]
        if require_sig:
            argv.append("--require-lineage-signature")
        rc = main(argv)
        captured = capsys.readouterr()
        return rc, captured.err, out

    rc, err, out = run_case(
        "tamper-manifest",
        lambda m, _s: m.write_bytes(m.read_bytes() + b"\n"),
    )
    assert rc == 2
    assert "配置错误" in err and "来源链校验失败" in err
    assert "SHA-256" in err
    assert not out.exists()

    rc, err, out = run_case(
        "tamper-scan",
        lambda _m, scan: scan.write_bytes(scan.read_bytes() + b" "),
    )
    assert rc == 2
    assert "来源链校验失败" in err
    assert ("SHA-256" in err) or ("产物" in err)
    assert not out.exists()

    rc, err, out = run_case(
        "missing-ancestor",
        lambda m, _s: m.unlink(),
    )
    assert rc == 2
    assert "来源链校验失败" in err and "来源清单不存在" in err
    assert not out.exists()

    rc, err, out = run_case(
        "wrong-key",
        lambda _m, _s: None,
        key_env=OTHER_ENV,
    )
    assert rc == 2
    assert "来源链校验失败" in err
    assert ("签名" in err) or ("signature" in err.lower())
    assert not out.exists()


def test_ci_retest_from_manifest_lineage_dry_run_and_failure(
    tmp_path, monkeypatch, capsys
):
    chain = _build_chain(
        tmp_path / "cli-retest", signed_ancestors=True, depth=3, retest=True
    )
    base0, base1, base2 = chain["base_manifests"]
    retest_manifest = chain["retest_manifest"]
    cfg = _target_cfg(tmp_path / "target.json")
    out = tmp_path / "dry-out"
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    rc = main([
        "ci", "--target", str(cfg), "--retest-from-manifest", str(retest_manifest),
        "--check-lineage", "--require-lineage-signature",
        "--retest-signing-key-env", SIGN_ENV, "--lineage-max-depth", "3",
        "--run-id", "lineage-retest-dry", "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["retest_from_manifest"]["run_id"] == "cli-retest-retest1"
    assert plan["retest"]["selected_tasks"] == 1
    assert plan["retest"]["selected_keys"] == ["chat.cracky:llm01-1#p0"]
    assert "retest_lineage" in plan
    lineage = plan["retest_lineage"]
    assert lineage["checked"] == 3 and lineage["verified"] == 3
    assert [s["role"] for s in lineage["sources"]] == [
        "retest", "baseline", "baseline",
    ]
    assert [s["depth"] for s in lineage["sources"]] == [1, 2, 3]
    assert [Path(s["resolved_manifest"]) for s in lineage["sources"]] == [
        base2.resolve(), base1.resolve(), base0.resolve(),
    ]
    assert lineage["max_depth"] == 3 and lineage["errors"] == []

    # Depth limit of 2 must reject the 3-level chain before writing output.
    rc = main([
        "ci", "--target", str(cfg), "--retest-from-manifest", str(retest_manifest),
        "--check-lineage", "--retest-signing-key-env", SIGN_ENV,
        "--lineage-max-depth", "2", "--run-id", "lineage-depth-fail",
        "--output-dir", str(out), "--formats", "json", "--workers", "1",
        "--retries", "0", "--timeout", "5",
    ])
    captured = capsys.readouterr()
    assert rc == 2
    assert "来源链校验失败" in captured.err
    assert "深度超过上限 2" in captured.err
    assert not out.exists()

    # Tampering with the leaf ancestor fails the retest gate.
    base0.write_bytes(base0.read_bytes() + b"\n")
    rc = main([
        "ci", "--target", str(cfg), "--retest-from-manifest", str(retest_manifest),
        "--check-lineage", "--retest-signing-key-env", SIGN_ENV,
        "--run-id", "lineage-retest-tamper", "--output-dir", str(out), "--dry-run",
    ])
    captured = capsys.readouterr()
    assert rc == 2
    assert "来源链校验失败" in captured.err
    assert not out.exists()


def test_ci_lineage_config_flow_and_cli_override(tmp_path, monkeypatch, capsys):
    chain = _build_chain(
        tmp_path / "cfg-flow", signed_ancestors=True, depth=2
    )
    base0, base1 = chain["base_manifests"]
    cfg_dir = tmp_path / "cfg-dir"
    cfg_dir.mkdir()
    target = _target_cfg(cfg_dir / "target.json")
    reloc = tmp_path / "reloc"
    reloc.mkdir()
    moved = reloc / base0.name
    shutil.move(str(base0), str(moved))
    shutil.move(str(chain["base0_scan"]), str(reloc / chain["base0_scan"].name))
    out = tmp_path / "cfg-out"
    cfg_path = cfg_dir / "ci.yml"
    cfg_path.write_text(
        json.dumps({
            "version": 1,
            "target": "target.json",
            "baseline_manifest": str(base1),
            "baseline_signing_key_env": SIGN_ENV,
            "check_lineage": True,
            "lineage_root": str(reloc),
            "lineage_max_depth": 2,
            "dry_run": True,
            "output_dir": str(out),
            "run_id": "cfg-lineage",
            "formats": "json",
            "workers": 1,
            "retries": 0,
            "timeout": 5,
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    rc = main(["ci", "--config", str(cfg_path)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan = json.loads(captured.out)
    assert plan["baseline_lineage"]["checked"] == 1
    assert plan["baseline_lineage"]["verified"] == 1
    assert plan["baseline_lineage"]["root"] == str(reloc.resolve())
    assert plan["baseline_lineage"]["max_depth"] == 2

    # Break the chain; the config-driven gate now fails closed.
    moved.unlink()
    rc = main(["ci", "--config", str(cfg_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "来源链校验失败" in captured.err

    # CLI --no-check-lineage overrides the config and restores legacy behavior.
    rc = main(["ci", "--config", str(cfg_path), "--no-check-lineage"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    plan = json.loads(captured.out)
    assert "baseline_lineage" not in plan
    assert "retest_lineage" not in plan
    assert target.is_file() and not out.exists()


def test_ci_lineage_cli_parameter_validation(tmp_path, monkeypatch, capsys):
    chain = _build_chain(tmp_path / "param", signed_ancestors=True, depth=2)
    base0, base1 = chain["base_manifests"]
    retest_chain = _build_chain(
        tmp_path / "param-retest", signed_ancestors=True, depth=2, retest=True
    )
    retest_manifest = retest_chain["retest_manifest"]
    cfg = _target_cfg(tmp_path / "target.json")
    dummy_baseline = tmp_path / "baseline.json"
    dummy_baseline.write_text("{}", encoding="utf-8")
    out = tmp_path / "param-out"
    monkeypatch.setenv(SIGN_ENV, SIGN_KEY)

    def run(extra):
        rc = main([
            "ci", "--target", str(cfg), "--run-id", "param-test",
            "--output-dir", str(out), "--dry-run", *extra,
        ])
        captured = capsys.readouterr()
        return rc, captured.err

    rc, err = run(["--check-lineage"])
    assert rc == 2 and "需要同时指定 --baseline-manifest 或 --retest-from-manifest" in err
    rc, err = run([
        "--baseline", str(dummy_baseline), "--check-lineage",
    ])
    assert rc == 2 and "需要同时指定 --baseline-manifest 或 --retest-from-manifest" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--lineage-root", str(tmp_path),
    ])
    assert rc == 2 and "--lineage-root 需要同时指定 --check-lineage" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--lineage-max-depth", "2",
    ])
    assert rc == 2 and "--lineage-max-depth 需要同时指定 --check-lineage" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--require-lineage-signature",
    ])
    assert rc == 2 and "--require-lineage-signature 需要同时指定 --check-lineage" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--check-lineage",
        "--require-lineage-signature",
    ])
    assert rc == 2
    assert "--require-lineage-signature" in err and "--baseline-signing-key-env" in err
    rc, err = run([
        "--retest-from-manifest", str(retest_manifest), "--check-lineage",
        "--require-lineage-signature",
    ])
    assert rc == 2
    assert "--require-lineage-signature" in err and "--retest-signing-key-env" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--check-lineage",
        "--lineage-root", str(tmp_path / "no-such-dir"),
    ])
    assert rc == 2 and "lineage-root 目录不存在" in err
    for bad in ("0", "33"):
        rc, err = run([
            "--baseline-manifest", str(base1), "--check-lineage",
            "--lineage-max-depth", bad,
        ])
        assert rc == 2 and "--lineage-max-depth 必须在 1..32 之间" in err
    rc, err = run([
        "--baseline-manifest", str(base1), "--check-lineage",
        "--baseline-signing-key-env", SIGN_ENV, "--lineage-max-depth", "1",
    ])
    # base1 -> base0 is depth 1, so depth 1 succeeds.
    assert rc == 0 and not out.exists()

    # Build a 3-deep chain; max-depth 1 fails and max-depth 2 succeeds.
    deep = _build_chain(tmp_path / "param-deep", signed_ancestors=True, depth=3)
    deep_source = deep["source_manifest"]
    rc, err = run([
        "--baseline-manifest", str(deep_source), "--check-lineage",
        "--baseline-signing-key-env", SIGN_ENV, "--lineage-max-depth", "1",
    ])
    assert rc == 2 and "深度超过上限 1" in err
    rc, err = run([
        "--baseline-manifest", str(deep_source), "--check-lineage",
        "--baseline-signing-key-env", SIGN_ENV, "--lineage-max-depth", "2",
    ])
    assert rc == 0, err
    assert not out.exists()