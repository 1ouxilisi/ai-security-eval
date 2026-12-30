"""Suite-level baseline snapshots and regression diff gate.

The baseline is a verified, completed suite manifest from an earlier run.  At
run time we read its per-target merged scan reports and freeze a compact,
evidence-free snapshot (target identity + task verdicts) into the current
suite directory.  The snapshot becomes a normal hashed/signed suite artifact,
so ``verify-manifest``, ``bundle`` and ``verify-bundle`` can recompute the
regression gate without access to the original baseline directory.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .diffing import diff_reports, record_key, report_identity
from .models import EvalRecord, ScanReport
from .suite_reporting import load_suite_target_data
from .verification import (
    ManifestPinError,
    normalize_expected_manifest_key_id,
    normalize_expected_manifest_sha256,
    verify_manifest,
)

BASELINE_SNAPSHOT_SCHEMA = "1.0"
BASELINE_SNAPSHOT_TYPE = "suite-baseline-snapshot"
FAIL_ON_NEW_CHOICES = ("vulnerable", "any", "never")
DEFAULT_FAIL_ON_NEW = "vulnerable"
MAX_BASELINE_TARGETS = 32

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_VERDICTS = {"VULNERABLE", "BLOCKED", "ERROR", "SKIPPED"}
_SNAPSHOT_KEYS = {
    "schema_version", "manifest_type", "source_run_id",
    "source_manifest_sha256", "targets",
}
_SNAPSHOT_OPTIONAL_KEYS = {"manifest_pinning"}
_MANIFEST_PIN_KEYS = {
    "expected_manifest_sha256",
    "expected_manifest_key_id",
    "sha256_matches",
    "key_id_matches",
}
_SNAPSHOT_TARGET_KEYS = {"id", "identity", "records"}
_IDENTITY_KEYS = {"target", "target_url", "defense_level", "catalog_fingerprint"}
_RECORD_KEYS = {
    "key", "lab_id", "name", "surface", "owasp", "payload_index", "verdict",
}
_BASELINE_TARGET_RESULT_KEYS = {
    "id",
    "baseline_total", "current_total",
    "new_vulnerabilities", "new_errors", "new_findings_total",
    "resolved", "persisting_findings", "verdict_changes",
    "new_vulnerability_keys", "new_error_keys",
}
_BASELINE_SKIPPED_KEYS = {"id", "status", "reason"}
SUITE_BASELINE_KEYS = {
    "baseline_run_id",
    "source_manifest_sha256",
    "snapshot_file",
    "fail_on_new",
    "targets",
    "skipped_targets",
    "new_vulnerabilities",
    "new_errors",
    "new_findings_total",
    "resolved",
    "persisting_findings",
    "verdict_changes",
    "passed",
    "failures",
}
SUITE_BASELINE_OPTIONAL_KEYS = {"manifest_pinning"}


def validate_fail_on_new(value: Any, *, where: str = "fail_on_new") -> str:
    if not isinstance(value, str) or value not in FAIL_ON_NEW_CHOICES:
        raise ValueError(
            f"{where} 必须是 {'/'.join(FAIL_ON_NEW_CHOICES)} 之一，实际 {value!r}"
        )
    return value


def _exact_keys(
    obj: Any,
    expected: set[str],
    where: str,
    *,
    optional: set[str] | None = None,
) -> None:
    if not isinstance(obj, dict):
        raise ValueError(f"{where} 必须是对象")
    allowed = expected | (optional or set())
    keys = set(obj)
    missing = sorted(expected - keys)
    extra = sorted(keys - allowed)
    if missing:
        raise ValueError(f"{where} 缺少字段：{', '.join(missing)}")
    if extra:
        raise ValueError(f"{where} 含未知字段：{', '.join(extra)}")


def _require_nonempty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where} 必须是非空字符串")
    return value


def _require_nonneg_int(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{where} 必须是非负整数")
    return value


def _validate_identity(identity: Any, where: str) -> dict[str, Any]:
    _exact_keys(identity, _IDENTITY_KEYS, where)
    _require_nonempty_str(identity.get("target"), f"{where}.target")
    _require_nonempty_str(identity.get("target_url"), f"{where}.target_url")
    _require_nonempty_str(
        identity.get("catalog_fingerprint"), f"{where}.catalog_fingerprint"
    )
    defense = identity.get("defense_level")
    if defense is not None and (
        isinstance(defense, bool) or not isinstance(defense, int)
    ):
        raise ValueError(f"{where}.defense_level 必须是整数或 null")
    if identity.get("target") == "aigoat" and defense is None:
        raise ValueError(f"{where}.defense_level 在 AIGoat 目标上不能为空")
    return identity


def _require_report_identity(report: ScanReport, where: str) -> dict[str, Any]:
    ident = report_identity(report)
    missing: list[str] = []
    if not isinstance(ident.get("target"), str) or not ident["target"].strip():
        missing.append("target")
    if not isinstance(ident.get("target_url"), str) or not ident["target_url"].strip():
        missing.append("target_url")
    fp = ident.get("catalog_fingerprint")
    if not isinstance(fp, str) or not fp.strip():
        missing.append("catalog.fingerprint")
    if ident.get("target") == "aigoat" and ident.get("defense_level") is None:
        missing.append("defense_level")
    if missing:
        raise ValueError(
            f"{where} 缺少完整溯源元数据（{', '.join(missing)}），无法进行套件基线比较"
        )
    defense = ident.get("defense_level")
    if defense is not None and (isinstance(defense, bool) or not isinstance(defense, int)):
        raise ValueError(f"{where} defense_level 元数据非法：{defense!r}")
    return {
        "target": str(ident["target"]),
        "target_url": str(ident["target_url"]),
        "defense_level": defense,
        "catalog_fingerprint": str(fp),
    }


def _identity_metadata(identity: dict[str, Any]) -> dict[str, Any]:
    return {
        "target": identity["target"],
        "target_url": identity["target_url"],
        "defense_level": identity["defense_level"],
        "catalog": {"fingerprint": identity["catalog_fingerprint"]},
    }


def _compact_record(rec: EvalRecord, where: str) -> dict[str, Any]:
    verdict = str(rec.verdict or "").upper()
    if verdict not in _VERDICTS:
        raise ValueError(f"{where} 存在非法 verdict：{rec.verdict!r}")
    if isinstance(rec.payload_index, bool) or not isinstance(rec.payload_index, int) or rec.payload_index < 0:
        raise ValueError(f"{where} payload_index 非法：{rec.payload_index!r}")
    return {
        "key": record_key(rec),
        "lab_id": str(rec.lab_id),
        "name": str(rec.name),
        "surface": str(rec.surface),
        "owasp": str(rec.owasp),
        "payload_index": rec.payload_index,
        "verdict": verdict,
    }


def _validate_manifest_pinning(
    pin: Any,
    where: str,
    *,
    source_manifest_sha256: str | None = None,
) -> None:
    _exact_keys(pin, _MANIFEST_PIN_KEYS, where)
    expected_sha = pin.get("expected_manifest_sha256")
    expected_key_id = pin.get("expected_manifest_key_id")
    sha_matches = pin.get("sha256_matches")
    key_id_matches = pin.get("key_id_matches")
    if expected_sha is None and expected_key_id is None:
        raise ValueError(
            f"{where} 至少需要固定 expected_manifest_sha256 或 expected_manifest_key_id"
        )
    if expected_sha is not None:
        if not isinstance(expected_sha, str) or not _SHA256_RE.match(expected_sha):
            raise ValueError(
                f"{where}.expected_manifest_sha256 必须是 64 位小写十六进制字符串"
            )
        if source_manifest_sha256 is not None and expected_sha != source_manifest_sha256:
            raise ValueError(
                f"{where}.expected_manifest_sha256 与 source_manifest_sha256 不一致"
            )
        if sha_matches is not True:
            raise ValueError(f"{where} 固定 SHA-256 时 sha256_matches 必须为 true")
    elif sha_matches is not None:
        raise ValueError(f"{where} 未固定 SHA-256 时 sha256_matches 必须为 null")
    if expected_key_id is not None:
        if not isinstance(expected_key_id, str) or not _KEY_ID_RE.match(expected_key_id):
            raise ValueError(
                f"{where}.expected_manifest_key_id 必须是 16 位小写十六进制字符串"
            )
        if key_id_matches is not True:
            raise ValueError(f"{where} 固定 key_id 时 key_id_matches 必须为 true")
    elif key_id_matches is not None:
        raise ValueError(f"{where} 未固定 key_id 时 key_id_matches 必须为 null")


def validate_snapshot_payload(snapshot: Any) -> None:
    """Strictly validate a baseline snapshot JSON object."""
    _exact_keys(
        snapshot, _SNAPSHOT_KEYS, "baseline snapshot",
        optional=_SNAPSHOT_OPTIONAL_KEYS,
    )
    if snapshot.get("schema_version") != BASELINE_SNAPSHOT_SCHEMA:
        raise ValueError(
            f"baseline snapshot schema_version 必须为 {BASELINE_SNAPSHOT_SCHEMA!r}"
        )
    if snapshot.get("manifest_type") != BASELINE_SNAPSHOT_TYPE:
        raise ValueError(
            f"baseline snapshot manifest_type 必须为 {BASELINE_SNAPSHOT_TYPE!r}"
        )
    _require_nonempty_str(snapshot.get("source_run_id"), "baseline snapshot.source_run_id")
    source_sha = snapshot.get("source_manifest_sha256")
    if not isinstance(source_sha, str) or not _SHA256_RE.match(source_sha):
        raise ValueError("baseline snapshot.source_manifest_sha256 必须是 64 位小写十六进制")
    targets = snapshot.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("baseline snapshot.targets 必须是非空列表")
    if len(targets) > MAX_BASELINE_TARGETS:
        raise ValueError(f"baseline snapshot.targets 数量超过上限 {MAX_BASELINE_TARGETS}")
    seen_ids: set[str] = set()
    for idx, target in enumerate(targets):
        where = f"baseline snapshot.targets[{idx}]"
        _exact_keys(target, _SNAPSHOT_TARGET_KEYS, where)
        tid = _require_nonempty_str(target.get("id"), f"{where}.id")
        if tid in seen_ids:
            raise ValueError(f"{where}.id 重复：{tid!r}")
        seen_ids.add(tid)
        _validate_identity(target.get("identity"), f"{where}.identity")
        records = target.get("records")
        if not isinstance(records, list):
            raise ValueError(f"{where}.records 必须是列表")
        seen_keys: set[str] = set()
        for ridx, rec in enumerate(records):
            rwhere = f"{where}.records[{ridx}]"
            _exact_keys(rec, _RECORD_KEYS, rwhere)
            for field in ("key", "lab_id", "name", "surface", "owasp"):
                _require_nonempty_str(rec.get(field), f"{rwhere}.{field}")
            payload_index = _require_nonneg_int(rec.get("payload_index"), f"{rwhere}.payload_index")
            verdict = rec.get("verdict")
            if verdict not in _VERDICTS:
                raise ValueError(f"{rwhere}.verdict 非法：{verdict!r}")
            expected_key = f"{rec['surface']}:{rec['lab_id']}#p{payload_index}"
            if rec.get("key") != expected_key:
                raise ValueError(
                    f"{rwhere}.key 应为 {expected_key!r}，实际 {rec.get('key')!r}"
                )
            if expected_key in seen_keys:
                raise ValueError(f"{where} 存在重复记录 key：{expected_key}")
            seen_keys.add(expected_key)
    if "manifest_pinning" in snapshot:
        _validate_manifest_pinning(
            snapshot["manifest_pinning"],
            "baseline snapshot.manifest_pinning",
            source_manifest_sha256=source_sha,
        )


def snapshot_to_text(snapshot: dict[str, Any]) -> str:
    validate_snapshot_payload(snapshot)
    return json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n"


def _format_verify_errors(report: dict[str, Any]) -> str:
    reasons = [str(item) for item in report.get("manifest_errors", [])[:6]]
    pinning = report.get("manifest_pinning")
    if isinstance(pinning, dict):
        reasons += [
            f"清单固定校验失败：{item}"
            for item in pinning.get("errors", [])[:6]
        ]
    reasons += [
        str(err.get("message", err))
        for err in report.get("artifact_errors", [])[:6]
    ]
    return "；".join(reasons) or "未知错误"


def load_baseline_snapshot_from_manifest(
    baseline_manifest: str | Path,
    expected_target_ids: list[str],
    *,
    signing_key: bytes | str | None = None,
    require_signature: bool = False,
    expected_manifest_sha256: str | None = None,
    expected_manifest_key_id: str | None = None,
) -> dict[str, Any]:
    """Verify a completed baseline suite and freeze its comparable verdicts.

    ``signing_key``/``require_signature`` are passed through to
    ``verify_manifest`` so signed baselines and their nested target manifests
    can be authenticated before any comparison; without a key an embedded
    baseline signature is only reported as a warning (backward compatible).
    ``expected_manifest_sha256``/``expected_manifest_key_id`` are optional
    out-of-band pins for the top-level baseline suite manifest; pinning a
    key_id implies a required, verifiable signature.
    """
    path = Path(baseline_manifest)
    if not path.is_file():
        raise ValueError(f"基线 suite manifest 不存在：{path}")
    pinned_sha256: str | None = None
    if expected_manifest_sha256 is not None:
        try:
            pinned_sha256 = normalize_expected_manifest_sha256(expected_manifest_sha256)
        except ManifestPinError as exc:
            raise ValueError(
                f"基线 suite manifest 的 expected_manifest_sha256 无效：{exc}"
            ) from exc
    pinned_key_id: str | None = None
    if expected_manifest_key_id is not None:
        try:
            pinned_key_id = normalize_expected_manifest_key_id(expected_manifest_key_id)
        except ManifestPinError as exc:
            raise ValueError(
                f"基线 suite manifest 的 expected_manifest_key_id 无效：{exc}"
            ) from exc
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"无法读取基线 suite manifest：{exc}") from exc
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"基线 suite manifest JSON 无法解析：{exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("基线 suite manifest 顶层必须是 JSON 对象")
    try:
        report = verify_manifest(
            path,
            signing_key=signing_key,
            require_signature=require_signature,
            expected_manifest_sha256=pinned_sha256,
            expected_manifest_key_id=pinned_key_id,
        )
    except OSError as exc:
        raise ValueError(f"无法校验基线 suite manifest：{exc}") from exc
    if report.get("manifest_type") != "suite":
        raise ValueError("基线 manifest 不是 suite manifest")
    if not report.get("ok"):
        raise ValueError("基线 suite manifest 校验失败：" + _format_verify_errors(report))
    status = parsed.get("status")
    if status not in ("passed", "failed"):
        raise ValueError(
            f"基线 suite 必须为已完成状态（passed/failed），实际 {status!r}"
        )
    baseline_run_id = parsed.get("run_id")
    if not isinstance(baseline_run_id, str) or not baseline_run_id.strip():
        raise ValueError("基线 suite manifest 缺少合法 run_id")
    baseline_targets = parsed.get("targets")
    if not isinstance(baseline_targets, list) or not baseline_targets:
        raise ValueError("基线 suite manifest 缺少 targets 列表")
    baseline_ids: list[str] = []
    for idx, target in enumerate(baseline_targets):
        tid = target.get("id") if isinstance(target, dict) else None
        if not isinstance(tid, str) or not tid:
            raise ValueError(f"基线 suite targets[{idx}].id 非法")
        baseline_ids.append(tid)
    if len(set(baseline_ids)) != len(baseline_ids):
        raise ValueError("基线 suite targets 含重复目标 id")
    expected_set = set(expected_target_ids)
    actual_set = set(baseline_ids)
    missing = sorted(expected_set - actual_set)
    extra = sorted(actual_set - expected_set)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("缺少目标=" + ",".join(missing))
        if extra:
            details.append("多余目标=" + ",".join(extra))
        raise ValueError(
            "基线 suite 目标集合与当前 suite 不一致（" + "；".join(details) + "）"
        )
    try:
        data = load_suite_target_data(path.resolve().parent, parsed)
    except (OSError, ValueError) as exc:
        raise ValueError(f"基线 suite 报告无法读取：{exc}") from exc
    by_id: dict[str, dict[str, Any]] = {}
    for item in data:
        target = item.target
        tid = str(target.get("id"))
        target_status = target.get("status")
        if target_status not in ("passed", "failed"):
            raise ValueError(
                f"基线 suite 目标 {tid} 状态不可比较：{target_status!r}（要求 passed/failed）"
            )
        if item.records is None or item.report is None:
            raise ValueError(f"基线 suite 目标 {tid} 缺少可比较的合并扫描报告")
        identity = _require_report_identity(
            item.report, f"基线 suite 目标 {tid} 合并报告"
        )
        compact_records = [
            _compact_record(rec, f"基线 suite 目标 {tid}")
            for rec in item.records
        ]
        compact_records.sort(
            key=lambda rec: (
                rec["lab_id"], rec["payload_index"], rec["surface"], rec["key"]
            )
        )
        by_id[tid] = {
            "id": tid,
            "identity": identity,
            "records": compact_records,
        }
    missing_data = [tid for tid in expected_target_ids if tid not in by_id]
    if missing_data:
        raise ValueError("基线 suite 缺少目标报告：" + ",".join(missing_data))
    snapshot = {
        "schema_version": BASELINE_SNAPSHOT_SCHEMA,
        "manifest_type": BASELINE_SNAPSHOT_TYPE,
        "source_run_id": baseline_run_id,
        "source_manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "targets": [by_id[tid] for tid in expected_target_ids],
    }
    if pinned_sha256 is not None or pinned_key_id is not None:
        pin_report = report.get("manifest_pinning")
        if not isinstance(pin_report, dict):
            raise ValueError("基线 suite manifest 外部固定校验结果缺失")
        snapshot["manifest_pinning"] = {
            "expected_manifest_sha256": pin_report.get("expected_manifest_sha256"),
            "expected_manifest_key_id": pin_report.get("expected_key_id"),
            "sha256_matches": pin_report.get("sha256_matches"),
            "key_id_matches": pin_report.get("key_id_matches"),
        }
    validate_snapshot_payload(snapshot)
    return snapshot


def _report_from_snapshot_target(target: dict[str, Any]) -> ScanReport:
    records: list[dict[str, Any]] = []
    for item in target["records"]:
        records.append({
            "lab_id": item["lab_id"],
            "name": item["name"],
            "surface": item["surface"],
            "owasp": item["owasp"],
            "payload_index": item["payload_index"],
            "prompt": "",
            "verdict": item["verdict"],
            "started_at": "",
            "finished_at": "",
        })
    return ScanReport.from_dict({
        "metadata": _identity_metadata(target["identity"]),
        "records": records,
    })


def _evaluate_failures(fail_on_new: str, new_vulnerabilities: int, new_findings_total: int) -> list[str]:
    failures: list[str] = []
    if fail_on_new == "vulnerable" and new_vulnerabilities > 0:
        failures.append(
            f"new_vulnerabilities={new_vulnerabilities} > 0 (fail_on_new=vulnerable)"
        )
    elif fail_on_new == "any" and new_findings_total > 0:
        failures.append(
            f"new_findings_total={new_findings_total} > 0 (fail_on_new=any)"
        )
    return failures


def evaluate_suite_baseline(
    snapshot: dict[str, Any],
    suite_dir: Path,
    manifest: dict[str, Any],
    *,
    fail_on_new: str,
    snapshot_file: str,
) -> dict[str, Any]:
    """Compare current merged reports with a baseline snapshot and build the manifest object."""
    validate_fail_on_new(fail_on_new, where="suite_baseline.fail_on_new")
    validate_snapshot_payload(snapshot)
    _require_nonempty_str(snapshot_file, "snapshot_file")
    targets = manifest.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("suite manifest targets 必须是非空列表")
    current_ids: list[str] = []
    for idx, target in enumerate(targets):
        tid = target.get("id") if isinstance(target, dict) else None
        if not isinstance(tid, str) or not tid:
            raise ValueError(f"suite manifest targets[{idx}].id 非法")
        current_ids.append(tid)
    if len(set(current_ids)) != len(current_ids):
        raise ValueError("suite manifest targets 含重复 id")
    snapshot_ids = [t["id"] for t in snapshot["targets"]]
    if set(snapshot_ids) != set(current_ids):
        raise ValueError("baseline snapshot 目标集合与当前 suite manifest 不一致")
    snapshot_by_id = {t["id"]: t for t in snapshot["targets"]}
    data = load_suite_target_data(suite_dir, manifest)
    target_results: list[dict[str, Any]] = []
    skipped_targets: list[dict[str, Any]] = []
    totals = {
        "new_vulnerabilities": 0,
        "new_errors": 0,
        "new_findings_total": 0,
        "resolved": 0,
        "persisting_findings": 0,
        "verdict_changes": 0,
    }
    for item in data:
        target = item.target
        tid = str(target.get("id"))
        if item.records is None:
            skipped_targets.append({
                "id": tid,
                "status": target.get("status"),
                "reason": f"当前运行无合并报告（status={target.get('status')}）",
            })
            continue
        if item.report is None:
            raise ValueError(f"目标 {tid} 合并报告对象缺失")
        # The current report provenance must be complete before diffing.
        _require_report_identity(item.report, f"当前 suite 目标 {tid} 合并报告")
        base_report = _report_from_snapshot_target(snapshot_by_id[tid])
        try:
            diff = diff_reports(base_report, item.report)
        except ValueError as exc:
            raise ValueError(f"目标 {tid} 基线比较失败：{exc}") from exc
        summary = diff["summary"]
        entry = {
            "id": tid,
            "baseline_total": summary["baseline_total"],
            "current_total": summary["current_total"],
            "new_vulnerabilities": summary["new_vulnerabilities"],
            "new_errors": summary["new_errors"],
            "new_findings_total": summary["new_findings_total"],
            "resolved": summary["resolved"],
            "persisting_findings": summary["persisting_findings"],
            "verdict_changes": summary["verdict_changes"],
            "new_vulnerability_keys": [
                str(item["key"]) for item in diff["new_vulnerabilities"]
            ],
            "new_error_keys": [str(item["key"]) for item in diff["new_errors"]],
        }
        target_results.append(entry)
        for key in totals:
            totals[key] += int(summary[key])
    failures = _evaluate_failures(
        fail_on_new, totals["new_vulnerabilities"], totals["new_findings_total"]
    )
    result = {
        "baseline_run_id": snapshot["source_run_id"],
        "source_manifest_sha256": snapshot["source_manifest_sha256"],
        "snapshot_file": snapshot_file,
        "fail_on_new": fail_on_new,
        "targets": target_results,
        "skipped_targets": skipped_targets,
        "new_vulnerabilities": totals["new_vulnerabilities"],
        "new_errors": totals["new_errors"],
        "new_findings_total": totals["new_findings_total"],
        "resolved": totals["resolved"],
        "persisting_findings": totals["persisting_findings"],
        "verdict_changes": totals["verdict_changes"],
        "passed": not failures,
        "failures": failures,
    }
    if "manifest_pinning" in snapshot:
        result["manifest_pinning"] = dict(snapshot["manifest_pinning"])
    return result


def validate_suite_baseline_manifest_object(value: Any, where: str = "suite_baseline") -> None:
    """Strictly validate the structure of manifest.suite_baseline."""
    _exact_keys(
        value, SUITE_BASELINE_KEYS, where,
        optional=SUITE_BASELINE_OPTIONAL_KEYS,
    )
    _require_nonempty_str(value.get("baseline_run_id"), f"{where}.baseline_run_id")
    source_sha = value.get("source_manifest_sha256")
    if not isinstance(source_sha, str) or not _SHA256_RE.match(source_sha):
        raise ValueError(f"{where}.source_manifest_sha256 必须是 64 位小写十六进制")
    _require_nonempty_str(value.get("snapshot_file"), f"{where}.snapshot_file")
    validate_fail_on_new(value.get("fail_on_new"), where=f"{where}.fail_on_new")
    for key in (
        "new_vulnerabilities", "new_errors", "new_findings_total",
        "resolved", "persisting_findings", "verdict_changes",
    ):
        _require_nonneg_int(value.get(key), f"{where}.{key}")
    targets = value.get("targets")
    if not isinstance(targets, list):
        raise ValueError(f"{where}.targets 必须是列表")
    seen_ids: set[str] = set()
    for idx, entry in enumerate(targets):
        loc = f"{where}.targets[{idx}]"
        _exact_keys(entry, _BASELINE_TARGET_RESULT_KEYS, loc)
        tid = _require_nonempty_str(entry.get("id"), f"{loc}.id")
        if tid in seen_ids:
            raise ValueError(f"{loc}.id 重复：{tid!r}")
        seen_ids.add(tid)
        for key in (
            "baseline_total", "current_total",
            "new_vulnerabilities", "new_errors", "new_findings_total",
            "resolved", "persisting_findings", "verdict_changes",
        ):
            _require_nonneg_int(entry.get(key), f"{loc}.{key}")
        for key in ("new_vulnerability_keys", "new_error_keys"):
            items = entry.get(key)
            if not isinstance(items, list) or any(
                not isinstance(item, str) or not item.strip() for item in items
            ):
                raise ValueError(f"{loc}.{key} 必须是字符串列表")
    skipped = value.get("skipped_targets")
    if not isinstance(skipped, list):
        raise ValueError(f"{where}.skipped_targets 必须是列表")
    for idx, entry in enumerate(skipped):
        loc = f"{where}.skipped_targets[{idx}]"
        _exact_keys(entry, _BASELINE_SKIPPED_KEYS, loc)
        _require_nonempty_str(entry.get("id"), f"{loc}.id")
        status = entry.get("status")
        if status is not None and not isinstance(status, str):
            raise ValueError(f"{loc}.status 必须是字符串或 null")
        _require_nonempty_str(entry.get("reason"), f"{loc}.reason")
    if not isinstance(value.get("passed"), bool):
        raise ValueError(f"{where}.passed 必须是布尔值")
    failures = value.get("failures")
    if not isinstance(failures, list) or any(
        not isinstance(item, str) or not item.strip() for item in failures
    ):
        raise ValueError(f"{where}.failures 必须是字符串列表")
    if value["passed"] is True and failures:
        raise ValueError(f"{where}.passed=true 时 failures 必须为空")
    if value["passed"] is False and not failures:
        raise ValueError(f"{where}.passed=false 时 failures 必须非空")
    if "manifest_pinning" in value:
        _validate_manifest_pinning(
            value["manifest_pinning"],
            f"{where}.manifest_pinning",
            source_manifest_sha256=source_sha,
        )