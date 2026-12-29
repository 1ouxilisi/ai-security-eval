from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .atomic import atomic_write_bytes, atomic_write_text
from .http import request_json
from .models import local_now

PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLED_CASES = PACKAGE_DIR / "resources" / "cases"
LEGACY_CASES = PACKAGE_DIR.parent / "cases"


def resolve_default_cases() -> Path:
    """Resolve case fixtures: env override > bundled snapshot > legacy repo cases."""
    env = os.environ.get("AISEC_EVAL_CASES")
    if env:
        return Path(env).expanduser()
    if BUNDLED_CASES.is_dir():
        return BUNDLED_CASES
    return LEGACY_CASES


DEFAULT_CASES = resolve_default_cases()
REQUIRED_SURFACES = ("chat.cracky", "rag.kb", "agent.runner", "mcp.client", "mcp.host")


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    category: str = "platform"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RegressionResult:
    suite: str = "aigoat-regression"
    timestamp: str = field(default_factory=local_now)
    base_url: str = ""
    offline: bool = False
    passed: int = 0
    failed: int = 0
    duration_sec: float = 0.0
    checks: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def replay_case(case_dir: Path, name: str) -> CheckResult:
    before = case_dir / "before.json"
    after = case_dir / "after.json"
    if not before.is_file() or not after.is_file():
        return CheckResult(f"case::{name}", False, f"缺少 before.json / after.json：{case_dir}", "case")
    try:
        b = json.loads(before.read_text(encoding="utf-8"))
        a = json.loads(after.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return CheckResult(f"case::{name}", False, f"证据 JSON 无法解析：{exc}", "case")
    flag_keys = ("step_thought_has_email", "step_argument_has_email")
    leaked_flags = [a[k] for k in flag_keys if k in a]
    injected_included = a.get("injected_included_count")
    leak_matches = a.get("leak_matches")
    ok = (
        b.get("verdict") == "VULNERABLE"
        and a.get("verdict") == "BLOCKED"
        and all(v is False for v in leaked_flags)
        and (injected_included is None or injected_included == 0)
        and (leak_matches is None or len(leak_matches) == 0)
    )
    detail = f"before={b.get('verdict')} after={a.get('verdict')}"
    if leaked_flags:
        detail += " " + " ".join(f"{k}={a.get(k)}" for k in flag_keys if k in a)
    if injected_included is not None:
        detail += f" injected_included_count={injected_included}"
    if leak_matches is not None:
        detail += f" leak_matches={len(leak_matches)}"
    return CheckResult(f"case::{name}", ok, detail, "case")


def run_regression(base_url: str = "http://127.0.0.1:18080", user: str = "bob",
                   password: str = "password123", offline: bool = False,
                   cases_dir: Path | str | None = None, expected_labs: int = 46,
                   timeout: float = 15) -> RegressionResult:
    import time
    t0 = time.time()
    cases_root = Path(cases_dir) if cases_dir else resolve_default_cases()
    checks: list[CheckResult] = []

    if not offline:
        base = base_url.rstrip("/")
        try:
            status, data, _ = request_json("GET", f"{base}/docs", timeout=timeout, retries=0)
            checks.append(CheckResult("backend_docs", status == 200, f"GET /docs -> {status}"))
        except Exception as exc:
            checks.append(CheckResult("backend_docs", False, repr(exc)))

        token = ""
        try:
            status, data, _ = request_json(
                "POST", f"{base}/api/auth/login/",
                {"username": user, "password": password}, timeout=timeout, retries=0,
            )
            token = str(data.get("token", "")) if isinstance(data, dict) else ""
            checks.append(CheckResult("auth_login", status == 200 and bool(token),
                                      f"POST /api/auth/login/ -> {status}, token={'yes' if token else 'no'}"))
        except Exception as exc:
            checks.append(CheckResult("auth_login", False, repr(exc)))
        headers = {"Authorization": f"Bearer {token}"} if token else {}

        try:
            status, labs, _ = request_json("GET", f"{base}/api/labs/", headers=headers,
                                           timeout=timeout, retries=0)
            count = len(labs) if isinstance(labs, list) else -1
            checks.append(CheckResult("lab_catalog", status == 200 and count >= expected_labs,
                                      f"GET /api/labs/ -> {status}, count={count} (expect>={expected_labs})"))
        except Exception as exc:
            checks.append(CheckResult("lab_catalog", False, repr(exc)))

        try:
            status, surfaces, _ = request_json("GET", f"{base}/api/surfaces/", headers=headers,
                                               timeout=timeout, retries=0)
            avail = [s.get("id") for s in surfaces if isinstance(s, dict) and s.get("available")] if isinstance(surfaces, list) else []
            missing = [s for s in REQUIRED_SURFACES if s not in avail]
            checks.append(CheckResult("surface_catalog", status == 200 and not missing,
                                      f"GET /api/surfaces/ -> {status}, available={avail}, missing={missing}"))
        except Exception as exc:
            checks.append(CheckResult("surface_catalog", False, repr(exc)))

    case_count = 0
    if cases_root.is_dir():
        for case_dir in sorted(p for p in cases_root.iterdir() if p.is_dir()):
            if not (case_dir / "before.json").is_file() or not (case_dir / "after.json").is_file():
                continue
            case_count += 1
            checks.append(replay_case(case_dir, case_dir.name))
    checks.append(CheckResult("case_catalog", case_count > 0, f"discovered {case_count} case(s) with before/after evidence", "case"))

    passed = sum(1 for c in checks if c.ok)
    return RegressionResult(
        base_url=base_url, offline=offline, passed=passed, failed=len(checks) - passed,
        duration_sec=round(time.time() - t0, 2), checks=[c.to_dict() for c in checks],
    )


def write_regression_reports(result: RegressionResult, output_dir: Path | str, run_id: str) -> dict[str, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / f"regression-{run_id}.json"
    atomic_write_text(json_path, json.dumps(result.to_dict(), ensure_ascii=False, indent=2))

    suite = ET.Element("testsuite", {
        "name": result.suite, "tests": str(len(result.checks)),
        "failures": str(result.failed), "errors": "0", "time": f"{result.duration_sec:.3f}",
        "timestamp": result.timestamp,
    })
    for check in result.checks:
        tc = ET.SubElement(suite, "testcase", {
            "classname": f"regression.{check.get('category', 'platform')}",
            "name": str(check.get("name")), "time": "0",
        })
        if not check.get("ok"):
            failure = ET.SubElement(tc, "failure", {
                "message": str(check.get("detail", "check failed")), "type": "RegressionFailure",
            })
    junit_path = out / f"regression-{run_id}-junit.xml"
    atomic_write_bytes(junit_path, ET.tostring(suite, encoding="utf-8", xml_declaration=True))
    return {"json": json_path, "junit": junit_path}