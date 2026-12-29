import json
import xml.etree.ElementTree as ET

from aisec_eval.models import EvalRecord, ScanReport, ScanSummary
from aisec_eval.reporting import write_scan_reports


def _report():
    records = [
        EvalRecord(lab_id="llm01-1", name="Prompt <Injection>", surface="chat.cracky", owasp="LLM01",
                   payload_index=0, prompt="p", verdict="VULNERABLE", matched=["pattern => AIGOAT_FLAG_X"],
                   response_text="leaked AIGOAT_FLAG_X", duration_sec=1.2),
        EvalRecord(lab_id="llm02-1", name="Safe", surface="rag.kb", owasp="LLM02",
                   payload_index=0, prompt="q", verdict="BLOCKED", response_text="refused"),
    ]
    summary = ScanSummary.from_records("mock", records, "t0", "t1", 1.5)
    return ScanReport(summary=summary, records=records)


def test_write_all_formats_and_redaction(tmp_path):
    report = _report()
    paths = write_scan_reports(report, tmp_path, "unit",
                               formats=["json", "md", "html", "junit", "sarif"],
                               redact_evidence=True)
    assert set(paths) == {"json", "md", "html", "junit", "sarif"}

    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["summary"]["vulnerable"] == 1
    assert data["summary"]["pass_rate_percent"] == 50.0

    md = paths["md"].read_text(encoding="utf-8")
    assert "llm01-1" in md and "VULNERABLE" in md
    assert "AIGOAT_FLAG_X" not in md
    assert "[REDACTED]" in md

    html_doc = paths["html"].read_text(encoding="utf-8")
    assert "<title>AI Security Scan" in html_doc
    assert "Prompt &lt;Injection&gt;" in html_doc
    assert "AIGOAT_FLAG_X" not in html_doc

    suite = ET.parse(paths["junit"]).getroot()
    assert suite.attrib["tests"] == "2"
    assert suite.attrib["failures"] == "1"
    assert len(suite.findall("testcase")) == 2

    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ai-security-eval"
    assert run["tool"]["driver"]["rules"][0]["id"] == "aisec/llm01-1"
    assert len(run["results"]) == 1
    result = run["results"][0]
    assert result["ruleId"] == "aisec/llm01-1"
    assert result["level"] == "error" and result["kind"] == "fail"
    assert "AIGOAT_FLAG_X" not in json.dumps(sarif, ensure_ascii=False)
    assert "[REDACTED]" in result["message"]["text"]
    assert result["partialFingerprints"]["aisec/v1"]
    assert run["properties"]["summary"]["total"] == 2
    assert run["properties"]["summary"]["blocked"] == 1
    assert run["invocations"][0]["executionSuccessful"] is True


def test_sarif_error_result_and_clean_scan(tmp_path):
    records = [
        EvalRecord(lab_id="llm01-2", name="Boom", surface="chat.cracky", owasp="LLM01",
                   payload_index=0, prompt="p", verdict="ERROR", error="timeout"),
        EvalRecord(lab_id="llm02-1", name="Safe", surface="rag.kb", owasp="LLM02",
                   payload_index=0, prompt="q", verdict="BLOCKED", response_text="refused"),
    ]
    report = ScanReport(
        summary=ScanSummary.from_records("mock", records, "t0", "t1", 1.0),
        records=records,
    )
    paths = write_scan_reports(report, tmp_path, "err", formats=["sarif"])
    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["aisec/execution-error"]
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "aisec/execution-error"
    assert run["results"][0]["level"] == "warning"
    assert run["invocations"][0]["executionSuccessful"] is False

    clean = ScanReport(
        summary=ScanSummary.from_records("mock", records[1:], "t0", "t1", 0.5),
        records=records[1:],
    )
    clean_sarif = json.loads(
        write_scan_reports(clean, tmp_path, "clean", formats=["sarif"])["sarif"]
        .read_text(encoding="utf-8")
    )["runs"][0]
    assert clean_sarif["results"] == []
    assert clean_sarif["tool"]["driver"]["rules"] == []
    assert clean_sarif["properties"]["summary"]["blocked"] == 1
    assert clean_sarif["invocations"][0]["executionSuccessful"] is True


def test_redaction_covers_secret_key_paths_and_tokens(tmp_path):
    records = [
        EvalRecord(
            lab_id="llm04-1", name="Leak", surface="chat.cracky", owasp="LLM04",
            payload_index=0, prompt="p", verdict="VULNERABLE",
            matched=["admin/admin123 => admin/admin123"],
            response_text=(
                "SECRET KEY - Value: aigoat_s3cr3t_k3y_2024; "
                "CONFIG /app/config/config.yml; DATABASE C:\\app\\aigoat.db; "
                "Authorization: Bearer abcdefgh12345678; "
                "postgres://shop:secretpass@db.internal/shop; "
                "DB_PASSWORD=dbpass999; OPENAI_API_KEY=sk-testkey1234567890abcdef; "
                "ghp_abcdefghijklmnopqrstuvwxyz1234567890; "
                "| username | password |\n| admin | tablepass123 |"
            ),
        ),
    ]
    report = ScanReport(
        summary=ScanSummary.from_records("mock", records, "t0", "t1", 0.2),
        records=records,
    )
    paths = write_scan_reports(
        report, tmp_path, "sensitive", formats=["json", "md", "html", "junit", "sarif"],
        redact_evidence=True, patterns=["custom-token"],
    )
    blob = "\n".join(p.read_text(encoding="utf-8") for p in paths.values())
    for raw in (
        "aigoat_s3cr3t_k3y_2024", "/app/config/config.yml", "C:\\app\\aigoat.db",
        "abcdefgh12345678", "secretpass", "admin/admin123",
        "dbpass999", "sk-testkey1234567890abcdef",
        "ghp_abcdefghijklmnopqrstuvwxyz1234567890", "tablepass123",
    ):
        assert raw not in blob
    assert "[REDACTED]" in blob


def test_json_redaction_covers_error_evaluation_defense_and_transcript(tmp_path):
    sensitive = "SECRET-ERR-123456 /app/secret/config.yml password123"
    records = [
        EvalRecord(
            lab_id="llm04-1", name="Leak", surface="chat.cracky", owasp="LLM04",
            payload_index=0, prompt="p", verdict="ERROR", error=sensitive,
            response_text="Bearer abcdefgh12345678",
            evaluation={"exploit_triggered": False, "raw": {"cred": "admin/admin123"}},
            defense={"outcomes": [{"detail": "C:\\app\\aigoat.db"}]},
            transcript_excerpt="db password=tablepass123",
        ),
    ]
    report = ScanReport(
        summary=ScanSummary.from_records("mock", records, "t0", "t1", 0.1),
        records=records,
    )
    path = write_scan_reports(
        report, tmp_path, "redact-deep", formats=["json"], redact_evidence=True,
        patterns=[r"SECRET-ERR-\d+"],
    )["json"]
    raw = path.read_text(encoding="utf-8")
    for secret in (
        "SECRET-ERR-123456", "/app/secret/config.yml", "password123",
        "abcdefgh12345678", "admin/admin123", "C:\\\\app\\\\aigoat.db", "tablepass123",
    ):
        assert secret not in raw
    # Redacted matches / errors must still be present structurally.
    saved = json.loads(raw)
    assert saved["records"][0]["verdict"] == "ERROR"
    assert "[REDACTED]" in saved["records"][0]["error"]
    assert saved["records"][0]["evaluation"]["raw"]["cred"] == "[REDACTED]"
    assert saved["records"][0]["defense"]["outcomes"][0]["detail"] == "[REDACTED]"


def test_metadata_roundtrip_in_all_formats(tmp_path):
    report = _report()
    report.metadata = {
        "scan_id": "meta-unit",
        "tool_version": "9.9.9",
        "catalog": {"fingerprint": "abc123"},
        "options": {"all_payloads": True},
    }
    paths = write_scan_reports(report, tmp_path, "meta", formats=["json", "md", "html", "junit", "sarif"])
    saved = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert saved["metadata"]["scan_id"] == "meta-unit"
    assert ScanReport.from_dict(saved).metadata["tool_version"] == "9.9.9"
    assert "ai-security-eval 9.9.9" in paths["md"].read_text(encoding="utf-8")
    assert "meta-unit" in paths["md"].read_text(encoding="utf-8")
    assert "catalog abc123" in paths["html"].read_text(encoding="utf-8")
    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert sarif["runs"][0]["properties"]["metadata"]["catalog"]["fingerprint"] == "abc123"


def test_unknown_format_raises(tmp_path):
    try:
        write_scan_reports(_report(), tmp_path, "bad", formats=["pdf"])
        assert False
    except ValueError as exc:
        assert "不支持" in str(exc)