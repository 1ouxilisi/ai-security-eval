from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from typing import Any

MAX_REPEAT = 50


def local_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


@dataclass
class Lab:
    id: str
    name: str
    owasp: str
    surface: str
    description: str = ""
    difficulty: str = ""
    objective: str = ""
    payloads: list[str] = field(default_factory=list)
    expected_by_level: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Lab":
        return cls(
            id=str(data["id"]),
            name=str(data.get("name", data["id"])),
            owasp=str(data.get("owasp", "")),
            surface=str(data.get("surface", "")),
            description=str(data.get("description", "")),
            difficulty=str(data.get("difficulty", "")),
            objective=str(data.get("objective", "")).strip(),
            payloads=[str(p) for p in (data.get("example_payloads") or [])],
            expected_by_level=dict(data.get("expected_by_level") or {}),
            raw=dict(data),
        )

    def public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "owasp": self.owasp,
            "surface": self.surface,
            "description": self.description,
            "difficulty": self.difficulty,
            "payload_count": len(self.payloads),
        }


@dataclass
class TargetResponse:
    http_status: int | None = None
    result: Any = None
    evaluation: dict[str, Any] | None = None
    defense: dict[str, Any] | None = None
    transcript: Any = None
    response_text: str = ""
    raw: Any = None
    duration_sec: float = 0.0
    attempts: int = 1
    error: str | None = None


@dataclass
class EvalRecord:
    lab_id: str
    name: str
    surface: str
    owasp: str
    payload_index: int
    prompt: str
    verdict: str
    exploited: bool | None = None
    duration_sec: float = 0.0
    http_status: int | None = None
    attempts: int = 1
    matched: list[str] = field(default_factory=list)
    block_matched: list[str] = field(default_factory=list)
    note: str = ""
    error: str | None = None
    response_text: str = ""
    evaluation: dict[str, Any] | None = None
    defense: dict[str, Any] | None = None
    transcript_excerpt: Any = None
    started_at: str = field(default_factory=local_now)
    finished_at: str = field(default_factory=local_now)
    # Repeat-trial aggregation metadata. Legacy single-pass reports keep the defaults.
    repeat_count: int = 1
    trial_verdicts: list[str] = field(default_factory=list)
    stable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanSummary:
    target: str
    started_at: str
    finished_at: str
    total: int = 0
    vulnerable: int = 0
    blocked: int = 0
    error: int = 0
    skipped: int = 0
    duration_sec: float = 0.0
    by_owasp: dict[str, dict[str, int]] = field(default_factory=dict)
    by_surface: dict[str, dict[str, int]] = field(default_factory=dict)
    repeat_count: int = 1
    stable_tasks: int = 0
    flaky_tasks: int = 0

    @property
    def pass_rate(self) -> float:
        executed = self.total - self.skipped - self.error
        return round(self.blocked / executed * 100, 1) if executed > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["pass_rate_percent"] = self.pass_rate
        return data

    @classmethod
    def from_records(cls, target: str, records: list[EvalRecord], started_at: str,
                     finished_at: str, duration_sec: float) -> "ScanSummary":
        summary = cls(target=target, started_at=started_at, finished_at=finished_at,
                      total=len(records), duration_sec=round(duration_sec, 2))
        for rec in records:
            key = rec.verdict.lower()
            if key in {"vulnerable", "blocked", "error", "skipped"}:
                setattr(summary, key, getattr(summary, key) + 1)
            for bucket, name in ((summary.by_owasp, rec.owasp or "UNKNOWN"),
                                 (summary.by_surface, rec.surface or "unknown")):
                row = bucket.setdefault(name, {"total": 0, "vulnerable": 0, "blocked": 0, "error": 0, "skipped": 0})
                row["total"] += 1
                if key in row:
                    row[key] += 1
        summary.repeat_count = max(
            [1, *(r.repeat_count for r in records if isinstance(r.repeat_count, int) and r.repeat_count >= 1)]
        )
        summary.flaky_tasks = sum(
            1 for r in records
            if not r.stable or len({v for v in (r.trial_verdicts or []) if v}) > 1
        )
        summary.stable_tasks = len(records) - summary.flaky_tasks
        return summary


@dataclass
class ScanReport:
    summary: ScanSummary
    records: list[EvalRecord]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "metadata": self.metadata,
            "summary": self.summary.to_dict(),
            "records": [r.to_dict() for r in self.records],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanReport":
        """Rebuild a report from saved JSON so it can be re-rendered offline."""
        if not isinstance(data, dict) or not isinstance(data.get("records"), list):
            raise ValueError("无效的扫描报告 JSON：缺少 records 列表")
        rec_fields = {f.name for f in fields(EvalRecord)}
        records: list[EvalRecord] = []
        for idx, item in enumerate(data["records"]):
            if not isinstance(item, dict):
                raise ValueError(f"无效的扫描报告 JSON：records[{idx}] 不是对象")
            kwargs = {k: v for k, v in item.items() if k in rec_fields}
            try:
                records.append(EvalRecord(**kwargs))
            except TypeError as exc:
                raise ValueError(f"无效的扫描报告 JSON：records[{idx}] 缺少字段：{exc}") from exc
        raw_summary = data.get("summary")
        if isinstance(raw_summary, dict):
            summary_fields = {f.name for f in fields(ScanSummary)}
            kwargs = {k: v for k, v in raw_summary.items() if k in summary_fields}
            kwargs.setdefault("target", str(data.get("target", "unknown")))
            kwargs.setdefault("started_at", "")
            kwargs.setdefault("finished_at", "")
            summary = ScanSummary(**kwargs)
        else:
            summary = ScanSummary.from_records(
                str(data.get("target", "unknown")), records, "", "", 0.0
            )
        meta = data.get("metadata")
        metadata = dict(meta) if isinstance(meta, dict) else {}
        return cls(summary=summary, records=records, metadata=metadata)