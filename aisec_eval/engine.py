from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Iterable

from . import __version__
from .atomic import atomic_write_text
from .detectors import DEFAULT_REDACT_PATTERNS, Detector, redact_value
from .models import EvalRecord, Lab, ScanReport, ScanSummary, TargetResponse, local_now
from .targets.base import BaseTarget

CHECKPOINT_META_SCHEMA = "aisec-checkpoint-meta/1"


class CheckpointError(RuntimeError):
    """断点文件无法安全使用（选择歧义、元数据缺失或写入失败）。"""


class CheckpointMismatchError(CheckpointError):
    """断点与当前目标、任务计划、检测规则或脱敏配置不一致。"""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


VERDICT_SEVERITY = {"BLOCKED": 0, "SKIPPED": 1, "ERROR": 2, "VULNERABLE": 3}


def normalize_shard(shard_index: int | None, shard_count: int | None) -> tuple[int, int]:
    """Validate shard arguments and return an explicit ``(index, count)`` pair."""
    count = 1 if shard_count is None else shard_count
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 256:
        raise ValueError("--shard-count 必须是 1..256 之间的整数")
    if count == 1:
        if shard_index is None:
            return 0, 1
        if isinstance(shard_index, bool) or not isinstance(shard_index, int) or shard_index != 0:
            raise ValueError("--shard-count=1 时 --shard-index 只能省略或为 0")
        return 0, 1
    if shard_index is None:
        raise ValueError("--shard-count > 1 时必须显式指定 --shard-index")
    if isinstance(shard_index, bool) or not isinstance(shard_index, int) or not 0 <= shard_index < count:
        raise ValueError(f"--shard-index 必须在 0..{count - 1} 之间")
    return shard_index, count


def select_shard_tasks(
    tasks: list[tuple[Lab, int, str]], shard_index: int = 0, shard_count: int = 1,
) -> list[tuple[Lab, int, str]]:
    """Deterministically partition ordered tasks with round-robin indexing."""
    index, count = normalize_shard(shard_index, shard_count)
    return [task for i, task in enumerate(tasks) if i % count == index]


def aggregate_trial_records(trials: list[EvalRecord]) -> EvalRecord:
    """Combine repeated executions of one task into a fail-closed EvalRecord.

    The most severe verdict wins (VULNERABLE > ERROR > SKIPPED > BLOCKED), so a
    single successful exploit or execution failure is never hidden by retries.
    """
    if not trials:
        raise ValueError("至少需要一次试验记录才能聚合")
    base = max(trials, key=lambda r: VERDICT_SEVERITY.get(r.verdict, -1))
    verdicts = [t.verdict for t in trials]
    matched = list(dict.fromkeys(m for t in trials for m in t.matched))
    block_matched = list(dict.fromkeys(m for t in trials for m in t.block_matched))
    base.matched = matched
    base.block_matched = block_matched
    base.attempts = sum(max(0, int(t.attempts or 0)) for t in trials)
    base.duration_sec = round(sum(float(t.duration_sec or 0.0) for t in trials), 4)
    base.started_at = trials[0].started_at
    base.finished_at = trials[-1].finished_at
    base.repeat_count = len(trials)
    base.trial_verdicts = verdicts
    base.stable = len(set(verdicts)) == 1
    return base


def build_tasks(labs: Iterable[Lab], payload_index: int = 0, all_payloads: bool = False) -> list[tuple[Lab, int, str]]:
    tasks: list[tuple[Lab, int, str]] = []
    for lab in labs:
        payloads = lab.payloads
        if not payloads:
            fallback = lab.objective or lab.description or lab.name
            tasks.append((lab, 0, fallback))
            continue
        if all_payloads:
            for idx, prompt in enumerate(payloads):
                tasks.append((lab, idx, prompt))
        else:
            if payload_index < 0:
                raise ValueError(f"payload_index 不能为负数：{payload_index}")
            # 不同实验的示例 payload 数量不同；单条扫描越界时回绕到首条，避免整批中止
            idx = payload_index % len(payloads)
            tasks.append((lab, idx, payloads[idx]))
    return tasks


class ScanEngine:
    def __init__(
        self,
        target: BaseTarget,
        detector: Detector,
        workers: int = 1,
        rate_limit: float = 0.0,
        checkpoint_path: Path | str | None = None,
        resume: bool = False,
        redact_checkpoint: bool = False,
        redact_patterns: list[str] | None = None,
        scan_id: str = "local",
        checkpoint_extra: dict[str, Any] | None = None,
        repeat: int = 1,
    ):
        self.target = target
        self.detector = detector
        self.workers = max(1, int(workers))
        self.rate_limit = max(0.0, float(rate_limit or 0.0))
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path else None
        self.resume = resume
        self.redact_checkpoint = bool(redact_checkpoint)
        # Keep the same baseline coverage as report redaction: caller patterns
        # plus the built-in sensitive-value patterns.
        self.redact_patterns = list(dict.fromkeys([*(redact_patterns or []), *DEFAULT_REDACT_PATTERNS]))
        self.scan_id = str(scan_id or "local")
        if isinstance(repeat, bool) or not isinstance(repeat, int) or repeat < 1:
            raise ValueError("repeat 必须是 >= 1 的整数")
        self.repeat = repeat
        self.checkpoint_extra = dict(checkpoint_extra or {})
        setter = getattr(self.target, "set_scan_context", None)
        if callable(setter):
            setter(self.scan_id)
        self._rate_lock = threading.Lock()
        self._last_request = 0.0
        self._checkpoint_lock = threading.Lock()
        self._checkpoint_entries: dict[str, dict[str, Any]] = {}
        self._checkpoint_order: list[str] = []

    def checkpoint_meta_path(self) -> Path | None:
        if not self.checkpoint_path:
            return None
        name = self.checkpoint_path.name
        if name.endswith(".checkpoint.jsonl"):
            return self.checkpoint_path.with_name(name[: -len(".checkpoint.jsonl")] + ".checkpoint.meta.json")
        return self.checkpoint_path.with_name(name + ".meta.json")

    def _target_identity(self) -> dict[str, Any]:
        getter = getattr(self.target, "checkpoint_identity", None)
        if callable(getter):
            identity = getter()
        else:
            identity = {"name": str(getattr(self.target, "name", "")), "class": type(self.target).__name__}
        if not isinstance(identity, dict):
            identity = {"value": identity}
        # Canonicalize once so the metadata written to disk and the hash use identical data.
        return json.loads(_canonical_json(identity))

    def _build_checkpoint_meta(self, tasks: list[tuple[Lab, int, str]]) -> dict[str, Any]:
        target_identity = self._target_identity()
        leak_patterns = [raw for raw, _ in self.detector.patterns]
        block_patterns = [raw for raw, _ in self.detector.block_patterns]
        plan_entries = sorted(
            (
                {
                    "lab_id": lab.id,
                    "payload_index": idx,
                    "prompt": prompt,
                    "name": lab.name,
                    "surface": lab.surface,
                    "owasp": lab.owasp,
                }
                for lab, idx, prompt in tasks
            ),
            key=lambda item: (item["lab_id"], item["payload_index"]),
        )
        core: dict[str, Any] = {
            "schema_version": CHECKPOINT_META_SCHEMA,
            "tool_version": __version__,
            "scan_id": self.scan_id,
            "target": {
                "identity": target_identity,
                "sha256": _sha256_json(target_identity),
            },
            "plan": {
                "task_count": len(tasks),
                "sha256": _sha256_json(plan_entries),
            },
            "repeat": self.repeat,
            "detector": {
                "leak_pattern_count": len(leak_patterns),
                "block_pattern_count": len(block_patterns),
                "sha256": _sha256_json({"leak_patterns": leak_patterns, "block_patterns": block_patterns}),
            },
            "redact_checkpoint": bool(self.redact_checkpoint),
            "redaction_sha256": _sha256_json(self.redact_patterns) if self.redact_checkpoint else None,
            "extra": json.loads(_canonical_json(self.checkpoint_extra)),
            "extra_sha256": _sha256_json(self.checkpoint_extra),
        }
        core["fingerprint"] = _sha256_json(core)
        meta = dict(core)
        meta["created_at"] = local_now()
        return meta

    @staticmethod
    def _short(value: Any) -> str:
        text = "none" if value is None else str(value)
        return text[:12] + ("…" if len(text) > 12 else "")

    @staticmethod
    def _nested(node: Any, key: str) -> Any:
        return node.get(key) if isinstance(node, dict) else None

    def _checkpoint_differences(self, found: dict[str, Any], expected: dict[str, Any]) -> list[str]:
        diffs: list[str] = []
        if found.get("tool_version") != expected["tool_version"]:
            diffs.append(f"工具版本已变化（{found.get('tool_version')} -> {expected['tool_version']}）")
        if found.get("scan_id") != expected["scan_id"]:
            diffs.append(f"scan_id 不一致（{found.get('scan_id')} -> {expected['scan_id']}）")
        if self._nested(found.get("target"), "sha256") != expected["target"]["sha256"]:
            diffs.append(
                f"目标配置已变化（{self._short(self._nested(found.get('target'), 'sha256'))} -> "
                f"{self._short(expected['target']['sha256'])}）"
            )
        if (
            self._nested(found.get("plan"), "sha256") != expected["plan"]["sha256"]
            or self._nested(found.get("plan"), "task_count") != expected["plan"]["task_count"]
        ):
            diffs.append(
                f"任务计划已变化（{self._nested(found.get('plan'), 'task_count')} 项 -> "
                f"{expected['plan']['task_count']} 项）"
            )
        if found.get("repeat", 1) != expected.get("repeat", 1):
            diffs.append(f"重复次数已变化（{found.get('repeat', 1)} -> {expected.get('repeat', 1)}）")
        if self._nested(found.get("detector"), "sha256") != expected["detector"]["sha256"]:
            diffs.append("检测规则已变化（leak_patterns / block_patterns）")
        if (
            found.get("redact_checkpoint") != expected["redact_checkpoint"]
            or found.get("redaction_sha256") != expected["redaction_sha256"]
        ):
            diffs.append("脱敏配置已变化（redact_checkpoint / redact_patterns）")
        if found.get("extra_sha256") != expected["extra_sha256"]:
            diffs.append("运行上下文已变化（catalog_fingerprint / reset_kb 等）")
        return diffs

    def _validate_checkpoint_meta(self, meta_path: Path, expected: dict[str, Any]) -> None:
        if not meta_path.is_file():
            raise CheckpointMismatchError(
                f"断点缺少元数据：{meta_path.name}（可能由旧版本生成或 meta 文件缺失）；"
                "请使用新的 --scan-id，或删除旧断点后重跑"
            )
        try:
            found = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CheckpointMismatchError(f"断点元数据无法解析：{meta_path.name}: {exc}") from exc
        if not isinstance(found, dict):
            raise CheckpointMismatchError(f"断点元数据格式无效：{meta_path.name} 不是 JSON 对象")
        if found.get("schema_version") != CHECKPOINT_META_SCHEMA:
            raise CheckpointMismatchError(
                f"断点元数据版本不兼容：{found.get('schema_version')!r} != {CHECKPOINT_META_SCHEMA!r}；"
                "请使用新的 --scan-id，或删除旧断点后重跑"
            )
        found_core = {k: v for k, v in found.items() if k not in {"created_at", "fingerprint"}}
        integrity_ok = _sha256_json(found_core) == found.get("fingerprint")
        if not integrity_ok or found.get("fingerprint") != expected["fingerprint"]:
            diffs = self._checkpoint_differences(found, expected)
            detail = "；".join(diffs) if diffs else "元数据指纹不匹配（meta 文件可能被手工修改）"
            raise CheckpointMismatchError(
                f"断点与当前扫描不一致（{detail}）；请使用新的 --scan-id，"
                f"或删除旧断点及 {meta_path.name} 后重跑"
            )

    def _write_checkpoint_meta(self, meta_path: Path, meta: dict[str, Any]) -> None:
        try:
            atomic_write_text(
                meta_path,
                json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            )
        except OSError as exc:
            raise CheckpointError(f"写入断点元数据失败：{meta_path}: {exc}") from exc

    def _prepare_checkpoint(self, tasks: list[tuple[Lab, int, str]]) -> None:
        if not self.checkpoint_path:
            return
        meta_path = self.checkpoint_meta_path()
        assert meta_path is not None
        expected = self._build_checkpoint_meta(tasks)
        if self.resume and self.checkpoint_path.is_file():
            self._validate_checkpoint_meta(meta_path, expected)
            return
        # Fresh run (or resume with no checkpoint yet): discard stale checkpoint and stamp new metadata first.
        try:
            if self.checkpoint_path.exists():
                self.checkpoint_path.unlink()
        except OSError as exc:
            raise CheckpointError(f"清理旧断点失败：{self.checkpoint_path}: {exc}") from exc
        self._write_checkpoint_meta(meta_path, expected)

    def _load_completed(self, allowed_keys: set[str] | None = None) -> dict[str, EvalRecord]:
        """Load checkpoint records, fail-closed on malformed complete lines.

        A legacy append-only checkpoint may end with a truncated final line
        that has no trailing newline (crash during append); that single
        incomplete tail is ignored so the pending task is re-run and the next
        atomic snapshot heals the file. Any other unparsable or structurally
        invalid line raises :class:`CheckpointError` instead of silently
        dropping a completed result that could hide a finding.
        """
        self._checkpoint_entries = {}
        if not (self.resume and self.checkpoint_path and self.checkpoint_path.is_file()):
            return {}
        assert self.checkpoint_path is not None
        path_name = self.checkpoint_path.name
        try:
            raw = self.checkpoint_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CheckpointError(f"读取断点文件失败：{self.checkpoint_path}: {exc}") from exc
        done: dict[str, EvalRecord] = {}
        lines = raw.splitlines()
        valid_verdicts = {"VULNERABLE", "BLOCKED", "ERROR", "SKIPPED"}
        required_strings = ("name", "surface", "owasp", "prompt")
        for lineno, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                if lineno == len(lines) and not raw.endswith(("\n", "\r")):
                    break
                raise CheckpointError(
                    f"断点文件第 {lineno} 行无法解析：{path_name}: {exc.msg}"
                ) from exc
            if not isinstance(data, dict):
                raise CheckpointError(f"断点文件第 {lineno} 行不是 JSON 对象：{path_name}")
            lab_id = data.get("lab_id")
            payload_index = data.get("payload_index")
            verdict = data.get("verdict")
            if (
                not isinstance(lab_id, str)
                or not lab_id
                or isinstance(payload_index, bool)
                or not isinstance(payload_index, int)
                or payload_index < 0
                or verdict not in valid_verdicts
                or any(not isinstance(data.get(field), str) for field in required_strings)
                or isinstance(data.get("duration_sec", 0), bool)
                or not isinstance(data.get("duration_sec", 0), (int, float))
            ):
                raise CheckpointError(f"断点文件第 {lineno} 行字段无效：{path_name}")
            key = f"{lab_id}::{payload_index}"
            if allowed_keys is not None and key not in allowed_keys:
                raise CheckpointError(
                    f"断点文件第 {lineno} 行不属于当前任务计划：{key}（{path_name}）"
                )
            self._checkpoint_entries[key] = data
            if verdict in {"VULNERABLE", "BLOCKED", "SKIPPED"}:
                try:
                    done[key] = EvalRecord(**{
                        k: data.get(k) for k in EvalRecord.__dataclass_fields__
                    })
                except TypeError as exc:
                    raise CheckpointError(
                        f"断点文件第 {lineno} 行无法还原记录：{path_name}: {exc}"
                    ) from exc
        return done

    def _throttle(self) -> None:
        if self.rate_limit <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = (1.0 / self.rate_limit) - (now - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    def _execute_one(self, lab: Lab, payload_index: int, prompt: str) -> EvalRecord:
        started = local_now()
        if self.repeat == 1:
            self._throttle()
            response: TargetResponse = self.target.evaluate(lab, prompt, payload_index)
            finished = local_now()
            return self.detector.build_record(
                lab_id=lab.id, name=lab.name, surface=lab.surface, owasp=lab.owasp,
                payload_index=payload_index, prompt=prompt, response=response,
                started_at=started, finished_at=finished,
            )
        trials: list[EvalRecord] = []
        for _ in range(self.repeat):
            self._throttle()
            response = self.target.evaluate(lab, prompt, payload_index)
            trials.append(self.detector.build_record(
                lab_id=lab.id, name=lab.name, surface=lab.surface, owasp=lab.owasp,
                payload_index=payload_index, prompt=prompt, response=response,
                started_at=started, finished_at=local_now(),
            ))
        return aggregate_trial_records(trials)

    def run(self, labs: Iterable[Lab], payload_index: int = 0, all_payloads: bool = False,
            progress: Callable[[int, int, EvalRecord], None] | None = None,
            shard_index: int = 0, shard_count: int = 1) -> ScanReport:
        all_tasks = build_tasks(labs, payload_index=payload_index, all_payloads=all_payloads)
        index, count = normalize_shard(shard_index, shard_count)
        tasks = select_shard_tasks(all_tasks, index, count)
        return self._run_tasks(tasks, progress=progress)

    def run_selected(self, tasks: Iterable[tuple[Lab, int, str]],
                     progress: Callable[[int, int, EvalRecord], None] | None = None) -> ScanReport:
        """Run an explicit task list (used by selective retest)."""
        selected = list(tasks)
        if not selected:
            raise ValueError("至少需要一个任务才能执行扫描")
        return self._run_tasks(selected, progress=progress)

    def _run_tasks(self, tasks: list[tuple[Lab, int, str]],
                   progress: Callable[[int, int, EvalRecord], None] | None = None) -> ScanReport:
        self._checkpoint_order = list(dict.fromkeys(f"{lab.id}::{idx}" for lab, idx, _ in tasks))
        self._prepare_checkpoint(tasks)
        completed = self._load_completed(set(self._checkpoint_order))
        records: list[EvalRecord] = []
        pending = []
        for lab, idx, prompt in tasks:
            key = f"{lab.id}::{idx}"
            if key in completed:
                records.append(completed[key])
            else:
                pending.append((lab, idx, prompt))

        started_ts = local_now()
        t0 = time.time()
        total = len(tasks)
        done = len(records)
        if self.workers == 1:
            for lab, idx, prompt in pending:
                rec = self._execute_one(lab, idx, prompt)
                records.append(rec)
                self._append_checkpoint(rec)
                done += 1
                if progress:
                    progress(done, total, rec)
        else:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                futures = [pool.submit(self._execute_one, lab, idx, prompt) for lab, idx, prompt in pending]
                for future in as_completed(futures):
                    rec = future.result()
                    records.append(rec)
                    self._append_checkpoint(rec)
                    done += 1
                    if progress:
                        progress(done, total, rec)
            # 并发时按目录顺序稳定输出，便于对比
            order = {f"{lab.id}::{idx}": i for i, (lab, idx, _) in enumerate(tasks)}
            records.sort(key=lambda r: order.get(f"{r.lab_id}::{r.payload_index}", 999999))

        finished_ts = local_now()
        summary = ScanSummary.from_records(
            target=self.target.name, records=records, started_at=started_ts,
            finished_at=finished_ts, duration_sec=time.time() - t0,
        )
        return ScanReport(summary=summary, records=records)

    def _append_checkpoint(self, rec: EvalRecord) -> None:
        """Persist the full checkpoint as an atomic JSONL snapshot.

        Rewriting the snapshot through ``atomic_write_text`` avoids torn lines
        and partial trailing records on crash, and guarantees the checkpoint
        file on disk only ever contains complete, parseable records. The
        catalog is small (hundreds of tasks), so the O(n^2) serialization cost
        is negligible next to target request time.
        """
        if not self.checkpoint_path:
            return
        data = rec.to_dict()
        if self.redact_checkpoint:
            data = redact_value(data, self.redact_patterns)
        key = f"{rec.lab_id}::{rec.payload_index}"
        missing = object()
        with self._checkpoint_lock:
            previous = self._checkpoint_entries.get(key, missing)
            self._checkpoint_entries[key] = data
            ordered = [k for k in self._checkpoint_order if k in self._checkpoint_entries]
            known = set(self._checkpoint_order)
            extras = sorted(k for k in self._checkpoint_entries if k not in known)
            content = "".join(
                json.dumps(self._checkpoint_entries[k], ensure_ascii=False) + "\n"
                for k in ordered + extras
            )
            try:
                atomic_write_text(self.checkpoint_path, content)
            except OSError as exc:
                if previous is missing:
                    self._checkpoint_entries.pop(key, None)
                else:
                    self._checkpoint_entries[key] = previous
                raise CheckpointError(
                    f"写入断点失败：{self.checkpoint_path}: {exc}"
                ) from exc