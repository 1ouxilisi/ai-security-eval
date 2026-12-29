from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .atomic import atomic_write_text
from .models import local_now

if os.name == "nt":  # pragma: no cover - platform branch
    import msvcrt
else:  # pragma: no cover - platform branch
    import fcntl


class RunLockError(RuntimeError):
    """同名运行已在执行，或运行锁无法创建/获取。"""


def _safe_key(value: str) -> str:
    key = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value)).strip("-")
    return key or "default"


class RunLock:
    """Host-local non-blocking advisory lock for one output scope/key.

    The OS releases the lock automatically when the process exits or crashes,
    so a stale lock file never blocks a later run. Lock marker files are kept
    on disk (deleting a lock file while another process may open it would
    reintroduce a race); the sibling ``.owner.json`` is best-effort diagnostic
    metadata and is removed on normal release.
    """

    def __init__(
        self,
        output_dir: Path | str,
        scope: str,
        key: str,
        *,
        owner: dict[str, Any] | None = None,
    ):
        self.output_dir = Path(output_dir)
        self.scope = _safe_key(scope)
        self.key = str(key)
        self.owner_extra = dict(owner or {})
        self.lock_dir = self.output_dir / ".aisec-locks"
        self.lock_path = self.lock_dir / f"{self.scope}-{_safe_key(key)}.lock"
        self.owner_path = self.lock_path.with_name(self.lock_path.name + ".owner.json")
        self._fh = None
        self._acquired = False

    @property
    def acquired(self) -> bool:
        return self._acquired

    def _read_owner(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.owner_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _busy_message(self) -> str:
        info = self._read_owner()
        details: list[str] = []
        if info:
            if info.get("pid") is not None:
                details.append(f"pid={info.get('pid')}")
            if info.get("started_at"):
                details.append(f"开始于 {info.get('started_at')}")
            if info.get("command"):
                details.append(f"command={info.get('command')}")
        detail = f"（{'，'.join(details)}）" if details else "（所有者信息暂不可用）"
        return (
            f"已有同名任务正在运行：scope={self.scope} key={self.key} {detail}；"
            "请等待其结束后重试，或使用新的 --scan-id / --run-id"
        )

    def acquire(self) -> "RunLock":
        if self._acquired:
            return self
        try:
            self.lock_dir.mkdir(parents=True, exist_ok=True)
            fh = self.lock_path.open("a+b")
        except OSError as exc:
            raise RunLockError(f"无法创建运行锁：{self.lock_path}: {exc}") from exc
        try:
            fh.seek(0, os.SEEK_END)
            if fh.tell() == 0:
                fh.write(b"\0")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            if getattr(exc, "errno", None) in {11, 13, 35, 36} or isinstance(exc, PermissionError):
                raise RunLockError(self._busy_message()) from exc
            raise RunLockError(f"无法获取运行锁：{self.lock_path}: {exc}") from exc
        self._fh = fh
        self._acquired = True
        owner_data = {
            "pid": os.getpid(),
            "scope": self.scope,
            "key": self.key,
            "started_at": local_now(),
            **self.owner_extra,
        }
        try:
            atomic_write_text(
                self.owner_path,
                json.dumps(owner_data, ensure_ascii=False, sort_keys=True) + "\n",
            )
        except OSError:
            # Owner metadata is diagnostic only; the lock itself is already held.
            pass
        return self

    def release(self) -> None:
        if not self._acquired:
            return
        fh = self._fh
        self._fh = None
        self._acquired = False
        try:
            self.owner_path.unlink()
        except OSError:
            pass
        try:
            if fh is not None:
                try:
                    if os.name == "nt":
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                finally:
                    fh.close()
        except OSError:
            pass

    def __enter__(self) -> "RunLock":
        return self.acquire()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()