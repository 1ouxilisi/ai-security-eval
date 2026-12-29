from __future__ import annotations

import os
import tempfile
from pathlib import Path

TextPath = str | os.PathLike[str]


def _replace_with_unique_temp(path: Path, writer, *, before_replace=None) -> Path:
    """Write into a unique sibling temp file and atomically replace ``path``.

    The temp filename includes the target name plus random characters and is
    created with ``O_EXCL`` semantics by ``tempfile.mkstemp``, so concurrent
    writers targeting the same path never share or delete each other's temp
    file. If writing or replacing fails, the old target file is left intact and
    the temp file is cleaned up.  ``before_replace`` (if given) receives the
    completed temp path after fsync and before the atomic replace, allowing
    callers to inspect or hash the exact bytes about to become visible.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            writer(fh)
            fh.flush()
            os.fsync(fh.fileno())
        if before_replace is not None:
            before_replace(tmp_path)
        os.replace(tmp_path, path)
    except BaseException:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return path


def atomic_write_stream(path: TextPath, writer, *, before_replace=None) -> Path:
    """Atomically write a binary stream produced by ``writer(fh)``.

    The writer receives a binary file object backed by a unique sibling temp
    file.  When it returns the content is flushed, fsynced and atomically
    replaced into ``path``; on failure the old target is left intact and the
    temp file is removed.  ``before_replace(tmp_path)`` is optional and runs
    after fsync but before the replace.
    """
    return _replace_with_unique_temp(Path(path), writer, before_replace=before_replace)


def atomic_write_bytes(path: TextPath, content: bytes) -> Path:
    """Atomically write bytes to ``path`` using a unique temp file."""
    p = Path(path)

    def _write(fh) -> None:
        fh.write(content)

    return _replace_with_unique_temp(p, _write)


def atomic_write_text(
    path: TextPath,
    content: str,
    *,
    encoding: str = "utf-8",
) -> Path:
    """Atomically write text to ``path`` as UTF-8 bytes with LF line endings.

    Encoding explicitly avoids platform-dependent CRLF translation on Windows.
    """
    return atomic_write_bytes(path, content.encode(encoding))
