"""Filesystem primitives: atomic JSON writes, append-only JSONL, write lock, I/O counters."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt

IO_STATS = {"reads": 0, "read_bytes": 0, "writes": 0, "write_bytes": 0}

DIR_MODE = 0o700
FILE_MODE = 0o600


class CorruptFile(Exception):
    def __init__(self, path: Path, reason: str) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


class LockTimeout(Exception):
    pass


def reset_io_stats() -> None:
    for key in IO_STATS:
        IO_STATS[key] = 0


def ensure_dir(path: Path) -> None:
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)


def dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def read_json(path: Path) -> Any:
    """Return parsed JSON, None when missing, or raise CorruptFile."""
    try:
        with path.open("rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        return None
    IO_STATS["reads"] += 1
    IO_STATS["read_bytes"] += len(data)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorruptFile(path, f"invalid JSON ({exc})") from exc


def atomic_write_json(path: Path, obj: Any, fsync: bool = False) -> int:
    """Write via a temp file in the same directory and os.replace.

    Readers never see a partial file. With fsync the data reaches disk before
    the rename.
    """
    ensure_dir(path.parent)
    data = dumps(obj).encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            if fsync:
                os.fsync(handle.fileno())
        os.chmod(tmp, FILE_MODE)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    IO_STATS["writes"] += 1
    IO_STATS["write_bytes"] += len(data)
    return len(data)


def append_jsonl(path: Path, obj: Any, fsync: bool = False) -> None:
    ensure_dir(path.parent)
    line = (dumps(obj) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(str(path), flags, FILE_MODE)
    try:
        os.write(fd, line)
        if fsync:
            os.fsync(fd)
    finally:
        os.close(fd)
    IO_STATS["writes"] += 1
    IO_STATS["write_bytes"] += len(line)


def iter_jsonl(path: Path) -> Iterator[tuple[int, Any]]:
    """Yield (line_number, obj). Corrupt lines yield (line_number, None)."""
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return
    with handle:
        IO_STATS["reads"] += 1
        for number, raw in enumerate(handle, 1):
            IO_STATS["read_bytes"] += len(raw)
            raw = raw.strip()
            if not raw:
                continue
            try:
                yield number, json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                yield number, None


def remove(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False


class WriteLock:
    """Exclusive inter-process lock on <data_dir>/.lock.

    Uses flock/msvcrt so the OS releases it if the holder crashes.
    """

    def __init__(self, path: Path, timeout_s: float) -> None:
        self.path = path
        self.timeout_s = timeout_s
        self._fd: int | None = None

    def __enter__(self) -> "WriteLock":
        ensure_dir(self.path.parent)
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, FILE_MODE)
        deadline = time.monotonic() + self.timeout_s
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    os.close(fd)
                    raise LockTimeout(f"could not lock {self.path} within {self.timeout_s}s") from exc
                time.sleep(0.02)
        self._fd = fd
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            else:
                os.lseek(self._fd, 0, 0)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(self._fd)
            self._fd = None
