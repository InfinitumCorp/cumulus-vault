"""Append-only, hash-chained backup log. Any edit, deletion or reordering breaks the chain.

Appends are serialised with an exclusive lock on a sidecar ``<ledger>.lock`` file so
concurrent backups (two cron jobs, a backup racing a verify) cannot both read the same
tail and write two entries with the same ``seq``/``prev_hash``. Each append is flushed
and fsynced before the lock is released.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None
    import msvcrt

GENESIS = "0" * 64


class LedgerError(RuntimeError):
    """The ledger file is damaged: it cannot be parsed, or must not be appended to."""


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@contextlib.contextmanager
def _exclusive(lock_path: Path):
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:  # pragma: no cover - Windows
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        yield
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            else:  # pragma: no cover - Windows
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(fd)


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.name + ".lock")

    def entries(self) -> list[dict]:
        """Parsed entries, oldest first. Raises LedgerError unless every line is a JSON object."""
        if not self.path.exists():
            return []
        try:
            lines = self.path.read_text().splitlines()
        except UnicodeDecodeError as e:
            raise LedgerError(f"{self.path}: not a text file ({e.reason} at byte {e.start})") from None
        entries = []
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                raise LedgerError(f"{self.path}: line {number} is not valid JSON") from None
            if not isinstance(entry, dict):
                raise LedgerError(f"{self.path}: line {number} is not a ledger entry (expected a JSON object)")
            entries.append(entry)
        return entries

    def _check_tail(self) -> None:
        """Refuse to append after a torn write (crash mid-line); appending would fuse two records."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        with open(self.path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                raise LedgerError(
                    f"{self.path}: last entry is incomplete (interrupted write); "
                    "inspect the file and remove the partial final line before continuing"
                )

    def append(self, record: dict) -> dict:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with _exclusive(self.lock_path):
            self._check_tail()
            entries = self.entries()
            entry = dict(record)
            entry["seq"] = len(entries)
            entry["prev_hash"] = entries[-1]["entry_hash"] if entries else GENESIS
            entry["entry_hash"] = _digest(entry)
            line = (json.dumps(entry, sort_keys=True) + "\n").encode()
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                view = memoryview(line)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        try:
            entries = self.entries()
        except LedgerError as e:
            return False, str(e)
        for i, e in enumerate(entries):
            if e.get("seq") != i:
                return False, f"entry {i}: sequence mismatch"
            if e.get("prev_hash") != prev:
                return False, f"entry {i}: chain broken"
            if _digest(e) != e.get("entry_hash"):
                return False, f"entry {i}: contents altered"
            prev = e["entry_hash"]
        return True, f"{len(entries)} entries verified"
