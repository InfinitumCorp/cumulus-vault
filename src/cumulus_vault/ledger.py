"""Append-only, hash-chained backup log. Any edit, deletion or reordering breaks the chain."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path

try:  # POSIX advisory locking; absent on Windows, where we fall back to none.
    import fcntl
except ImportError:  # pragma: no cover - exercised on Windows only
    fcntl = None

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Ledger:
    def __init__(self, path: Path):
        self.path = Path(path)

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    @contextlib.contextmanager
    def _lock(self):
        """Serialise concurrent appends (e.g. two ``cvault backup`` processes).

        Without the lock both readers can observe the same length and write the
        same ``seq``/``prev_hash``, permanently breaking the chain."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".lock"), "a+b") as lf:
            if fcntl is not None:
                fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lf, fcntl.LOCK_UN)

    def append(self, record: dict) -> dict:
        with self._lock():
            entries = self.entries()
            entry = dict(record)
            entry["seq"] = len(entries)
            entry["prev_hash"] = entries[-1]["entry_hash"] if entries else GENESIS
            entry["entry_hash"] = _digest(entry)
            # Single O_APPEND write: the bytes land atomically even if a reader
            # is not holding the lock.
            data = (json.dumps(entry, sort_keys=True) + "\n").encode()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
            finally:
                os.close(fd)
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS
        for i, e in enumerate(self.entries()):
            if e.get("seq") != i:
                return False, f"entry {i}: sequence mismatch"
            if e.get("prev_hash") != prev:
                return False, f"entry {i}: chain broken"
            if _digest(e) != e.get("entry_hash"):
                return False, f"entry {i}: contents altered"
            prev = e["entry_hash"]
        return True, f"{len(self.entries())} entries verified"
