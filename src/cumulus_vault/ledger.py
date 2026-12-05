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

    def _drop_torn_tail(self, data: bytes) -> bytes:
        """Drop an unparseable unterminated tail (crash, disk full, a cut
        multi-byte character). A complete record that merely lost its newline
        is kept; it was fully written. Bytes are handled directly because a
        torn character also breaks ``read_text``."""
        cut = data.rfind(b"\n") + 1
        if cut >= len(data) or not data[cut:].strip():
            return data
        try:
            json.loads(data[cut:].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return data[:cut]
        return data

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        data = self._drop_torn_tail(self.path.read_bytes())
        return [
            json.loads(line)
            for line in data.decode("utf-8").split("\n")
            if line.strip()
        ]

    def _repair_tail(self) -> None:
        """Make the file newline-terminated before appending.

        Must be called under the lock, before the new record is written;
        otherwise the record would be concatenated onto the fragment.
        """
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return
        if not data or data.endswith(b"\n"):
            return
        kept = self._drop_torn_tail(data)
        if len(kept) < len(data):
            with open(self.path, "r+b") as f:
                f.truncate(len(kept))
        else:
            with open(self.path, "ab") as f:
                f.write(b"\n")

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
            self._repair_tail()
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
                size = os.fstat(fd).st_size
                try:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(fd, view):]
                    os.fsync(fd)
                except BaseException:
                    # A torn line (disk full, signal) would make every later
                    # ``entries()`` call fail to parse the whole ledger. Drop
                    # the bytes this call added so the chain stays readable.
                    with contextlib.suppress(OSError):
                        os.ftruncate(fd, size)
                    raise
            finally:
                os.close(fd)
        return entry

    def verify(self) -> tuple[bool, str]:
        entries = self.entries()
        prev = GENESIS
        for i, e in enumerate(entries):
            if not isinstance(e, dict):
                return False, f"entry {i}: not an object"
            if e.get("seq") != i:
                return False, f"entry {i}: sequence mismatch"
            if e.get("prev_hash") != prev:
                return False, f"entry {i}: chain broken"
            if _digest(e) != e.get("entry_hash"):
                return False, f"entry {i}: contents altered"
            prev = e["entry_hash"]
        return True, f"{len(entries)} entries verified"
