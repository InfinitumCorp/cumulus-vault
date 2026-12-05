"""Backup, restore and verification workflows."""
from __future__ import annotations

import contextlib
import os
import tarfile
import tempfile
import time
from pathlib import Path

from . import crypto
from .ledger import Ledger
from .storage import Backend


def _extract(tar: tarfile.TarFile, dest: Path) -> None:
    """Safely extract a backup archive on every supported Python version.

    The ``tar.extractall(..., filter="data")`` keyword and tarfile's
    path-traversal hardening only exist on Python 3.12+; ``requires-python`` is
    ``>=3.10`` and CI runs 3.10/3.12, where the keyword raises TypeError and the
    stdlib does not check for ``..`` or absolute paths at all. So we do our own
    safety pass that is correct on every version: refuse any member whose
    resolved path escapes the destination and drop symlinks/hardlinks/devices
    (special files) entirely.
    """
    dest = Path(dest).resolve()
    for member in tar.getmembers():
        # Refuse any path that resolves outside the destination. This has to
        # cover *every* member type, not just regular files: a directory entry
        # such as ``../../etc`` would otherwise be created outside ``dest`` on
        # interpreters where the stdlib performs no filtering at all.
        target = (dest / member.name).resolve()
        try:
            target.relative_to(dest)
        except ValueError:
            raise ValueError(f"unsafe path in archive: {member.name!r}")
        # ``isreg``/``isdir`` cover the legacy contiguous type and GNU sparse
        # files too; the previous type tuple silently dropped those regular
        # files instead of restoring them.
        if member.isreg() or member.isdir():
            tar.extract(member, dest)
        # Anything else (symlinks, hardlinks, devices, fifos, sockets) is
        # blocked ("data" filter).


class Vault:
    """A vault lives in a directory holding the key file and the hash-chained ledger."""

    def __init__(self, home: Path, backend: Backend):
        self.home = Path(home)
        self.backend = backend
        self.key_path = self.home / "vault.key"
        self.ledger = Ledger(self.home / "ledger.jsonl")

    # --- keys -------------------------------------------------------------
    def init(self) -> Path:
        self.home.mkdir(parents=True, exist_ok=True)
        # O_EXCL closes the check-then-write race: two concurrent ``init`` runs
        # can no longer both "succeed" and leave one backup encrypted under a
        # key that was then overwritten by the other.
        try:
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise FileExistsError(f"key already exists: {self.key_path}") from None
        try:
            try:
                # A single os.write can be short (signals, edge cases); a short
                # key file would make every later backup fail in the cipher.
                view = memoryview(crypto.generate_key())
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            # Don't leave a truncated key behind that a retry would treat as an
            # existing (but unusable) vault.
            with contextlib.suppress(FileNotFoundError):
                os.unlink(self.key_path)
            raise
        return self.key_path

    def _key(self) -> bytes:
        key = self.key_path.read_bytes()
        if len(key) != 32:
            raise ValueError(
                f"corrupt vault key (expected 32 bytes, got {len(key)}): {self.key_path}"
            )
        return key

    # --- backup -----------------------------------------------------------
    def backup(self, source: Path, label: str | None = None) -> dict:
        source = Path(source)
        # ``.`` has an empty name and ``..`` would be archived literally as
        # ``..``, which resolves outside the restore destination and is then
        # rejected as unsafe. Use a concrete directory name for both.
        arcname = source.name
        if not arcname or arcname in (".", ".."):
            # A filesystem root resolves to an empty name too; "root" keeps the
            # archive free of absolute and empty member names.
            arcname = source.resolve().name or "root"
        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "payload.tar"
            with tarfile.open(tar_path, "w") as tar:
                tar.add(source, arcname=arcname)
            enc_path = Path(td) / "payload.cvault"
            with open(tar_path, "rb") as src, open(enc_path, "wb") as dst:
                plain_sha = crypto.encrypt_stream(self._key(), src, dst)
            ref = self.backend.put(enc_path)
            size = enc_path.stat().st_size
        return self.ledger.append({
            "type": "backup",
            "label": label or arcname or "root",
            "source": str(source.resolve()),
            "backend": self.backend.name,
            "ref": ref,
            "plaintext_sha256": plain_sha,
            "encrypted_bytes": size,
            "created_at": int(time.time()),
        })

    # --- restore ----------------------------------------------------------
    def _find(self, seq: int | None) -> dict:
        backups = [
            e for e in self.ledger.entries()
            if isinstance(e, dict) and e.get("type") == "backup"
        ]
        if not backups:
            raise LookupError("no backups recorded")
        if seq is None:
            return backups[-1]
        for e in backups:
            if e.get("seq") == seq:
                return e
        raise LookupError(f"no backup with seq {seq}")

    def _fetch_plain(self, entry: dict, td: Path) -> tuple[Path, str]:
        enc = td / "fetched.cvault"
        self.backend.get(entry["ref"], enc)
        plain = td / "payload.tar"
        with open(enc, "rb") as src, open(plain, "wb") as dst:
            sha = crypto.decrypt_stream(self._key(), src, dst)
        return plain, sha

    def restore(self, dest: Path, seq: int | None = None) -> dict:
        entry = self._find(seq)
        with tempfile.TemporaryDirectory() as td:
            plain, sha = self._fetch_plain(entry, Path(td))
            if sha != entry["plaintext_sha256"]:
                raise crypto.DecryptionError("restored data does not match the recorded digest")
            Path(dest).mkdir(parents=True, exist_ok=True)
            with tarfile.open(plain) as tar:
                _extract(tar, dest)
        return entry

    # --- verification -----------------------------------------------------
    def verify(self, seq: int | None = None, record: bool = True) -> dict:
        ok_chain, msg = self.ledger.verify()
        result = {"ledger_ok": ok_chain, "ledger": msg}
        try:
            entry = self._find(seq)
            with tempfile.TemporaryDirectory() as td:
                _, sha = self._fetch_plain(entry, Path(td))
            result.update(restore_ok=sha == entry["plaintext_sha256"], backup_seq=entry["seq"])
        except Exception as e:  # noqa: BLE001 - report any failure as a failed check
            result.update(restore_ok=False, error=str(e))
        if record and ok_chain:
            self.ledger.append({"type": "verify", "result": result, "created_at": int(time.time())})
        return result
