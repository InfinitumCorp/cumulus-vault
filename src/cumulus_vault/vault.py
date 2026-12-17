"""Backup, restore and verification workflows."""
from __future__ import annotations

import contextlib
import hashlib
import math
import os
import shutil
import tarfile
import tempfile
import time
import warnings
from pathlib import Path

from . import anchor, crypto
from .ledger import Ledger, LedgerError, is_int, unusable_field
from .storage import Backend, StorageError


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# Members the "data" filter rejects that are safe to leave out: nothing is written for them.
# Anything else it rejects (e.g. path traversal) still aborts the whole restore.
_SKIPPABLE = (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError, tarfile.SpecialFileError)
_MAX_RECORDED_SKIPS = 20


def _restore_filter(skipped: list[str]):
    """``data`` extraction filter that skips unsafe links/special files instead of aborting.

    The names of skipped members are appended to ``skipped``.
    """

    def _filter(member: tarfile.TarInfo, dest_path: str) -> tarfile.TarInfo | None:
        if member.islnk() and member.linkname in skipped:  # hardlink to something left out
            skipped.append(member.name)
            return None
        try:
            return tarfile.data_filter(member, dest_path)
        except _SKIPPABLE:
            skipped.append(member.name)
            return None

    return _filter


def _file_id(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _archive_name(source: Path) -> str:
    """Top-level name of ``source`` inside the archive.

    ``.`` has no name of its own and ``..`` would be rejected as path traversal on restore,
    so both take the name of the directory they point to.
    """
    return source.resolve().name if source.name in ("", "..") else source.name


def _is_pruned(entry: dict, pruned: set[int]) -> bool:
    seq = entry.get("seq")
    return is_int(seq) and seq in pruned


def _remove_tree(path: Path) -> None:
    """Remove a staging directory this module created (never user data)."""
    shutil.rmtree(path, ignore_errors=True)


class Vault:
    """A vault lives in a directory holding the key file and the hash-chained ledger."""

    def __init__(self, home: Path, backend: Backend):
        self.home = Path(home)
        self.backend = backend
        self.key_path = self.home / "vault.key"
        self.retired_dir = self.home / "retired-keys"
        self.ledger = Ledger(self.home / "ledger.jsonl")

    # --- keys -------------------------------------------------------------
    def init(self) -> Path:
        return self._install_key(crypto.generate_key())

    def import_master_key(self, master: bytes) -> Path:
        """Install an externally supplied 64-byte inf512 master key."""
        self._check_master(master)
        return self._install_key(master)

    def rotate_master_key(self, master: bytes) -> Path | None:
        """Make `master` the vault key, keeping the previous key so old backups stay restorable.

        Returns where the previous key was archived, or None if there was nothing to archive.
        """
        self._check_master(master)
        if not self.key_path.exists():
            self._install_key(master)
            return None
        old = self.key_path.read_bytes()
        if old == master:
            return None
        self.retired_dir.mkdir(mode=0o700, exist_ok=True)
        archived = self.retired_dir / f"vault-{time.time_ns()}.key"
        self._write_private(archived, old)
        staged = self.home / f"vault.key.{os.getpid()}.new"
        self._write_private(staged, master)
        try:
            os.replace(staged, self.key_path)  # atomic: the vault is never left without a key
        except BaseException:
            with contextlib.suppress(OSError):
                staged.unlink()
            raise
        return archived

    @staticmethod
    def _check_master(master: bytes) -> None:
        if len(master) != crypto.MASTER_LEN:
            raise ValueError(f"master key must be exactly {crypto.MASTER_LEN} bytes")

    def _install_key(self, key: bytes) -> Path:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self._write_private(self.key_path, key)
        except FileExistsError:
            raise FileExistsError(f"key already exists: {self.key_path}") from None
        return self.key_path

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        """Create a new owner-only file. It is never readable by others, even briefly.

        If the write does not finish (disk full, interrupt), the file is removed again.
        """
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # never an existing file
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(path)
            raise

    def _retired_keys(self) -> list[bytes]:
        return [p.read_bytes() for p in sorted(self.retired_dir.glob("*.key"), reverse=True)]

    def _key(self) -> bytes:
        key = self.key_path.read_bytes()
        if len(key) not in (32, 64):
            warnings.warn(
                f"vault key at {self.key_path} is {len(key)} bytes; expected 32 (legacy) "
                "or 64 (inf512-v1). New backups may fail.",
                stacklevel=2,
            )
        return key

    # --- backup -----------------------------------------------------------
    def _protected_ids(self) -> frozenset[tuple[int, int]]:
        """Identities of the key files and local store, which must never go into a backup.

        Matching by device/inode also catches hardlinks and the targets of symlinked keys.
        """
        paths = [
            self.key_path,
            *self.home.glob("vault.key.*.new"),  # left behind by an interrupted rotation
            self.retired_dir,
            *self.retired_dir.glob("*"),
            self.home / "store",
        ]
        root = getattr(self.backend, "root", None)
        if root is not None:
            paths.append(root)
        ids = set()
        for path in paths:
            for stat in (os.stat, os.lstat):
                try:
                    ids.add(_file_id(stat(path)))
                except OSError:
                    pass
        return frozenset(ids)

    def backup(self, source: Path, label: str | None = None) -> dict:
        """Archive ``source``, encrypt it and store it. No plaintext copy is written to disk.

        The tar stream is produced twice: once only to measure it (the archive header needs the
        chunk count) and once straight into the encryptor. If the source changes size enough
        between the passes to alter that count, the backup fails and nothing is recorded.

        A ``source`` that is itself a symlink is followed. Links and special files inside it that
        ``restore`` will refuse to recreate are listed in the entry's ``restore_skips``.

        The vault's key files and local store are left out if ``source`` contains them (listed in
        ``excluded_vault_files``); a ``source`` that is, or is inside, one of them is refused.

        A ledger that cannot take a new entry fails the backup before anything is stored. If
        recording still fails after the archive is stored, the error names its ref.
        """
        source = Path(source)
        key = self._key()
        if source.exists() and not (source.is_file() or source.is_dir()):
            raise ValueError(f"{source} is not a regular file or directory")
        protected = self._protected_ids()
        resolved = source.resolve()
        for path in (resolved, *resolved.parents):
            if path.exists() and _file_id(path.stat()) in protected:
                raise ValueError(f"refusing to back up {source}: it is the vault's key or store")
        self.ledger.check_appendable()  # an archive that cannot be recorded is lost (and paid for)
        counter = crypto.ByteCounter()
        counter.protected = protected
        self._write_tar(source, counter)
        with tempfile.TemporaryDirectory() as td:
            enc_path = Path(td) / "payload.cvault"
            try:
                with open(enc_path, "wb") as dst:
                    writer = crypto.EncryptWriter(key, dst, counter.size)
                    writer.protected = protected
                    self._write_tar(source, writer)
                    plain_sha = writer.finish()
            except crypto.SourceChangedError as e:
                raise RuntimeError(f"{source} changed during backup ({e}); nothing was stored, try again") from e
            enc_sha = _sha256_file(enc_path)
            skips = writer.restore_skips
            excluded = writer.excluded
            ref = self.backend.put(enc_path)
            size = enc_path.stat().st_size
        record = {
            "type": "backup",
            "label": label or _archive_name(source),
            "source": str(source.resolve()),
            "backend": self.backend.name,
            "ref": ref,
            "plaintext_sha256": plain_sha,
            "encrypted_bytes": size,
            "encrypted_sha256": enc_sha,
            "created_at": int(time.time()),
            **({"restore_skips": skips[:_MAX_RECORDED_SKIPS], "restore_skips_total": len(skips)} if skips else {}),
            **({"excluded_vault_files": excluded[:_MAX_RECORDED_SKIPS],
                "excluded_vault_files_total": len(excluded)} if excluded else {}),
        }
        try:
            return self.ledger.append(record)
        except (LedgerError, OSError) as e:
            raise RuntimeError(
                f"the encrypted archive was stored on {self.backend.name} as {ref}, "
                f"but could not be recorded in the ledger: {e}"
            ) from e

    @staticmethod
    def _write_tar(source: Path, sink) -> None:
        """Tar ``source`` into ``sink``, leaving out anything identified by ``sink.protected``.

        Sets ``sink.excluded`` to what was left out here and ``sink.restore_skips`` to what
        restore will leave out.
        """
        sink.restore_skips = skips = []
        sink.excluded = excluded = []
        protected = getattr(sink, "protected", frozenset())
        check = _restore_filter(skips)
        name = _archive_name(source)
        # tar.add stores a symlink as a link: follow a symlinked source, keeping its name.
        root = source.resolve() if source.is_symlink() else source

        def _note(member: tarfile.TarInfo) -> tarfile.TarInfo | None:
            rel = member.name[len(name):].lstrip("/")
            try:
                st = os.lstat(os.path.join(root, rel) if rel else root)
            except OSError:
                st = None
            if st is not None and _file_id(st) in protected:
                excluded.append(member.name)
                return None  # not archived; a directory is not descended into
            check(member, os.path.abspath(os.sep + "cvault-restore-check"))
            return member  # still archived; only reported

        with tarfile.open(fileobj=sink, mode="w|") as tar:
            tar.add(root, arcname=name, filter=_note)

    # --- restore ----------------------------------------------------------
    def _pruned_seqs(self, entries: list[dict] | None = None) -> set[int]:
        entries = self.ledger.entries() if entries is None else entries
        lists = [e.get("pruned") for e in entries if e.get("type") == "prune"]
        # damaged values are ignored here (Ledger.verify reports them) so restores still work
        return {s for found in lists if isinstance(found, list) for s in found if is_int(s)}

    def live_backups(self) -> list[dict]:
        """Backup entries that have not been pruned, oldest first."""
        entries = self.ledger.entries()
        pruned = self._pruned_seqs(entries)
        return [e for e in entries if e.get("type") == "backup" and not _is_pruned(e, pruned)]

    def _find(self, seq: int | None) -> dict:
        entries = self.ledger.entries()
        backups = [e for e in entries if e.get("type") == "backup"]
        pruned = self._pruned_seqs(entries)
        if seq is not None and seq in pruned:
            raise LookupError(f"backup {seq} was pruned")
        backups = [e for e in backups if not _is_pruned(e, pruned)]
        if not backups:
            raise LookupError("no backups recorded")
        if seq is None:
            return backups[-1]
        for e in backups:
            if e.get("seq") == seq:
                return e
        raise LookupError(f"no backup with seq {seq}")

    # --- retention --------------------------------------------------------
    def prune(
        self,
        keep_last: int | None = None,
        apply: bool = False,
        *,
        keep_within_days: float | None = None,
        now: float | None = None,
    ) -> dict:
        """Retention: drop live backups outside the policy.

        A backup is kept if it is one of the newest ``keep_last`` backups, OR it was created
        within the last ``keep_within_days`` days (relative to ``now``, default: current time).
        At least one rule must be given. The newest backup is always kept, and so is any backup
        without a usable ``created_at`` timestamp (it is never dropped by guesswork).

        Dry run by default: returns the plan without changing anything. With ``apply`` the
        decision is first appended to the hash-chained ledger as a ``prune`` entry (so it is
        tamper-evident and restore/verify skip those backups), then each backend object no
        kept backup still references is retired. LocalBackend moves objects to
        ``store/pruned/``; nothing is deleted. Refuses to run on a ledger that fails to verify
        or no longer matches an anchor file.
        """
        if keep_last is None and keep_within_days is None:
            raise ValueError("give keep_last and/or keep_within_days")
        if keep_last is not None and (
            not isinstance(keep_last, int) or isinstance(keep_last, bool) or keep_last < 1
        ):
            raise ValueError("keep_last must be an integer >= 1 (the newest backup is always kept)")
        if keep_within_days is not None and (
            not isinstance(keep_within_days, (int, float))
            or isinstance(keep_within_days, bool)
            or not math.isfinite(keep_within_days)
            or keep_within_days <= 0
        ):
            raise ValueError("keep_within_days must be a finite number > 0")
        ok, msg = self.ledger.verify()
        if not ok:
            raise RuntimeError(f"ledger check failed: {msg}; refusing to prune")
        # a truncated or rewritten ledger can chain correctly and would retire the wrong objects
        bad = anchor.mismatches(self.ledger.entries(), self.home / "anchors")
        if bad:
            raise RuntimeError(
                f"anchor files do not match the ledger ({', '.join(bad)}); refusing to prune, run `cvault status`"
            )
        live = self.live_backups()
        n_keep = max(1, keep_last or 0)
        cutoff = None
        if keep_within_days is not None:
            cutoff = (time.time() if now is None else now) - keep_within_days * 86400

        def _kept(i: int, e: dict) -> bool:
            if i >= len(live) - n_keep:
                return True
            if cutoff is None:
                return False
            ts = e.get("created_at")
            if not isinstance(ts, (int, float)) or isinstance(ts, bool):
                return True  # no trustworthy timestamp: never drop it on a time rule
            return ts >= cutoff

        keep = [e for i, e in enumerate(live) if _kept(i, e)]
        drop = [e for i, e in enumerate(live) if not _kept(i, e)]
        plan = {
            "keep": [e["seq"] for e in keep],
            "prune": [e["seq"] for e in drop],
            "applied": False,
        }
        if not apply:
            return plan
        if drop:
            self._record_prune(plan["prune"], keep_last, keep_within_days)
            plan["applied"] = True
        # also covers objects an earlier prune recorded but could not move
        self._retire_pruned(plan)
        return plan

    def _record_prune(self, seqs: list[int], keep_last: int | None, keep_within_days: float | None) -> None:
        self.ledger.append({
            "type": "prune",
            "pruned": seqs,
            **({"keep_last": keep_last} if keep_last is not None else {}),
            **({"keep_within_days": keep_within_days} if keep_within_days is not None else {}),
            "created_at": int(time.time()),
        })

    def _retire_pruned(self, plan: dict) -> None:
        """Retire the objects of pruned backups that no live backup references.

        One failure does not stop the rest. Adds ``retired_objects`` (seqs moved now) to
        ``plan``, plus ``retire_failed`` and ``retire_errors`` if any object could not be moved.
        """
        retired, failed = [], {}
        for e in self._retirable(self.ledger.entries()):
            try:
                if self.backend.retire(e["ref"]):
                    retired.append(e["seq"])
            except (OSError, StorageError) as exc:
                failed[e["seq"]] = str(exc)
        if plan["applied"] or retired or failed:
            plan["retired_objects"] = retired
        if failed:
            plan.update(retire_failed=list(failed), retire_errors=list(failed.values()))

    def _retirable(self, entries: list[dict]) -> list[dict]:
        """Pruned backups on this backend whose object no live backup references."""
        pruned = self._pruned_seqs(entries)
        backups = [e for e in entries if e.get("type") == "backup"]
        # status may pass a damaged ledger: a ref that is not text can be neither compared nor moved
        ours = [e for e in backups if e.get("backend") == self.backend.name and isinstance(e.get("ref"), str)]
        still_used = {e["ref"] for e in ours if not _is_pruned(e, pruned)}
        return [e for e in ours if _is_pruned(e, pruned) and e["ref"] not in still_used]

    def _unretired(self, entries: list[dict]) -> list[int]:
        """Seqs of pruned backups whose objects are still in active storage."""
        left = []
        for e in self._retirable(entries):
            try:
                if self.backend.is_active(e["ref"]):
                    left.append(e["seq"])
            except (OSError, StorageError):
                pass  # an invalid ref is reported by the ledger check
        return left

    def _fetch_checked(self, entry: dict, td: Path) -> tuple[Path, bytes, str, bool]:
        """Fetch a backup and authenticate all of it without writing any plaintext.

        Returns the ciphertext path, the key that opens it, the plaintext digest and whether
        that key is a retired one.
        """
        # "backend" is not needed to read a backup, so its absence does not block a restore
        field = unusable_field(entry, ("ref", "plaintext_sha256"))
        if field:
            raise LedgerError(f"backup {entry.get('seq')}: ledger entry has a missing or invalid field {field!r}")
        enc = td / "fetched.cvault"
        self.backend.get(entry["ref"], enc, max_bytes=entry.get("encrypted_bytes"))
        self._check_ciphertext(entry, enc)
        first_error: Exception | None = None
        for i, key in enumerate([self._key(), *self._retired_keys()]):
            try:
                with open(enc, "rb") as src:
                    sha = crypto.decrypt_stream(key, src, crypto.ByteCounter())
                return enc, key, sha, i > 0
            except (crypto.DecryptionError, ValueError) as e:
                first_error = first_error or e
        raise first_error

    @staticmethod
    def _check_ciphertext(entry: dict, enc: Path) -> None:
        """Reject fetched ciphertext that differs from what was uploaded, whatever the backend.

        Entries written before ``encrypted_sha256`` existed are only size-checked.
        """
        size = entry.get("encrypted_bytes")
        if size is not None and enc.stat().st_size != size:
            raise StorageError(
                f"backup {entry.get('seq')}: fetched {enc.stat().st_size} bytes, ledger recorded {size}"
            )
        expected = entry.get("encrypted_sha256")
        if expected is not None and _sha256_file(enc) != expected:
            raise StorageError(f"backup {entry.get('seq')}: fetched ciphertext does not match the ledger digest")

    def restore(self, dest: Path, seq: int | None = None, overwrite: bool = False) -> dict:
        """Restore a backup into ``dest``.

        The whole archive is authenticated and checked against the ledger digest before
        anything is extracted, and the tar is decrypted on the fly (never written to disk).
        It is extracted into a staging directory next to ``dest`` (same filesystem)
        and only moved into place once extraction fully succeeded, so a failed or interrupted
        restore never leaves a partial tree in ``dest``. If moving into place fails or is
        interrupted, the moves already made are undone. Existing paths in ``dest`` are not
        touched unless ``overwrite`` is set; replaced paths are then kept under
        ``dest/.cvault-replaced-<ns>/`` rather than deleted.

        Symlinks that are absolute or point outside the restore, and special files, are not
        recreated; the returned entry lists them under ``skipped``.

        Staging directories already in ``dest`` (left by a restore that was killed, so they
        may hold decrypted data) are listed under ``stale_staging``. They are not removed,
        because one may belong to a restore that is still running.

        A ledger that fails its hash-chain check, or no longer matches an anchor file, does not
        block the restore; the reasons are listed under ``history_warnings``.
        """
        entry = self._find(seq)
        dest = Path(dest)
        with tempfile.TemporaryDirectory() as td:
            enc, key, sha, _ = self._fetch_checked(entry, Path(td))
            if sha != entry["plaintext_sha256"]:
                raise crypto.DecryptionError("restored data does not match the recorded digest")
            dest.mkdir(parents=True, exist_ok=True)
            stale = sorted(str(p) for p in dest.glob(".cvault-restore-*") if p.is_dir() and not p.is_symlink())
            staging = Path(tempfile.mkdtemp(prefix=".cvault-restore-", dir=dest))
            try:
                with open(enc, "rb") as src, tarfile.open(fileobj=crypto.DecryptReader(key, src), mode="r:") as tar:
                    skipped: list[str] = []
                    tar.extractall(staging, filter=_restore_filter(skipped))  # blocks path traversal
                self._move_into_place(staging, dest, overwrite)
            finally:
                if staging.exists():
                    _remove_tree(staging)
        extra = {"skipped": skipped, "stale_staging": stale, "history_warnings": self._history_problems()}
        return {**entry, **{k: found for k, found in extra.items() if found}}

    def _history_problems(self) -> list[str]:
        """Offline checks of the ledger itself, for callers that carry on despite a failure."""
        problems = []
        ok, msg = self.ledger.verify()
        if not ok:
            problems.append(f"ledger check failed: {msg}")
        try:
            bad = anchor.mismatches(self.ledger.entries(), self.home / "anchors")
        except (LedgerError, OSError) as e:
            problems.append(f"could not check the anchor files: {e}")
        else:
            if bad:
                problems.append(f"anchor files do not match the ledger ({', '.join(bad)})")
        return problems

    @staticmethod
    def _move_into_place(staging: Path, dest: Path, overwrite: bool) -> None:
        names = sorted(p.name for p in staging.iterdir())
        clashes = [n for n in names if os.path.lexists(dest / n)]
        if clashes and not overwrite:
            raise FileExistsError(
                f"restore would overwrite existing paths in {dest}: {', '.join(clashes)} "
                "(choose an empty destination or pass overwrite/--force)"
            )
        moves: list[tuple[Path, Path]] = []

        def _move(src: Path, dst: Path) -> None:
            moves.append((src, dst))  # noted first: a signal can arrive just after the rename
            os.replace(src, dst)

        keep = None
        try:
            if clashes:
                keep = dest / f".cvault-replaced-{time.time_ns()}"
                keep.mkdir(mode=0o700)
                for n in clashes:
                    _move(dest / n, keep / n)
            for n in names:
                _move(staging / n, dest / n)
        except BaseException as e:
            for src, dst in reversed(moves):
                # undo only moves that happened, and never onto something still in the way
                if os.path.lexists(dst) and not os.path.lexists(src):
                    with contextlib.suppress(OSError):
                        os.replace(dst, src)
            if keep is not None:
                try:
                    keep.rmdir()  # succeeds only once everything is back
                except FileNotFoundError:
                    pass
                except OSError:
                    raise RuntimeError(
                        f"restore failed ({e}) and not every replaced path could be put back; "
                        f"the originals left are in {keep}"
                    ) from e
            raise

    # --- status -------------------------------------------------------------
    def status(self) -> dict:
        """Read-only health summary of the vault. Never reads key material or contacts the backend.

        ``problems`` lists anything that needs attention: a missing key, a key file other users
        can access, a ledger that fails its hash-chain check (or cannot be parsed), anchor files
        that no longer match the ledger, proofs without a usable timestamp, objects of pruned backups
        still in the active local store, or a most recent verification that failed. An empty list means healthy.
        """
        problems: list[str] = []
        key: dict = {"present": self.key_path.exists()}
        if key["present"]:
            st = self.key_path.stat()
            key["format"] = {64: "inf512-v1", 32: "legacy-256"}.get(st.st_size, f"unexpected ({st.st_size} bytes)")
            key["mode"] = oct(st.st_mode & 0o777)
            if st.st_size not in (32, 64):
                problems.append(f"key file is {st.st_size} bytes; expected 32 or 64")
            if os.name == "posix" and st.st_mode & 0o077:
                problems.append(f"key file {self.key_path} is accessible by group/others ({key['mode']}); run chmod 600")
        else:
            problems.append("no vault key (run `cvault init` or `cvault master-env`)")
        key["retired"] = len(list(self.retired_dir.glob("*.key"))) if self.retired_dir.is_dir() else 0

        result: dict = {"home": str(self.home), "backend": self.backend.name, "key": key}
        readable = True
        try:
            entries = self.ledger.entries()
            ok, msg = self.ledger.verify()
        except (LedgerError, OSError) as e:  # damaged or unreadable file
            entries, ok, msg = [], False, f"ledger unreadable: {e}"
            readable = False
        result["ledger"] = {"ok": ok, "detail": msg, "entries": len(entries)}
        if not ok:
            problems.append(f"ledger check failed: {msg}")
        elif readable:
            # a chain that verifies can still refuse new entries: backup, verify and prune would fail
            try:
                appendable = self.ledger.tail_problem()
                if appendable is None and self.ledger.path.exists() and not os.access(self.ledger.path, os.W_OK):
                    appendable = f"{self.ledger.path}: not writable by this user"
            except OSError as e:
                appendable = f"{self.ledger.path}: {e}"
            result["ledger"]["append_error"] = appendable
            if appendable:
                problems.append(f"ledger cannot take new entries (backup, verify and prune will fail): {appendable}")

        pruned = self._pruned_seqs(entries)
        backups = [e for e in entries if e.get("type") == "backup"]
        live = [e for e in backups if not _is_pruned(e, pruned)]
        result["backups"] = {
            "live": len(live),
            "pruned": len(backups) - len(live),
            "live_encrypted_bytes": sum(e["encrypted_bytes"] for e in live if is_int(e.get("encrypted_bytes"))),
            "latest": None,
            "pruned_not_retired": self._unretired(entries),
        }
        if result["backups"]["pruned_not_retired"]:
            names = ", ".join(f"#{n}" for n in result["backups"]["pruned_not_retired"])
            problems.append(
                f"objects of pruned backup(s) {names} are still in the active store; re-run `cvault prune` "
                "with your retention rule and --apply to move them"
            )
        if live:
            last = live[-1]
            result["backups"]["latest"] = {
                k: last.get(k) for k in ("seq", "label", "backend", "created_at", "encrypted_bytes")
            }

        verifies = [e for e in entries if e.get("type") == "verify"]
        result["last_verify"] = None
        if verifies:
            r = verifies[-1].get("result")
            r = r if isinstance(r, dict) else {}
            result["last_verify"] = {
                "seq": verifies[-1].get("seq"),
                "created_at": verifies[-1].get("created_at"),
                "backup_seq": r.get("backup_seq"),
                "restore_ok": bool(r.get("restore_ok")),
            }
            if not r.get("restore_ok"):
                problems.append(f"last verification (ledger entry {verifies[-1].get('seq')}) failed")
        anchors = self.home / "anchors"
        result["anchors"] = len(list(anchors.glob("*.ots"))) if anchors.is_dir() else 0
        # an unreadable ledger is already a problem and gives nothing to compare against
        result["anchor_mismatches"] = anchor.mismatches(entries, anchors) if readable else []
        if result["anchor_mismatches"]:
            problems.append(
                f"anchor files do not match the ledger ({', '.join(result['anchor_mismatches'])}): the ledger "
                f"was rewritten or truncated, or the files were damaged; keep {anchors} as evidence"
            )
        # a proof that also mismatches the ledger is already reported above
        result["anchor_damaged_proofs"] = [
            n for n in anchor.damaged_proofs(anchors) if n not in result["anchor_mismatches"]
        ]
        if result["anchor_damaged_proofs"]:
            problems.append(
                f"proof(s) with no usable calendar timestamp ({', '.join(result['anchor_damaged_proofs'])}): "
                f"they prove nothing; move them out of {anchors}, then run `cvault anchor`"
            )
        result["problems"] = problems
        result["healthy"] = not problems
        return result

    # --- verification -----------------------------------------------------
    def verify(self, seq: int | None = None, record: bool = True) -> dict:
        """Check the ledger and anchors, test-restore a backup and log the outcome.

        If the outcome cannot be written to the ledger it is still returned, with the reason
        under ``record_error``.
        """
        ok_chain, msg = self.ledger.verify()
        result = {"ledger_ok": ok_chain, "ledger": msg}
        # a rewritten or truncated ledger can still chain correctly; the anchors show it
        try:
            result["anchor_mismatches"] = anchor.mismatches(self.ledger.entries(), self.home / "anchors")
        except (LedgerError, OSError) as e:
            result["anchor_error"] = str(e)
        try:
            entry = self._find(seq)
            with tempfile.TemporaryDirectory() as td:
                _, _, sha, retired = self._fetch_checked(entry, Path(td))
            if retired:
                result["used_retired_key"] = True
            if entry.get("restore_skips_total"):
                result["restore_skips_total"] = entry["restore_skips_total"]
            backup_seq = entry.get("seq") if is_int(entry.get("seq")) else None
            result.update(restore_ok=sha == entry["plaintext_sha256"], backup_seq=backup_seq)
        except Exception as e:  # noqa: BLE001 - report any failure as a failed check
            result.update(restore_ok=False, error=str(e))
        if record and ok_chain:
            try:
                self.ledger.append({"type": "verify", "result": dict(result), "created_at": int(time.time())})
            except (LedgerError, OSError) as e:
                result["record_error"] = str(e)
        return result
