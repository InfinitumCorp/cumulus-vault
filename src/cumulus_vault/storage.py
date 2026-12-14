"""Storage backends: a local directory (testing/offline) and Filecoin via Lighthouse."""
from __future__ import annotations

import hashlib
import io
import os
import re
import secrets
import tempfile
from pathlib import Path

import requests

_CHUNK = 1 << 20
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# CIDv0 (base58btc "Qm...") and CIDv1 (multibase, typically base32 "b..."): letters and digits only.
_CID = re.compile(r"[A-Za-z0-9]{10,128}")


class StorageError(Exception):
    """Raised for malformed refs or stored objects that fail integrity checks."""


class Backend:
    name = "base"

    def put(self, path: Path) -> str:
        raise NotImplementedError

    def get(self, ref: str, dest: Path, max_bytes: int | None = None) -> None:
        """Fetch object ``ref`` into ``dest``.

        ``max_bytes`` (the size recorded in the ledger) caps the download so a hostile or broken
        remote cannot fill the disk; exceeding it raises ``StorageError``.
        """
        raise NotImplementedError

    def retire(self, ref: str) -> bool:
        """Take object ``ref`` out of active storage after a prune.

        Returns True if the object was moved aside, False if the backend cannot remove
        objects (e.g. Filecoin deals persist until they expire). Never destroys data.
        """
        return False

    def is_active(self, ref: str) -> bool:
        """Whether ``retire(ref)`` still has something to move. Read-only and offline."""
        return False


def _copy_capped(chunks, dest: Path, max_bytes: int | None, digest=None) -> None:
    """Write ``chunks`` to ``dest`` atomically (temp file + rename), enforcing ``max_bytes``.

    On any failure the temp file is removed and ``dest`` is left untouched.
    """
    dest = Path(dest)
    fd, tmp = tempfile.mkstemp(prefix=".get-", dir=dest.parent)
    try:
        total = 0
        with os.fdopen(fd, "wb") as out:
            for chunk in chunks:
                if not chunk:
                    continue
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise StorageError(f"object larger than the expected {max_bytes} bytes; download aborted")
                if digest is not None:
                    digest.update(chunk)
                out.write(chunk)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


class _MultipartFile:
    """``multipart/form-data`` body holding one file, read from disk as it is sent.

    ``requests``' ``files=`` builds the whole body in memory, which a large backup cannot afford.
    It has a length (so the upload is not chunked) and can seek (so a redirect can resend it).
    """

    def __init__(self, f, filename: str):
        boundary = secrets.token_hex(16)
        name = filename.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")
        head = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        self.content_type = f"multipart/form-data; boundary={boundary}"
        size = os.fstat(f.fileno()).st_size
        self._parts = ((io.BytesIO(head), len(head)), (f, size), (io.BytesIO(tail), len(tail)))
        self._length = len(head) + size + len(tail)
        self._pos = 0

    def __len__(self) -> int:
        return self._length

    def __iter__(self):
        return iter(lambda: self.read(_CHUNK), b"")

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        base = {os.SEEK_SET: 0, os.SEEK_CUR: self._pos, os.SEEK_END: self._length}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        """Return up to ``size`` bytes (at most one chunk), or ``b""`` at the end."""
        if size is None or size < 0:
            size = _CHUNK
        start = 0
        for part, length in self._parts:
            if self._pos < start + length:
                part.seek(self._pos - start)
                data = part.read(min(size, _CHUNK, start + length - self._pos))
                if size and not data:
                    raise StorageError("file shrank while it was being uploaded")
                self._pos += len(data)
                return data
            start += length
        return b""


class LocalBackend(Backend):
    """Content-addressed local store. Useful for tests and air-gapped copies."""

    name = "local"

    def __init__(self, root: Path):
        self.root = Path(root)  # created on first put, so `init` can make the vault dir private

    def _object_path(self, ref: str) -> Path:
        # Refs come from the ledger; never let one escape the store ("../../etc/passwd", abs paths).
        if not isinstance(ref, str) or not _SHA256_HEX.fullmatch(ref):
            raise StorageError(f"invalid local ref: {ref!r}")
        return self.root / ref

    def put(self, path: Path) -> str:
        """Copy `path` into the store, streaming (constant memory) and atomically."""
        self.root.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        fd, tmp = tempfile.mkstemp(prefix=".put-", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                for chunk in iter(lambda: src.read(_CHUNK), b""):
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            ref = digest.hexdigest()
            os.replace(tmp, self.root / ref)
        except BaseException:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            raise
        return ref

    def get(self, ref: str, dest: Path, max_bytes: int | None = None) -> None:
        """Copy object `ref` to `dest`, verifying its content still hashes to `ref`."""
        src_path = self._object_path(ref)
        digest = hashlib.sha256()
        with open(src_path, "rb") as src:
            _copy_capped(iter(lambda: src.read(_CHUNK), b""), dest, max_bytes, digest)
        if digest.hexdigest() != ref:
            Path(dest).unlink(missing_ok=True)
            raise StorageError(f"stored object {ref} is corrupt (content hash mismatch)")

    @property
    def pruned_dir(self) -> Path:
        return self.root / "pruned"

    def retire(self, ref: str) -> bool:
        """Move a pruned object to ``<store>/pruned/`` (same filesystem, atomic). Not deleted."""
        src = self._object_path(ref)
        if not src.exists():
            return False
        self.pruned_dir.mkdir(mode=0o700, exist_ok=True)
        os.replace(src, self.pruned_dir / ref)
        return True

    def is_active(self, ref: str) -> bool:
        return self._object_path(ref).exists()


class LighthouseBackend(Backend):
    """Stores archives on Filecoin through the Lighthouse storage onramp.

    Requires LIGHTHOUSE_API_KEY. Returns the IPFS CID; Lighthouse makes the Filecoin deals.
    """

    name = "lighthouse"
    UPLOAD = "https://node.lighthouse.storage/api/v0/add"
    GATEWAY = "https://gateway.lighthouse.storage/ipfs/"

    def __init__(self, api_key: str | None = None, timeout: int = 600):
        self.api_key = api_key or os.environ.get("LIGHTHOUSE_API_KEY")
        if not self.api_key:
            raise RuntimeError("Set LIGHTHOUSE_API_KEY to use the Filecoin backend")
        self.timeout = timeout

    def put(self, path: Path) -> str:
        with open(path, "rb") as f:
            body = _MultipartFile(f, Path(path).name)
            r = requests.post(
                self.UPLOAD,
                headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": body.content_type},
                data=body,
                timeout=self.timeout,
            )
        r.raise_for_status()
        # The CID goes straight into the ledger and later into a gateway URL: never trust it blindly.
        try:
            body = r.json()
        except ValueError as e:
            raise StorageError("Lighthouse upload returned a non-JSON response") from e
        cid = body.get("Hash") if isinstance(body, dict) else None
        if not isinstance(cid, str) or not _CID.fullmatch(cid):
            raise StorageError(f"Lighthouse upload returned no valid CID: {cid!r}")
        size = body.get("Size")
        if size is not None:
            try:
                size = int(size)
            except (TypeError, ValueError):
                size = None
        # IPFS "Size" includes DAG overhead, so it can only be >= the file size.
        if size is not None and size < Path(path).stat().st_size:
            raise StorageError(
                f"Lighthouse reported {size} bytes stored, smaller than the {Path(path).stat().st_size}-byte upload"
            )
        return cid

    def get(self, ref: str, dest: Path, max_bytes: int | None = None) -> None:
        if not isinstance(ref, str) or not _CID.fullmatch(ref):
            raise StorageError(f"invalid CID: {ref!r}")
        with requests.get(self.GATEWAY + ref, stream=True, timeout=self.timeout) as r:
            r.raise_for_status()
            _copy_capped(r.iter_content(_CHUNK), dest, max_bytes)


def make_backend(kind: str, local_root: Path) -> Backend:
    if kind == "local":
        return LocalBackend(local_root)
    if kind == "lighthouse":
        return LighthouseBackend()
    raise ValueError(f"unknown backend: {kind}")
