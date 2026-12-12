"""Storage backends: a local directory (testing/offline) and Filecoin via Lighthouse."""
from __future__ import annotations

import hashlib
import os
import re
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

    def get(self, ref: str, dest: Path) -> None:
        raise NotImplementedError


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

    def get(self, ref: str, dest: Path) -> None:
        """Copy object `ref` to `dest`, verifying its content still hashes to `ref`."""
        src_path = self._object_path(ref)
        digest = hashlib.sha256()
        with open(src_path, "rb") as src, open(dest, "wb") as out:
            for chunk in iter(lambda: src.read(_CHUNK), b""):
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != ref:
            raise StorageError(f"stored object {ref} is corrupt (content hash mismatch)")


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
            r = requests.post(
                self.UPLOAD,
                headers={"Authorization": f"Bearer {self.api_key}"},
                files={"file": (Path(path).name, f)},
                timeout=self.timeout,
            )
        r.raise_for_status()
        return r.json()["Hash"]

    def get(self, ref: str, dest: Path) -> None:
        if not isinstance(ref, str) or not _CID.fullmatch(ref):
            raise StorageError(f"invalid CID: {ref!r}")
        with requests.get(self.GATEWAY + ref, stream=True, timeout=self.timeout) as r:
            r.raise_for_status()
            with open(dest, "wb") as out:
                for chunk in r.iter_content(1 << 20):
                    out.write(chunk)


def make_backend(kind: str, local_root: Path) -> Backend:
    if kind == "local":
        return LocalBackend(local_root)
    if kind == "lighthouse":
        return LighthouseBackend()
    raise ValueError(f"unknown backend: {kind}")
