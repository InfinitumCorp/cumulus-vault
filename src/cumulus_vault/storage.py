"""Storage backends: a local directory (testing/offline) and Filecoin via Lighthouse."""
from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import tempfile
from pathlib import Path

import requests

_HASH_CHUNK = 1 << 20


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
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, path: Path) -> str:
        # Hash without slurping the whole (possibly huge) backup into RAM.
        h = hashlib.sha256()
        with open(path, "rb") as src:
            for chunk in iter(lambda: src.read(_HASH_CHUNK), b""):
                h.update(chunk)
        ref = h.hexdigest()
        # Write to a temp file and rename into place. ``shutil.copyfile`` used to
        # truncate the final path in place, so a ``get`` racing another ``put``
        # of identical content could read a half-written blob and fail to
        # decrypt. ``os.replace`` makes the published file always complete.
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".put-")
        try:
            with os.fdopen(fd, "wb") as out, open(path, "rb") as src:
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.root / ref)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
        return ref

    def get(self, ref: str, dest: Path) -> None:
        shutil.copyfile(self.root / ref, dest)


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
        try:
            ref = r.json()["Hash"]
        except (KeyError, TypeError):
            raise RuntimeError("Lighthouse upload response had no Hash") from None
        if not isinstance(ref, str) or not ref:
            raise RuntimeError("Lighthouse upload returned an empty Hash")
        return ref

    def get(self, ref: str, dest: Path) -> None:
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
