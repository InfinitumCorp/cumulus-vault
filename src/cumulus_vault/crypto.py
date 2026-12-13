"""Chunked authenticated encryption for Cumulus Vault archives (inf512-v1).

New containers (v3) encrypt every chunk with an inf512-v1 envelope, carrying
512-bit key material throughout: a 64-byte master key, per-envelope HKDF-SHA-512
subkeys, AES-256-XTS+HMAC-SHA-512 for full chunks and AES-256-GCM for short
(< 16 bytes) final chunks. See third_party/inf512-v1/SECURITY-ENCRYPTION.md and
src/cumulus_vault/inf512.py.

Format CVAULT03:
    MAGIC(8) | chunk_count(4, big-endian) | reserved(4)
    then chunk_count frames, each: length(4, big-endian) | inf512 envelope
Chunk i of n seals plaintext buf with info
    inf512-v1|cumulus-vault|archive-chunk|i/n
and tweak tweak_from_sector(i), so envelopes cannot be reordered, swapped or
replayed across positions. Full chunks (1 MiB) use XTS+HMAC; only the last
chunk can be shorter than 16 bytes and is sealed with GCM instead.

Legacy containers (CVAULT01, ChaCha20-Poly1305, 32-byte keys) remain fully
readable below; they are written by cvault <= 0.2.0.

A truncation drops whole trailing frames, which breaks the expected
chunk_count framing; tampering breaks the per-envelope MAC/tag, and restoring
is additionally checked against the ledger's plaintext_sha256.
"""
from __future__ import annotations

import hashlib
import os
import struct
from typing import BinaryIO, Iterator

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .inf512 import (
    Inf5Error,
    assert_xts_halves_differ,
    hkdf_sha512,
    info_string,
    open_gcm,
    open_xts,
    random_master,
    seal_gcm,
    seal_xts,
    tweak_from_sector,
)

MAGIC_V1 = b"CVAULT01"
MAGIC_V3 = b"CVAULT03"
CHUNK = 1 << 20  # 1 MiB plaintext per chunk
PRODUCT = "cumulus-vault"
PURPOSE_CHUNK = "archive-chunk"

MASTER_LEN = 64

_KEY_UPGRADE_INFO = info_string(PRODUCT, "key-upgrade", "scrypt-to-inf512")


class DecryptionError(Exception):
    pass


def _err(msg: str, e: Exception | None = None) -> DecryptionError:
    if e is None:
        return DecryptionError(msg)
    raise DecryptionError(msg) from e


def generate_key() -> bytes:
    """Fresh 64-byte master key (inf512-v1). Store offline; never commit it."""
    return random_master()


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Legacy helper for CVAULT01 archives: scrypt to a 32-byte ChaCha20 key."""
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())


def _normalize_master(key: bytes) -> bytes:
    """Accept a legacy 32-byte key file or a 64-byte inf512 master.

    A 32-byte key (vaults created before inf512) is expanded deterministically
    with HKDF-SHA-512 so that existing vaults gain 512-bit key material for new
    backups without regenerating their key file. Old CVAULT01 archives still
    use the original 32 bytes directly (see _iter_v1).
    """
    if len(key) == 64:
        assert_xts_halves_differ(key)  # probability ~0; guards degenerate keys
        return key
    if len(key) == 32:
        return hkdf_sha512(key, b"", _KEY_UPGRADE_INFO, 64)
    raise ValueError("vault key must be 32 (legacy) or 64 (inf512-v1) bytes")


def _chunk_info(i: int, n: int) -> str:
    return info_string(PRODUCT, PURPOSE_CHUNK, f"{i}/{n}")


def _count_and_size(src: BinaryIO) -> tuple[int, int]:
    pos = src.tell()
    size = src.seek(0, os.SEEK_END)
    src.seek(pos)
    return max(1, -(-size // CHUNK)), size


# --- v3 writer ---------------------------------------------------------------
def _seal_chunk(master: bytes, i: int, n: int, pt: bytes) -> bytes:
    info = _chunk_info(i, n)
    if len(pt) >= 16:
        return seal_xts(master, info, pt, tweak_from_sector(i))
    return seal_gcm(master, info, pt)  # final chunk may be < 16 bytes (or empty)


def _encrypt_stream_v3(key: bytes, src: BinaryIO, dst: BinaryIO) -> str:
    master = _normalize_master(key)
    n, _size = _count_and_size(src)
    dst.write(MAGIC_V3 + struct.pack(">II", n, 0))
    h = hashlib.sha256()
    for i in range(n):
        pt = src.read(CHUNK)
        env = _seal_chunk(master, i, n, pt)
        dst.write(struct.pack(">I", len(env)) + env)
        h.update(pt)
    return h.hexdigest()


class SourceChangedError(Exception):
    """The plaintext did not match the size it had when the archive header was written."""


class ByteCounter:
    """Write-only sink that only counts bytes (sizing pass, or a discard target)."""

    def __init__(self) -> None:
        self.size = 0

    def write(self, data: bytes) -> int:
        self.size += len(data)
        return len(data)


class EncryptWriter:
    """Write-only file object that seals a CVAULT03 archive into ``dst`` as data arrives.

    The container header and every chunk's info string carry the chunk count, so the total
    plaintext size must be known up front. At most about one chunk of plaintext is held in
    memory and none is written to disk. ``finish`` must be called once all data is written;
    it raises ``SourceChangedError`` (as ``write`` may) if the data no longer fits the count.
    """

    def __init__(self, key: bytes, dst: BinaryIO, size: int):
        self._master = _normalize_master(key)
        self._dst = dst
        self._n = max(1, -(-size // CHUNK))
        self._i = 0
        self._buf = bytearray()
        self._hash = hashlib.sha256()
        dst.write(MAGIC_V3 + struct.pack(">II", self._n, 0))

    def write(self, data: bytes) -> int:
        self._buf += data
        while len(self._buf) > CHUNK:  # keep the tail back: the last chunk is sealed by finish()
            if self._i >= self._n - 1:
                raise SourceChangedError("data is larger than it was when sized")
            self._seal(bytes(self._buf[:CHUNK]))
            del self._buf[:CHUNK]
        return len(data)

    def _seal(self, pt: bytes) -> None:
        env = _seal_chunk(self._master, self._i, self._n, pt)
        self._dst.write(struct.pack(">I", len(env)) + env)
        self._hash.update(pt)
        self._i += 1

    def finish(self) -> str:
        """Seal the final chunk. Returns the sha256 hex digest of the plaintext."""
        if self._i != self._n - 1:
            raise SourceChangedError("data is smaller than it was when sized")
        self._seal(bytes(self._buf))
        self._buf.clear()
        return self._hash.hexdigest()


# --- v3 reader ---------------------------------------------------------------
def _open_chunk(master: bytes, i: int, n: int, env: bytes) -> bytes:
    info = _chunk_info(i, n)
    try:
        # algorithm byte lives at env[5]: 1 = GCM (short tail), 2 = XTS+HMAC
        opener = open_gcm if env[5] == 1 else open_xts
        return opener(master, info, env)
    except Inf5Error as e:
        raise _err(f"chunk {i}: authentication failed: wrong key or tampered data", e) from e


def _iter_v3(key: bytes, src: BinaryIO, head: bytes) -> Iterator[bytes]:
    master = _normalize_master(key)
    rest = head[8:]
    if len(rest) != 8:
        raise _err("bad archive header")
    n, _reserved = struct.unpack(">II", rest)
    if n < 1:
        raise _err("bad chunk count")
    for i in range(n):
        hdr = src.read(4)
        if len(hdr) < 4:
            raise _err("archive truncated")
        (env_len,) = struct.unpack(">I", hdr)
        env = src.read(env_len)
        if len(env) != env_len:
            raise _err("archive truncated")
        yield _open_chunk(master, i, n, env)
    if src.read(1):
        raise _err("trailing data after final chunk")


# --- legacy v1 (ChaCha20-Poly1305, cvault <= 0.2.0) ----------------------------
def _nonce(base: bytes, i: int) -> bytes:
    return base + struct.pack(">I", i)


def _iter_v1(key: bytes, src: BinaryIO, head: bytes) -> Iterator[bytes]:
    if len(key) != 32:
        raise _err("legacy CVAULT01 archives require the original 32-byte key")
    aead = ChaCha20Poly1305(key)
    # head holds MAGIC(8) + the first 8 salt bytes (dispatch reads 16 up front)
    if len(head) < 16:
        raise _err("archive truncated")
    salt_rest = src.read(8)
    if len(salt_rest) < 8:
        raise _err("archive truncated")
    del head  # head's salt prefix is not needed by the AEAD
    base = src.read(8)
    if len(base) < 8:
        raise _err("archive truncated")
    i = 0
    while True:
        hdr = src.read(4)
        if len(hdr) < 4:
            raise _err("archive truncated")
        (n,) = struct.unpack(">I", hdr)
        ct = src.read(n)
        if len(ct) != n:
            raise _err("archive truncated")
        final = src.peek(1)[:1] == b"" if hasattr(src, "peek") else _at_eof(src)
        try:
            pt = aead.decrypt(_nonce(base, i), ct, b"final" if final else b"")
        except Exception as e:  # InvalidTag
            raise _err("authentication failed: wrong key or tampered data", e) from e
        yield pt
        i += 1
        if final:
            return


def _at_eof(f: BinaryIO) -> bool:
    pos = f.tell()
    b = f.read(1)
    f.seek(pos)
    return b == b""


# --- dispatch -------------------------------------------------------------------
def encrypt_stream(key: bytes, src: BinaryIO, dst: BinaryIO) -> str:
    """Encrypt src into dst as a CVAULT03 (inf512-v1) archive.

    Returns sha256 hex digest of the plaintext.
    """
    return _encrypt_stream_v3(key, src, dst)


def read_salt(src: BinaryIO) -> bytes:
    """Head bytes of an archive: container magic (+ v1 salt). Used by diagnostics."""
    pos = src.tell()
    head = src.read(len(MAGIC_V1) + 16)
    src.seek(pos)
    if head[:8] == MAGIC_V1:
        return head[8:]
    if head[:8] == MAGIC_V3:
        return head[8:]
    raise _err("not a Cumulus Vault archive")


def iter_plaintext(key: bytes, src: BinaryIO) -> Iterator[bytes]:
    """Yield the plaintext of an archive chunk by chunk, each authenticated before release.

    Truncation and trailing data are only detected at the end of the archive, so consume the
    whole iterator before trusting the result.
    """
    head = src.read(16)
    if head[:8] == MAGIC_V3:
        yield from _iter_v3(key, src, head)
    elif head[:8] == MAGIC_V1:
        yield from _iter_v1(key, src, head)
    else:
        raise _err("not a Cumulus Vault archive")


def decrypt_stream(key: bytes, src: BinaryIO, dst: BinaryIO) -> str:
    """Decrypt src into dst. Returns sha256 hex digest of the plaintext."""
    h = hashlib.sha256()
    for pt in iter_plaintext(key, src):
        h.update(pt)
        dst.write(pt)
    return h.hexdigest()


class DecryptReader:
    """Read-only, seekable file object over the plaintext of an archive (nothing on disk).

    About one chunk is held in memory. Seeking forward decrypts and discards; seeking back
    past the buffered chunk restarts from the beginning of the archive, so ``src`` must be
    seekable. Run ``decrypt_stream`` first when the whole archive must be checked before use.
    """

    def __init__(self, key: bytes, src: BinaryIO):
        self._key = key
        self._src = src
        self._start = src.tell()
        self._pos = 0
        self._rewind()

    def _rewind(self) -> None:
        self._src.seek(self._start)
        self._chunks = iter_plaintext(self._key, self._src)
        self._buf = b""
        self._buf_at = 0  # plaintext offset of _buf[0]

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_CUR:
            offset += self._pos
        elif whence != os.SEEK_SET:
            raise OSError("cannot seek relative to the end of an encrypted stream")
        if offset < 0:
            raise OSError("negative seek position")
        self._pos = offset
        return offset

    def read(self, size: int = -1) -> bytes:
        if self._pos < self._buf_at:
            self._rewind()
        out = bytearray()
        while size < 0 or len(out) < size:
            start = self._pos - self._buf_at
            if start >= len(self._buf):
                chunk = next(self._chunks, None)
                if chunk is None:
                    break
                self._buf_at += len(self._buf)
                self._buf = chunk
                continue
            end = len(self._buf) if size < 0 else start + size - len(out)
            piece = self._buf[start:end]
            out += piece
            self._pos += len(piece)
        return bytes(out)
