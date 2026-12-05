"""inf512-v1 — Python port of the infinitum-crypto reference (512-bit key material).

This module reproduces the frozen inf512-v1 envelope exactly; it is verified against
``third_party/inf512-v1/vectors/inf512-v1.json`` by tests/test_inf512.py and against
the vendored Node reference in a cross-language parity test.

"There is no AES-512." inf512-v1 means *512-bit key material*:
  - 64-byte master keys,
  - AES-256-GCM for records/messages/tokens/config (alg 1),
  - AES-256-XTS + HMAC-SHA-512 for files/volumes/local DBs >= 16 bytes (alg 2),
  - HKDF-SHA-512 subkeys, HMAC-SHA-512 authentication, SHA-512.
Argon2id password derivation is optional (needs ``argon2-cffi``); the reference repo's
Node path bundles Argon2id, but this port does not add a dependency — see HAS_ARGON2.

Envelope (frozen, from third_party/inf512-v1/src/format.ts):
    header(8) = "INF5" | version=1 | alg | kdf=1 | flags=0
    GCM: header | salt(32) | nonce(12) | ciphertext | tag(16)
         AAD = header || utf8(info); key = HKDF-SHA-512(master, salt, info, 32)
    XTS: header | salt(32) | tweak(16) | ciphertext(>=16) | mac(64)
         okm = HKDF-SHA-512(master, salt, info, 128): xtsKey=okm[:64], macKey=okm[64:]
         mac = HMAC-SHA-512(macKey, header||salt||tweak||ct||utf8(info)),
         verified in constant time BEFORE decryption.
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import os
from typing import TypedDict  # noqa: F401 - exported for typing of _TestOverrides

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:  # optional: only needed for argon2id_master()
    from argon2.low_level import Type, hash_secret_raw

    HAS_ARGON2 = True
except ImportError:  # pragma: no cover - exercised via the skip guard in tests
    HAS_ARGON2 = False

# --- envelope constants (frozen; keep byte-identical to format.ts) ------------
MAGIC = b"INF5"
VERSION = 1
ALG_GCM = 1
ALG_XTS = 2
KDF_HKDF_SHA512 = 1
HEADER_LEN = 8
SALT_LEN = 32
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
XTS_TWEAK_LEN = 16
XTS_MIN_LEN = 16
MAC_LEN = 64
MASTER_LEN = 64
FORMAT_ID = "inf512-v1"


class Inf5Error(Exception):
    """Raised for malformed envelopes or failed authentication."""


class _TestOverrides(TypedDict, total=False):
    salt: bytes
    nonce: bytes
    tweak: bytes


def info_string(product: str, purpose: str, id_: str) -> str:
    """info = "inf512-v1|<product>|<purpose>|<id>"; bind a record id / sector into id_."""
    for p in (product, purpose, id_):
        if "|" in p:
            raise ValueError("info components must not contain '|'")
    return f"{FORMAT_ID}|{product}|{purpose}|{id_}"


def header(alg: int) -> bytes:
    return MAGIC + bytes((VERSION, alg, KDF_HKDF_SHA512, 0))


def parse_header(b: bytes) -> int:
    """Validate an INF5 header. Returns the alg byte. Raises Inf5Error."""
    if len(b) < HEADER_LEN:
        raise Inf5Error("short envelope")
    if b[:4] != MAGIC:
        raise Inf5Error("bad magic")
    if b[4] != VERSION:
        raise Inf5Error("unsupported version")
    if b[6] != KDF_HKDF_SHA512 or b[7] != 0:
        raise Inf5Error("unsupported kdf/flags")
    if b[5] not in (ALG_GCM, ALG_XTS):
        raise Inf5Error("unsupported alg")
    return b[5]


# --- primitives ---------------------------------------------------------------
def sha512(d: bytes) -> bytes:
    return hashlib.sha512(d).digest()


def hmac_sha512(key: bytes, d: bytes) -> bytes:
    return _hmac.new(key, d, hashlib.sha512).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)


def hkdf_sha512(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt,
                info=info.encode()).derive(ikm)


def random_master() -> bytes:
    """64 fresh random bytes. Store one per user/org/device — never commit one."""
    return os.urandom(MASTER_LEN)


def tweak_from_sector(sector: int) -> bytes:
    """16-byte little-endian tweak from a sector/offset number (IEEE 1619 convention)."""
    if sector < 0 or sector >= 1 << 128:
        raise ValueError("sector out of range for a 16-byte tweak")
    return sector.to_bytes(16, "little")


def _check_master(master: bytes) -> None:
    if len(master) != MASTER_LEN:
        raise Inf5Error("master key must be 64 bytes")


def assert_xts_halves_differ(key: bytes) -> None:
    if len(key) != 64:
        raise Inf5Error("XTS key must be 64 bytes")
    if ct_equal(key[:32], key[32:]):
        raise Inf5Error("XTS key halves are equal")


def xts_raw(key: bytes, tweak: bytes, data: bytes, encrypt: bool) -> bytes:
    """One-shot IEEE 1619 XTS over data (>= 16 bytes). Call per chunk/sector."""
    assert_xts_halves_differ(key)
    if len(tweak) != XTS_TWEAK_LEN:
        raise Inf5Error("tweak must be 16 bytes")
    if len(data) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    # cryptography rejects equal halves natively; surfaces as ValueError either way
    algo = algorithms.AES(key)
    if encrypt:
        enc = Cipher(algo, modes.XTS(tweak)).encryptor()
        return enc.update(data) + enc.finalize()
    dec = Cipher(algo, modes.XTS(tweak)).decryptor()
    return dec.update(data) + dec.finalize()


# --- GCM envelopes -------------------------------------------------------------
def seal_gcm(master: bytes, info: str, pt: bytes,
             overrides: _TestOverrides | None = None) -> bytes:
    o = overrides or {}
    _check_master(master)
    salt = o.get("salt") or os.urandom(SALT_LEN)
    nonce = o.get("nonce") or os.urandom(GCM_NONCE_LEN)
    h = header(ALG_GCM)
    key = hkdf_sha512(master, salt, info, 32)
    ct = AESGCM(key).encrypt(nonce, pt, h + info.encode())
    # AESGCM appends the tag to the ciphertext
    return h + salt + nonce + ct


def open_gcm(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    parse_header(env)
    if env[5] != ALG_GCM:
        raise Inf5Error("not a GCM envelope")
    min_len = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
    if len(env) < min_len:
        raise Inf5Error("short envelope")
    o = HEADER_LEN
    salt = env[o:o + SALT_LEN]
    nonce = env[o + SALT_LEN:o + SALT_LEN + GCM_NONCE_LEN]
    ct = env[HEADER_LEN + SALT_LEN + GCM_NONCE_LEN:-GCM_TAG_LEN]
    tag = env[-GCM_TAG_LEN:]
    key = hkdf_sha512(master, salt, info, 32)
    try:
        return AESGCM(key).decrypt(nonce, ct + tag, env[:HEADER_LEN] + info.encode())
    except Exception as e:
        raise Inf5Error("authentication failed") from e


# --- XTS+HMAC envelopes ---------------------------------------------------------
def seal_xts(master: bytes, info: str, pt: bytes, tweak: bytes,
             overrides: _TestOverrides | None = None) -> bytes:
    o = overrides or {}
    _check_master(master)
    salt = o.get("salt") or os.urandom(SALT_LEN)
    h = header(ALG_XTS)
    okm = hkdf_sha512(master, salt, info, 128)
    ct = xts_raw(okm[:64], tweak, pt, True)
    body = h + salt + tweak + ct
    return body + hmac_sha512(okm[64:], body + info.encode())


def open_xts(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    parse_header(env)
    if env[5] != ALG_XTS:
        raise Inf5Error("not an XTS envelope")
    if len(env) < HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN:
        raise Inf5Error("short envelope")
    salt = env[HEADER_LEN:HEADER_LEN + SALT_LEN]
    okm = hkdf_sha512(master, salt, info, 128)
    body = env[:-MAC_LEN]
    want = hmac_sha512(okm[64:], body + info.encode())
    if not ct_equal(want, env[-MAC_LEN:]):
        raise Inf5Error("authentication failed")
    t0 = HEADER_LEN + SALT_LEN
    return xts_raw(okm[:64], body[t0:t0 + XTS_TWEAK_LEN], body[t0 + XTS_TWEAK_LEN:], False)


# --- passwords (optional dependency) ---------------------------------------------
def argon2id_master(password: bytes, salt: bytes, info: str,
                    memory_kib: int = 65536, passes: int = 3, parallelism: int = 1) -> bytes:
    """Argon2id (RFC 9106) to a 64-byte master via HKDF-SHA-512.

    Requires ``argon2-cffi`` (pip install argon2-cffi); raises RuntimeError otherwise.
    """
    if not HAS_ARGON2:
        raise RuntimeError("argon2-cffi is required for argon2id_master(); pip install argon2-cffi")
    if len(salt) < 16:
        raise Inf5Error("salt must be >= 16 bytes")
    tag = hash_secret_raw(secret=password, salt=salt, time_cost=passes,
                          memory_cost=memory_kib, parallelism=parallelism,
                          hash_len=64, type=Type.ID)
    return hkdf_sha512(tag, salt, info, MASTER_LEN)


# --- migration --------------------------------------------------------------------
def migrate_to_gcm(master: bytes, info: str, data: bytes) -> bytes:
    """Wrap legacy/plaintext data: returns env unchanged if already INF5, else seals."""
    try:
        parse_header(data)
        return data
    except Inf5Error:
        return seal_gcm(master, info, data)
