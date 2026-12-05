"""inf512-v1 Python port вЂ” 512-bit key material (NOT "AES-512"; there is no such thing).

A thin port of the vendored TypeScript reference in ``third_party/inf512-v1/src``
over the ``cryptography`` library. Reproduces ``third_party/inf512-v1/vectors/inf512-v1.json``
exactly; those known-answer vectors are the contract and the envelope layout is FROZEN:

    "INF5" | version=1 | alg | kdf=1 | flags=0 | salt(32) | nonce(12)/tweak(16) | ciphertext | tag(16)/mac(64)

alg 1 = AES-256-GCM (records/messages/tokens/config),
alg 2 = AES-256-XTS + HMAC-SHA-512 (files/volumes/local DBs, plaintext >= 16 bytes).

"512-bit key material" means: 512-bit master key, AES-256-XTS (two 256-bit halves),
AES-256-GCM, HKDF-SHA-512, HMAC-SHA-512, SHA-512, Argon2id.

Only the primitives already audited inside ``cryptography`` are used вЂ” nothing hand-rolled.
"""
from __future__ import annotations

import hmac as std_hmac
import os

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- format constants (mirror third_party/inf512-v1/src/format.ts) ----------------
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
    """Raised for malformed envelopes, authentication failures or bad parameters."""


def header(alg: int) -> bytes:
    if alg not in (ALG_GCM, ALG_XTS):
        raise Inf5Error(f"unsupported alg: {alg}")
    return MAGIC + bytes([VERSION, alg, KDF_HKDF_SHA512, 0])


def info_string(product: str, purpose: str, id_: str) -> str:
    """info = \"inf512-v1|<product>|<purpose>|<id>\"."""
    for p in (product, purpose, id_):
        if "|" in p:
            raise Inf5Error("info components must not contain '|'")
    return f"{FORMAT_ID}|{product}|{purpose}|{id_}"


def parse_header(b: bytes) -> int:
    """Validate an 8-byte INF5 header, return the alg byte."""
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


# --- primitives -------------------------------------------------------------------
def sha512(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA512())
    h.update(data)
    return h.finalize()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA512())
    h.update(data)
    return h.finalize()


def hkdf_sha512(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt, info=info.encode("utf-8")).derive(ikm)


def random_master() -> bytes:
    """64 random bytes вЂ” one per user/org/device. Store in a keystore/env, never in git."""
    return os.urandom(MASTER_LEN)


def ct_equal(a: bytes, b: bytes) -> bool:
    return len(a) == len(b) and std_hmac.compare_digest(a, b)


def _check_master(master: bytes) -> None:
    if len(master) != MASTER_LEN:
        raise Inf5Error("master key must be 64 bytes")


# --- GCM (alg 1) ------------------------------------------------------------------
def seal_gcm(master: bytes, info: str, pt: bytes, *, salt: bytes | None = None,
             nonce: bytes | None = None) -> bytes:
    """AES-256-GCM; key = HKDF-SHA-512(master, salt, info, 32); AAD = header || utf8(info)."""
    _check_master(master)
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    nonce = nonce if nonce is not None else os.urandom(GCM_NONCE_LEN)
    if len(salt) != SALT_LEN:
        raise Inf5Error("salt must be 32 bytes")
    if len(nonce) != GCM_NONCE_LEN:
        raise Inf5Error("nonce must be 12 bytes")
    h = header(ALG_GCM)
    key = hkdf_sha512(master, salt, info, 32)
    ct_with_tag = AESGCM(key).encrypt(nonce, pt, h + info.encode("utf-8"))
    return h + salt + nonce + ct_with_tag


def open_gcm(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_GCM:
        raise Inf5Error("not a GCM envelope")
    min_len = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
    if len(env) < min_len:
        raise Inf5Error("short envelope")
    o = HEADER_LEN
    salt = env[o:o + SALT_LEN]
    o += SALT_LEN
    nonce = env[o:o + GCM_NONCE_LEN]
    o += GCM_NONCE_LEN
    body = env[o:]
    ct, tag = body[:-GCM_TAG_LEN], body[-GCM_TAG_LEN:]
    key = hkdf_sha512(master, salt, info, 32)
    aad = env[:HEADER_LEN] + info.encode("utf-8")
    try:
        return AESGCM(key).decrypt(nonce, ct + tag, aad)
    except Exception as e:
        raise Inf5Error("authentication failed") from e


# --- XTS + HMAC (alg 2) -----------------------------------------------------------
def assert_xts_halves_differ(key: bytes) -> None:
    if len(key) != 64:
        raise Inf5Error("XTS key must be 64 bytes")
    if ct_equal(key[:32], key[32:]):
        raise Inf5Error("XTS key halves are equal")


def tweak_from_sector(sector: int) -> bytes:
    """16-byte little-endian tweak from a sector/offset number (IEEE 1619 convention)."""
    if sector < 0:
        raise Inf5Error("sector must be non-negative")
    return (sector & 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF).to_bytes(16, "little")


def xts_raw(key: bytes, tweak: bytes, data: bytes, enc: bool) -> bytes:
    """IEEE 1619 XTS-AES with a 256-bit-per-half key. Needs >= 16 bytes of data."""
    assert_xts_halves_differ(key)
    if len(tweak) != XTS_TWEAK_LEN:
        raise Inf5Error("tweak must be 16 bytes")
    if len(data) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    ciph = Cipher(algorithms.AES(key), modes.XTS(tweak))
    op = ciph.encryptor() if enc else ciph.decryptor()
    return op.update(data) + op.finalize()


def seal_xts(master: bytes, info: str, pt: bytes, tweak: bytes, *,
             salt: bytes | None = None) -> bytes:
    """XTS for confidentiality plus HMAC-SHA-512 over header|salt|tweak|ct|info, MAC first."""
    _check_master(master)
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise Inf5Error("salt must be 32 bytes")
    h = header(ALG_XTS)
    okm = hkdf_sha512(master, salt, info, 128)
    ct = xts_raw(okm[:64], tweak, pt, True)
    body = h + salt + tweak + ct
    mac = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    return body + mac


def open_xts(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_XTS:
        raise Inf5Error("not an XTS envelope")
    min_len = HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN
    if len(env) < min_len:
        raise Inf5Error("short envelope")
    salt = env[HEADER_LEN:HEADER_LEN + SALT_LEN]
    okm = hkdf_sha512(master, salt, info, 128)
    body = env[:-MAC_LEN]
    want = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    if not ct_equal(want, env[-MAC_LEN:]):
        raise Inf5Error("authentication failed")
    t0 = HEADER_LEN + SALT_LEN
    return xts_raw(okm[:64], body[t0:t0 + 16], body[t0 + 16:], False)


# --- password-derived master ------------------------------------------------------
def argon2id_master(password: bytes, salt: bytes, info: str, *, memory_kib: int = 65536,
                    passes: int = 3, parallelism: int = 1) -> bytes:
    """Argon2id (RFC 9106) -> HKDF-SHA-512 -> 64-byte master. Defaults: 64 MiB, 3 passes, 1 lane."""
    if len(salt) < 16:
        raise Inf5Error("salt must be >= 16 bytes")
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError as e:  # pragma: no cover - depends on installed version
        raise Inf5Error("Argon2id needs cryptography >= 44") from e
    tag = Argon2id(salt=salt, length=64, iterations=passes, lanes=parallelism,
                   memory_cost=memory_kib).derive(password)
    return hkdf_sha512(tag, salt, info, MASTER_LEN)


# --- migration ----------------------------------------------------------------------
def migrate_to_gcm(master: bytes, info: str, data: bytes) -> bytes:
    """Wrap legacy/plaintext data: returns env unchanged if already INF5, else seals plaintext.

    Per the reference docs: data beginning with a *valid* 8-byte INF5 header counts as
    migrated, so only call this on data you know is legacy.
    """
    try:
        parse_header(data)
        return data
    except Inf5Error:
        return seal_gcm(master, info, data)

