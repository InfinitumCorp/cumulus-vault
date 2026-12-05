"""inf512-v1 tests: KAT vectors, round-trip, tamper, wrong-key/info, migration,
cross-language parity (Python vs vendored Node reference) and archive containers.

Every KAT consumes third_party/inf512-v1/vectors/inf512-v1.json — the frozen
contract shared by all inf512 implementations.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from cumulus_vault import crypto
from cumulus_vault import inf512 as I
from cumulus_vault.cli import main
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault

REPO = Path(__file__).resolve().parents[1]
VECTORS_PATH = REPO / "third_party" / "inf512-v1" / "vectors" / "inf512-v1.json"
NODE_REF = REPO / "third_party" / "inf512-v1"

H = bytes.fromhex


@pytest.fixture(scope="module")
def vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text())


# --- KAT: primitives ----------------------------------------------------------
def test_sha512_kat(vectors):
    v = vectors["sha512"][0]
    assert I.sha512(H(v["input"])).hex() == v["digest"]


def test_hmac_sha512_kat(vectors):
    v = vectors["hmacSha512"][0]
    assert I.hmac_sha512(H(v["key"]), H(v["data"])).hex() == v["mac"]


def test_hkdf_sha512_kat(vectors):
    for v in vectors["hkdfSha512"]:
        okm = I.hkdf_sha512(H(v["master"]), H(v["salt"]), v["info"], v["length"])
        assert okm.hex() == v["okm"]


def test_tweak_from_sector_little_endian():
    # vector xtsRaw uses tweakFromSector(5); xtsEnvelope[1] uses sector 1234567
    assert I.tweak_from_sector(5).hex() == "05000000000000000000000000000000"
    assert I.tweak_from_sector(1234567).hex() == "87d61200000000000000000000000000"


def test_xts_raw_kat(vectors):
    for v in vectors["xtsRaw"]:
        ct = I.xts_raw(H(v["key"]), H(v["tweak"]), H(v["plaintext"]), True)
        assert ct.hex() == v["ciphertext"]
        pt = I.xts_raw(H(v["key"]), H(v["tweak"]), H(v["ciphertext"]), False)
        assert pt.hex() == v["plaintext"]


# --- KAT: envelopes (seal must byte-reproduce; open must round-trip) -------------
def test_gcm_envelope_kat(vectors):
    for v in vectors["gcm"]:
        env = I.seal_gcm(H(v["master"]), v["info"], H(v["plaintext"]),
                         {"salt": H(v["salt"]), "nonce": H(v["nonce"])})
        assert env.hex() == v["envelope"]
        assert I.open_gcm(H(v["master"]), v["info"], env) == H(v["plaintext"])
        assert I.open_gcm(H(v["master"]), v["info"], H(v["envelope"])) == H(v["plaintext"])


def test_xts_envelope_kat(vectors):
    for v in vectors["xtsEnvelope"]:
        env = I.seal_xts(H(v["master"]), v["info"], H(v["plaintext"]),
                         H(v["tweak"]), {"salt": H(v["salt"])})
        assert env.hex() == v["envelope"]
        assert I.open_xts(H(v["master"]), v["info"], env) == H(v["plaintext"])
        assert I.open_xts(H(v["master"]), v["info"], H(v["envelope"])) == H(v["plaintext"])


@pytest.mark.skipif(not I.HAS_ARGON2, reason="argon2-cffi not installed")
def test_argon2id_master_kat(vectors):
    v = vectors["argon2idMaster"][0]
    m = I.argon2id_master(H(v["password"]), H(v["salt"]), v["info"],
                          memory_kib=v["memoryKiB"], passes=v["passes"],
                          parallelism=v["parallelism"])
    assert m.hex() == v["master"]


# --- negatives from the vector file ----------------------------------------------
def test_negative_equal_xts_halves_rejected(vectors):
    key = H(vectors["negative"]["xtsEqualHalvesKey"])
    with pytest.raises(I.Inf5Error):
        I.xts_raw(key, bytes(16), b"\x00" * 16, True)


def test_tamper_gcm_fails(vectors):
    v = vectors["gcm"][0]
    env = bytearray(H(v["envelope"]))
    env[-1] ^= 1  # flip one bit in the tag
    with pytest.raises(I.Inf5Error):
        I.open_gcm(H(v["master"]), v["info"], bytes(env))


def test_wrong_info_gcm_fails(vectors):
    v = vectors["gcm"][0]
    with pytest.raises(I.Inf5Error):
        I.open_gcm(H(v["master"]), "inf512-v1|demo|records|other-id", H(v["envelope"]))


def test_wrong_key_gcm_fails(vectors):
    v = vectors["gcm"][0]
    other = bytes(64)
    with pytest.raises(I.Inf5Error):
        I.open_gcm(other, v["info"], H(v["envelope"]))


def test_tamper_xts_mac_fails(vectors):
    v = vectors["xtsEnvelope"][0]
    env = bytearray(H(v["envelope"]))
    env[-1] ^= 1  # flip a MAC bit
    with pytest.raises(I.Inf5Error):
        I.open_xts(H(v["master"]), v["info"], bytes(env))
    env2 = bytearray(H(v["envelope"]))
    env2[-I.MAC_LEN - 3] ^= 0x80  # flip a ciphertext bit
    with pytest.raises(I.Inf5Error):
        I.open_xts(H(v["master"]), v["info"], bytes(env2))


def test_wrong_info_and_key_xts_fail(vectors):
    v = vectors["xtsEnvelope"][0]
    with pytest.raises(I.Inf5Error):
        I.open_xts(H(v["master"]), "inf512-v1|demo|records|other", H(v["envelope"]))
    with pytest.raises(I.Inf5Error):
        I.open_xts(bytes(64), v["info"], H(v["envelope"]))


def test_xts_min_length_enforced():
    master = I.random_master()
    info = I.info_string("t", "xts", "min")
    with pytest.raises(I.Inf5Error):
        I.seal_xts(master, info, b"\x00" * 15, bytes(16))


# --- envelope structure / migration -----------------------------------------------
def test_random_master_is_64_bytes():
    assert len(I.random_master()) == 64
    assert len(crypto.generate_key()) == 64


def test_header_bytes_frozen():
    assert I.header(I.ALG_GCM).hex() == "494e463501010100"
    assert I.header(I.ALG_XTS).hex() == "494e463501020100"


def test_info_string_rejects_pipes():
    with pytest.raises(ValueError):
        I.info_string("pro|duct", "p", "i")


def test_migrate_to_gcm_idempotent_on_inf5_and_seals_plaintext():
    master = I.random_master()
    info = I.info_string("migrate", "test", "rec-1")
    sealed = I.seal_gcm(master, info, b"already encrypted")
    assert I.migrate_to_gcm(master, info, sealed) == sealed  # already INF5 -> unchanged
    plain = b"legacy plaintext record"
    wrapped = I.migrate_to_gcm(master, info, plain)
    assert wrapped[:4] == b"INF5"
    assert I.open_gcm(master, info, wrapped) == plain


def test_malformed_headers_rejected():
    master = I.random_master()
    info = "x"
    with pytest.raises(I.Inf5Error):
        I.open_gcm(master, info, b"short")
    bad_version = bytearray(I.header(I.ALG_GCM)) + bytes(48)
    bad_version[4] = 9
    with pytest.raises(I.Inf5Error):
        I.parse_header(bytes(bad_version))
    bad_alg = bytearray(I.header(7)) if False else bytearray(
        b"INF5" + bytes((1, 7, 1, 0)))
    with pytest.raises(I.Inf5Error):
        I.parse_header(bytes(bad_alg))


# --- round-trip through the real call path (Vault.backup/restore/verify) ------------
def _make(tmp_path: Path) -> Vault:
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.init()
    return v


def test_vault_backup_restore_roundtrip_inf512(tmp_path):
    src = tmp_path / "docs"
    src.mkdir()
    (src / "secret.txt").write_text("inf512 protected")
    (src / "big.bin").write_bytes(b"\xde\xad" * 4096)
    v = _make(tmp_path)
    assert len(v._key()) == 64
    e = v.backup(src, label="inf512 run")
    assert (tmp_path / "home" / "store").exists()
    res = v.verify()
    assert res["ledger_ok"] and res["restore_ok"]
    out = tmp_path / "out"
    v.restore(out)
    assert (out / "docs" / "secret.txt").read_text() == "inf512 protected"
    assert e["encrypted_bytes"] > 0


def test_vault_multi_chunk_roundtrip(tmp_path):
    big = tmp_path / "big"
    big.mkdir()
    (big / "payload.bin").write_bytes(bytes(i % 251 for i in range(crypto.CHUNK * 2 + 777)))
    v = _make(tmp_path)
    v.backup(big)
    out = tmp_path / "out"
    v.restore(out)
    assert (out / "big" / "payload.bin").read_bytes() == (big / "payload.bin").read_bytes()


def test_archive_stream_level_tamper_detected(tmp_path):
    key = crypto.generate_key()
    data = b"attack at dawn" * 1000
    enc = tmp_path / "a.cvault"
    with open(enc, "wb") as dst:
        digest = crypto.encrypt_stream(key, io.BytesIO(data), dst)
    raw = enc.read_bytes()
    assert raw[:8] == crypto.MAGIC_V3
    # flip one ciphertext bit inside the first chunk envelope
    bad = bytearray(raw)
    bad[len(raw) // 2] ^= 1
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, io.BytesIO(bytes(bad)), io.BytesIO())
    # flip one header-bit of chunk count -> framing breaks
    bad2 = bytearray(raw)
    bad2[8] ^= 0xFF
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, io.BytesIO(bytes(bad2)), io.BytesIO())
    # correct key restores exactly, matching recorded digest
    out = io.BytesIO()
    enc2 = io.BytesIO(raw)
    assert crypto.decrypt_stream(key, enc2, out) == digest
    assert out.getvalue() == data


def test_archive_truncation_detected(tmp_path):
    key = crypto.generate_key()
    data = b"x" * (crypto.CHUNK + 42)  # two chunks
    enc = tmp_path / "a.cvault"
    with open(enc, "wb") as dst:
        crypto.encrypt_stream(key, io.BytesIO(data), dst)
    raw = enc.read_bytes()
    truncated = raw[: len(raw) - 10]  # cut into the final chunk's envelope
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, io.BytesIO(truncated), io.BytesIO())


def test_archive_wrong_key_fails(tmp_path):
    key, other = crypto.generate_key(), crypto.generate_key()
    enc = io.BytesIO()
    crypto.encrypt_stream(key, io.BytesIO(b"sensitive"), enc)
    enc.seek(0)
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(other, enc, io.BytesIO())


def test_vault_legacy_32byte_key_still_works_for_new_backups(tmp_path):
    """A pre-inf512 vault (32-byte key file) gains 512-bit material for new backups."""
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.home.mkdir(parents=True, exist_ok=True)
    v.key_path.write_bytes(bytes(range(32)))  # simulate cvault 0.2.0 vault
    src = tmp_path / "f.txt"
    src.write_text("written under old vault")
    v.backup(src)
    res = v.verify()
    assert res["restore_ok"] and res["ledger_ok"]
    out = tmp_path / "restored"
    v.restore(out)
    assert (out / "f.txt").read_text() == "written under old vault"


# --- cross-language parity: Python vs vendored Node reference -----------------------
INF5_UPSTREAM = REPO.parent / "infinitum-crypto"
NODE_PARITY_SKIP = not (
    shutil.which("node")
    and NODE_REF.exists()
    and (INF5_UPSTREAM / "dist" / "src" / "node.js").exists()
)


def _node(mode: str, *args: str) -> dict:
    script = Path(__file__).parent / "_node_parity_helper.mjs"
    env = {**os.environ, "INF5_REF": str(INF5_UPSTREAM), "INF5_VEC": str(VECTORS_PATH)}
    r = subprocess.run(
        ["node", str(script), mode, *args],
        capture_output=True, text=True, timeout=120, env=env,
    )
    if r.returncode != 0:
        raise RuntimeError(f"node parity ({mode}) failed: {r.stderr.strip()}")
    return json.loads(r.stdout)


@pytest.mark.skipif(NODE_PARITY_SKIP, reason="node or vendored reference build unavailable")
class TestNodeParity:
    M = "00" * 64
    INFO = "inf512-v1|cumulus-vault|parity|env-1"

    def test_python_opens_and_reproduces_node_gcm(self):
        out = _node("seal", self.M)
        env = H(out["gcm_env"])
        assert I.open_gcm(H(self.M), self.INFO, env) == H(out["gcm_pt"])
        # and Python seals the identical bytes given the same salt/nonce
        mine = I.seal_gcm(H(self.M), self.INFO, H(out["gcm_pt"]),
                          {"salt": bytes(range(0x30, 0x30 + 32)), "nonce": bytes(range(0xa0, 0xa0 + 12))})
        assert mine.hex() == out["gcm_env"]

    def test_python_opens_and_reproduces_node_xts(self):
        out = _node("seal", self.M)
        env = H(out["xts_env"])
        tweak = I.tweak_from_sector(7)
        assert I.open_xts(H(self.M), self.INFO, env) == H(out["xts_pt"])
        mine = I.seal_xts(H(self.M), self.INFO, H(out["xts_pt"]), tweak,
                          {"salt": bytes(range(0x30, 0x30 + 32))})
        assert mine.hex() == out["xts_env"]

    def test_vendored_reference_still_reproduces_frozen_vectors(self):
        assert _node("kat") == {"ok": True}


# --- CLI: master-key handling -----------------------------------------------------
def test_cli_master_key_prints_64_bytes(tmp_path, capsys):
    assert main(["--home", str(tmp_path / "h"), "master-key"]) == 0
    hexkey = capsys.readouterr().out.strip()
    assert len(bytes.fromhex(hexkey)) == 64


def test_cli_master_key_save_to_installs(tmp_path, capsys):
    home = tmp_path / "h"
    assert main(["--home", str(home), "master-key", "--save-to", str(home)]) == 0
    keyfile = home / "vault.key"
    assert len(keyfile.read_bytes()) == 64


def test_cli_master_env_install_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("INF512_MASTER_KEY", "ab" * 32 + "cd" * 32)  # halves must differ
    home = tmp_path / "h"
    home.mkdir()
    src = tmp_path / "doc.txt"
    src.write_text("env-key data")
    assert main(["--home", str(home), "master-env"]) == 0
    assert main(["--home", str(home), "backup", str(src)]) == 0
    assert main(["--home", str(home), "verify"]) == 0
    keyfile = home / "vault.key"
    assert keyfile.read_bytes().hex() == "ab" * 32 + "cd" * 32
    out = tmp_path / "r"
    assert main(["--home", str(home), "restore", str(out)]) == 0
    assert (out / "doc.txt").read_text() == "env-key data"


def test_cli_master_env_wrong_length_rejected(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("INF512_MASTER_KEY", "ab" * 31)
    assert main(["--home", str(tmp_path / "h"), "master-env"]) == 1
    assert "64 bytes" in capsys.readouterr().err


def test_missing_master_env_is_error_not_silent_plaintext(tmp_path, monkeypatch, capsys):
    """`master-env` without INF512_MASTER_KEY fails loudly (this subcommand writes keys;
    backup/restore itself requires an existing key file as before)."""
    monkeypatch.delenv("INF512_MASTER_KEY", raising=False)
    assert main(["--home", str(tmp_path / "h"), "master-env"]) == 1
    assert "not set" in capsys.readouterr().err


def test_init_refuses_to_overwrite_existing_key(tmp_path):
    home = tmp_path / "h"
    main(["--home", str(home), "init"])
    with open(home / "vault.key", "rb") as f:
        first = f.read()
    assert main(["--home", str(home), "init"]) == 1
    assert (home / "vault.key").read_bytes() == first
