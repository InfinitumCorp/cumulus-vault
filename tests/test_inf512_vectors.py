# inf512-v1 cross-language known-answer tests.
#
# The vectors in third_party/inf512-v1/vectors are the contract: the frozen envelope bytes and the
# deterministic KDF/MAC outputs must be identical on every platform. These tests also shell out to the
# Node reference for the cases where agreement between two independent implementations is the point.
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cumulus_vault import inf5  # noqa: E402

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "third_party/inf512-v1/vectors/inf512-v1.json").read_text(encoding="utf8")
)
h = bytes.fromhex


def test_sha512_vectors():
    for v in VECTORS["sha512"]:
        assert inf5.sha512(h(v["input"])).hex() == v["digest"]


def test_hmac_sha512_vectors():
    for v in VECTORS["hmacSha512"]:
        assert inf5.hmac_sha512(h(v["key"]), h(v["data"])).hex() == v["mac"]


def test_hkdf_sha512_vectors():
    for v in VECTORS["hkdfSha512"]:
        assert inf5.hkdf_sha512(h(v["master"]), h(v["salt"]), v["info"], v["length"]).hex() == v["okm"]


def test_gcm_envelopes_and_round_trip():
    for v in VECTORS["gcm"]:
        env = inf5.seal_gcm(h(v["master"]), v["info"], h(v["plaintext"]), salt=h(v["salt"]), nonce=h(v["nonce"]))
        assert env.hex() == v["envelope"]
        assert inf5.open_gcm(h(v["master"]), v["info"], h(v["envelope"])).hex() == v["plaintext"]


def test_xts_raw_and_envelope_vectors():
    raw = VECTORS["xtsRaw"][0]
    assert inf5.xts_raw(h(raw["key"]), h(raw["tweak"]), h(raw["plaintext"]), True).hex() == raw["ciphertext"]
    assert inf5.xts_raw(h(raw["key"]), h(raw["tweak"]), h(raw["ciphertext"]), False).hex() == raw["plaintext"]
    for v in VECTORS["xtsEnvelope"]:
        env = inf5.seal_xts(h(v["master"]), v["info"], h(v["plaintext"]), h(v["tweak"]), salt=h(v["salt"]))
        assert env.hex() == v["envelope"]
        assert inf5.open_xts(h(v["master"]), v["info"], h(v["envelope"])).hex() == v["plaintext"]


def test_tamper_wrong_key_and_wrong_info_fail_closed():
    for v in VECTORS["gcm"]:
        master, info, env = h(v["master"]), v["info"], bytearray(h(v["envelope"]))
        for at in (9, 45, len(env) - 1):
            broken = bytearray(env)
            broken[at] ^= 0x01
            with pytest.raises(inf5.Inf5Error):
                inf5.open_gcm(master, info, bytes(broken))
        with pytest.raises(inf5.Inf5Error):
            inf5.open_gcm(inf5.random_master(), info, bytes(env))
        with pytest.raises(inf5.Inf5Error):
            inf5.open_gcm(master, info + "x", bytes(env))


def test_equal_xts_halves_are_rejected():
    key = h(VECTORS["negative"]["xtsEqualHalvesKey"])
    with pytest.raises(inf5.Inf5Error):
        inf5.xts_raw(key, bytes(16), bytes(32), True)


def test_migration_leaves_inf5_alone_and_wraps_plaintext():
    master = inf5.random_master()
    info = inf5.info_string("cumulus-vault", "test", "1")
    sealed = inf5.migrate_to_gcm(master, info, b"legacy plaintext")
    assert inf5.open_gcm(master, info, sealed) == b"legacy plaintext"
    assert inf5.migrate_to_gcm(master, info, sealed) == sealed


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_node_reference_opens_what_python_seals(tmp_path):
    """Two independent implementations must agree on the frozen envelope."""
    script = tmp_path / "open.mjs"
    script.write_text(
        "import { readFileSync } from 'node:fs';\n"
        "const mod = await import(process.argv[2]);\n"
        "const master = Uint8Array.from(Buffer.from(process.argv[3], 'hex'));\n"
        "const env = Uint8Array.from(Buffer.from(process.argv[4], 'hex'));\n"
        "process.stdout.write(Buffer.from(mod.openGcm(master, process.argv[5], env)).toString('hex'));\n",
        encoding="utf8",
    )
    # The vendored copy is TypeScript; the workspace checkout of the reference ships compiled .js.
    ref = Path(__file__).resolve().parents[2] / "infinitum-crypto/dist/src/index.js"
    if not ref.exists():
        pytest.skip("compiled node reference not available")
    master = inf5.random_master()
    info = inf5.info_string("cumulus-vault", "parity", "1")
    env = inf5.seal_gcm(master, info, b"cross-language parity check")
    out = subprocess.run(
        ["node", str(script), ref.as_uri(), master.hex(), env.hex(), info],
        capture_output=True, text=True, check=True, env={**os.environ},
    )
    assert bytes.fromhex(out.stdout) == b"cross-language parity check"
