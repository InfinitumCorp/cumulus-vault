import io
import json
import os
from pathlib import Path

import pytest

from cumulus_vault import crypto
from cumulus_vault.cli import main
from cumulus_vault.ledger import Ledger
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault


def make(tmp_path):
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.init()
    return v


def test_roundtrip_multi_chunk():
    key = crypto.generate_key()
    data = b"x" * (crypto.CHUNK * 2 + 123)
    enc = io.BytesIO()
    h1 = crypto.encrypt_stream(key, io.BytesIO(data), enc)
    out = io.BytesIO()
    enc.seek(0)
    assert crypto.decrypt_stream(key, enc, out) == h1
    assert out.getvalue() == data


def test_truncation_and_tamper_detected():
    key = crypto.generate_key()
    enc = io.BytesIO()
    crypto.encrypt_stream(key, io.BytesIO(b"a" * (crypto.CHUNK + 10)), enc)
    raw = enc.getvalue()
    first_chunk_end = 8 + 16 + 8 + 4 + crypto.CHUNK + 16
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, io.BytesIO(raw[:first_chunk_end]), io.BytesIO())
    bad = bytearray(raw)
    bad[40] ^= 1
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, io.BytesIO(bytes(bad)), io.BytesIO())


def test_backup_restore_verify(tmp_path):
    src = tmp_path / "docs"
    src.mkdir()
    (src / "a.txt").write_text("hello")
    v = make(tmp_path)
    e = v.backup(src)
    v.restore(tmp_path / "out")
    assert (tmp_path / "out" / "docs" / "a.txt").read_text() == "hello"
    res = v.verify()
    assert res["ledger_ok"] and res["restore_ok"] and res["backup_seq"] == e["seq"]


def test_ledger_tamper_detected(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    v.backup(tmp_path / "f")
    lines = v.ledger.path.read_text().splitlines()
    e = json.loads(lines[0])
    e["label"] = "changed"
    lines[0] = json.dumps(e)
    v.ledger.path.write_text("\n".join(lines) + "\n")
    ok, msg = v.ledger.verify()
    assert not ok and "altered" in msg


def test_wrong_key_fails_verify(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    v.key_path.write_bytes(crypto.generate_key())
    assert v.verify(record=False)["restore_ok"] is False


def test_cli(tmp_path, capsys):
    home = str(tmp_path / "h")
    (tmp_path / "f.txt").write_text("cli")
    assert main(["--home", home, "init"]) == 0
    assert main(["--home", home, "backup", str(tmp_path / "f.txt")]) == 0
    assert main(["--home", home, "verify"]) == 0
    assert main(["--home", home, "restore", str(tmp_path / "r")]) == 0
    assert (tmp_path / "r" / "f.txt").read_text() == "cli"


def test_anchor_builds_ots(tmp_path, monkeypatch):
    from cumulus_vault import anchor as anc

    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    monkeypatch.setattr(anc, "submit", lambda d, c=None: [b"\x00" + b"x" * 8, b"\x00" + b"y" * 8])
    cp, proof = anc.anchor(v.ledger.entries(), tmp_path / "anchors")
    data = proof.read_bytes()
    import hashlib
    assert data.startswith(anc.HEADER + anc.OP_SHA256 + hashlib.sha256(cp.read_bytes()).digest())
    assert anc.OP_FORK in data


def test_master_env_force_keeps_old_backups_restorable(tmp_path, monkeypatch, capsys):
    home = tmp_path / "h"
    args = ["--home", str(home)]
    (tmp_path / "f").write_text("before rotation")
    assert main([*args, "init"]) == 0
    old_key = (home / "vault.key").read_bytes()
    assert main([*args, "backup", str(tmp_path / "f")]) == 0

    new_key = crypto.generate_key()
    monkeypatch.setenv("INF512_MASTER_KEY", new_key.hex())
    assert main([*args, "master-env", "--force"]) == 0
    assert (home / "vault.key").read_bytes() == new_key
    retired = list((home / "retired-keys").glob("*.key"))
    assert [p.read_bytes() for p in retired] == [old_key]
    assert retired[0].stat().st_mode & 0o777 == 0o600

    assert main([*args, "restore", str(tmp_path / "r"), "--seq", "0"]) == 0
    assert (tmp_path / "r" / "f").read_text() == "before rotation"
    v = Vault(home, LocalBackend(home / "store"))
    assert v.verify(seq=0, record=False)["used_retired_key"] is True
    v.backup(tmp_path / "f")
    res = v.verify(record=False)
    assert res["restore_ok"] and "used_retired_key" not in res


def test_rotate_to_same_key_archives_nothing(tmp_path):
    v = make(tmp_path)
    assert v.rotate_master_key(v.key_path.read_bytes()) is None
    assert not v.retired_dir.exists()


def test_init_creates_private_vault(tmp_path):
    old = os.umask(0o022)
    try:
        assert main(["--home", str(tmp_path / "h"), "init"]) == 0
    finally:
        os.umask(old)
    assert (tmp_path / "h").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "h" / "vault.key").stat().st_mode & 0o777 == 0o600


def _append_many(path, worker, n):
    led = Ledger(path)
    for i in range(n):
        led.append({"type": "test", "worker": worker, "i": i})


def test_ledger_concurrent_appends_keep_chain(tmp_path):
    import multiprocessing as mp

    path = tmp_path / "ledger.jsonl"
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=_append_many, args=(str(path), w, 25)) for w in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    led = Ledger(path)
    ok, msg = led.verify()
    assert ok, msg
    assert len(led.entries()) == 100
    assert [e["seq"] for e in led.entries()] == list(range(100))


def test_ledger_refuses_append_after_torn_write(tmp_path):
    from cumulus_vault.ledger import LedgerError

    path = tmp_path / "ledger.jsonl"
    led = Ledger(path)
    led.append({"type": "test"})
    with open(path, "a") as f:
        f.write('{"type": "partial"')
    before = path.read_bytes()
    with pytest.raises(LedgerError):
        led.append({"type": "test"})
    assert path.read_bytes() == before


def test_ledger_file_is_private(tmp_path):
    path = tmp_path / "ledger.jsonl"
    Ledger(path).append({"type": "test"})
    assert (path.stat().st_mode & 0o777) == 0o600


# --- LocalBackend hardening -------------------------------------------------
from cumulus_vault.storage import LighthouseBackend, StorageError  # noqa: E402


@pytest.mark.parametrize(
    "ref",
    ["../secret", "/etc/passwd", "a" * 63, "A" * 64, "g" * 64, "a" * 64 + "/x", "", None],
)
def test_local_backend_rejects_bad_refs(tmp_path, ref):
    (tmp_path / "secret").write_bytes(b"do not read")
    be = LocalBackend(tmp_path / "store")
    with pytest.raises(StorageError):
        be.get(ref, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_local_backend_put_get_roundtrip_streams_and_leaves_no_temp(tmp_path):
    import hashlib

    data = os.urandom((1 << 20) * 2 + 77)  # spans several read chunks
    src = tmp_path / "blob"
    src.write_bytes(data)
    be = LocalBackend(tmp_path / "store")
    ref = be.put(src)
    assert ref == hashlib.sha256(data).hexdigest()
    assert sorted(p.name for p in (tmp_path / "store").iterdir()) == [ref]  # no .put-* leftovers
    assert be.put(src) == ref  # idempotent
    be.get(ref, tmp_path / "back")
    assert (tmp_path / "back").read_bytes() == data


def test_local_backend_detects_corrupt_object(tmp_path):
    src = tmp_path / "blob"
    src.write_bytes(b"payload")
    be = LocalBackend(tmp_path / "store")
    ref = be.put(src)
    (tmp_path / "store" / ref).write_bytes(b"payloaX")
    with pytest.raises(StorageError, match="corrupt"):
        be.get(ref, tmp_path / "out")


def test_verify_reports_tampered_ledger_ref_without_escaping_store(tmp_path):
    src = tmp_path / "docs"
    src.mkdir()
    (src / "a.txt").write_text("hello")
    v = make(tmp_path)
    v.backup(src)
    v.backend = LocalBackend(tmp_path / "home" / "store")
    entry = v._find(None)
    entry["ref"] = "../ledger.jsonl"
    v._find = lambda seq=None: entry  # simulate a ledger whose ref was rewritten
    res = v.verify(record=False)
    assert res["restore_ok"] is False and "invalid local ref" in res["error"]


def test_lighthouse_get_rejects_non_cid(tmp_path, monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_API_KEY", "test-not-a-real-key")
    be = LighthouseBackend()
    for ref in ["../../api/v0/x", "Qm?x=1", "bafy/../evil", ""]:
        with pytest.raises(StorageError):
            be.get(ref, tmp_path / "out")


class _SwappingBackend(LocalBackend):
    """Simulates a remote store/gateway that returns different bytes than were uploaded."""

    name = "swap"

    def __init__(self, root, payload):
        super().__init__(root)
        self.payload = payload

    def get(self, ref, dest):
        dest.write_bytes(self.payload)


def test_backup_records_ciphertext_digest(tmp_path):
    v = make(tmp_path)
    src = tmp_path / "data"
    src.mkdir()
    (src / "f.txt").write_text("hello")
    entry = v.backup(src)
    obj = tmp_path / "home" / "store" / entry["ref"]
    import hashlib
    assert entry["encrypted_sha256"] == hashlib.sha256(obj.read_bytes()).hexdigest()
    out = tmp_path / "out"
    v.restore(out)
    assert (out / "data" / "f.txt").read_text() == "hello"


@pytest.mark.parametrize("mutate", ["flip", "truncate"])
def test_restore_rejects_ciphertext_not_matching_ledger(tmp_path, mutate):
    from cumulus_vault.storage import StorageError

    v = make(tmp_path)
    src = tmp_path / "data"
    src.mkdir()
    (src / "f.txt").write_text("hello")
    entry = v.backup(src)
    raw = bytearray((tmp_path / "home" / "store" / entry["ref"]).read_bytes())
    if mutate == "flip":
        raw[-1] ^= 1
    else:
        raw = raw[:-5]
    v.backend = _SwappingBackend(tmp_path / "home" / "store", bytes(raw))
    out = tmp_path / "out"
    with pytest.raises(StorageError):
        v.restore(out)
    assert not out.exists()
    result = v.verify(record=False)
    assert result["restore_ok"] is False and "ledger" in result["error"]


def test_legacy_entry_without_ciphertext_digest_still_restores(tmp_path):
    v = make(tmp_path)
    src = tmp_path / "data"
    src.mkdir()
    (src / "f.txt").write_text("old")
    entry = v.backup(src)
    legacy = {k: entry[k] for k in entry if k not in ("encrypted_sha256", "seq", "prev_hash", "entry_hash")}
    v.ledger.path.unlink()
    v.ledger.append(legacy)
    out = tmp_path / "out"
    v.restore(out)
    assert (out / "data" / "f.txt").read_text() == "old"
    assert v.verify(record=False)["restore_ok"] is True


def _one_backup(tmp_path, text="new"):
    v = make(tmp_path)
    src = tmp_path / "data"
    src.mkdir()
    (src / "f.txt").write_text(text)
    v.backup(src)
    return v


def test_failed_extract_leaves_no_partial_tree(tmp_path, monkeypatch):
    import tarfile

    v = _one_backup(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("user data")

    def broken_extract(self, path, *a, **kw):
        (Path(path) / "data").mkdir()
        (Path(path) / "data" / "half.txt").write_text("partial")
        raise OSError("disk full")

    monkeypatch.setattr(tarfile.TarFile, "extractall", broken_extract)
    with pytest.raises(OSError, match="disk full"):
        v.restore(out)
    assert sorted(p.name for p in out.iterdir()) == ["keep.txt"]
    assert (out / "keep.txt").read_text() == "user data"


def test_restore_refuses_to_clobber_existing_paths(tmp_path):
    v = _one_backup(tmp_path)
    out = tmp_path / "out"
    (out / "data").mkdir(parents=True)
    (out / "data" / "f.txt").write_text("local edits")
    with pytest.raises(FileExistsError, match="data"):
        v.restore(out)
    assert (out / "data" / "f.txt").read_text() == "local edits"
    assert sorted(p.name for p in out.iterdir()) == ["data"]


def test_restore_overwrite_keeps_replaced_copy(tmp_path):
    v = _one_backup(tmp_path, text="from backup")
    out = tmp_path / "out"
    (out / "data").mkdir(parents=True)
    (out / "data" / "f.txt").write_text("local edits")
    v.restore(out, overwrite=True)
    assert (out / "data" / "f.txt").read_text() == "from backup"
    kept = list(out.glob(".cvault-replaced-*/data/f.txt"))
    assert [p.read_text() for p in kept] == ["local edits"]
    assert not list(out.glob(".cvault-restore-*"))


def test_cli_restore_and_verify_exit_codes(tmp_path, capsys):
    home = tmp_path / "h"
    args = ["--home", str(home)]
    (tmp_path / "f.txt").write_text("v1")
    assert main([*args, "init"]) == 0
    # nothing backed up yet
    assert main([*args, "restore", str(tmp_path / "r")]) == 1
    assert "no backups recorded" in capsys.readouterr().err
    assert main([*args, "backup", str(tmp_path / "f.txt")]) == 0
    assert main([*args, "restore", str(tmp_path / "r"), "--seq", "99"]) == 1
    assert "no backup with seq 99" in capsys.readouterr().err
    assert main([*args, "restore", str(tmp_path / "r")]) == 0
    # second restore into the same place refuses, --force replaces
    assert main([*args, "restore", str(tmp_path / "r")]) == 1
    assert "would overwrite" in capsys.readouterr().err
    assert main([*args, "restore", str(tmp_path / "r"), "--force"]) == 0
    # corrupted store object: verify exits 2, restore exits 1
    store = home / "store"
    obj = next(p for p in store.iterdir() if p.is_file())
    obj.write_bytes(obj.read_bytes()[:-1] + bytes([obj.read_bytes()[-1] ^ 1]))
    assert main([*args, "verify"]) == 2
    assert main([*args, "restore", str(tmp_path / "r2")]) == 1
    assert not (tmp_path / "r2").exists()
