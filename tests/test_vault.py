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

    def get(self, ref, dest, max_bytes=None):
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



def test_cli_log_flags_tampered_ledger(tmp_path, capsys):
    home = tmp_path / "h"
    args = ["--home", str(home)]
    (tmp_path / "f.txt").write_text("v1")
    assert main([*args, "init"]) == 0
    assert main([*args, "backup", str(tmp_path / "f.txt")]) == 0
    assert main([*args, "backup", str(tmp_path / "f.txt"), "--label", "two"]) == 0
    capsys.readouterr()
    assert main([*args, "log"]) == 0
    assert "ledger check failed" not in capsys.readouterr().err
    ledger = home / "ledger.jsonl"
    lines = ledger.read_text().splitlines()
    lines[0] = lines[0].rstrip()[:-1] + ', "tampered": 1}'  # edit entry 1 after the fact
    ledger.write_text("\n".join(lines) + "\n")
    assert main([*args, "log"]) == 2
    assert "ledger check failed" in capsys.readouterr().err


# --- LighthouseBackend with a mocked HTTP layer -----------------------------
import cumulus_vault.storage as storage_mod  # noqa: E402

_GOOD_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"


class _FakeResponse:
    def __init__(self, body=None, chunks=(), status=200, json_error=False):
        self._body, self._chunks, self.status_code, self._json_error = body, chunks, status, json_error

    def raise_for_status(self):
        if self.status_code >= 400:
            raise storage_mod.requests.HTTPError(f"{self.status_code} error")

    def json(self):
        if self._json_error:
            raise ValueError("not json")
        return self._body

    def iter_content(self, size):
        yield from self._chunks

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def lighthouse(monkeypatch):
    monkeypatch.setenv("LIGHTHOUSE_API_KEY", "test-not-a-real-key")
    return LighthouseBackend()


def test_lighthouse_put_returns_valid_cid_and_sends_bearer(tmp_path, lighthouse, monkeypatch):
    seen = {}

    def fake_post(url, headers, data, timeout):
        name = data.read().decode().split('filename="')[1].split('"')[0]
        seen.update(url=url, auth=headers["Authorization"], name=name)
        return _FakeResponse({"Name": "x", "Hash": _GOOD_CID, "Size": "20"})

    monkeypatch.setattr(storage_mod.requests, "post", fake_post)
    src = tmp_path / "a.cvault"
    src.write_bytes(b"0123456789")
    assert lighthouse.put(src) == _GOOD_CID
    assert seen == {"url": LighthouseBackend.UPLOAD, "auth": "Bearer test-not-a-real-key", "name": "a.cvault"}


@pytest.mark.parametrize(
    "resp",
    [
        _FakeResponse(json_error=True),
        _FakeResponse(["not", "a", "dict"]),
        _FakeResponse({"Name": "x"}),
        _FakeResponse({"Hash": "../../api/v0/evil"}),
        _FakeResponse({"Hash": 12345}),
        _FakeResponse({"Hash": _GOOD_CID, "Size": "3"}),  # claims fewer bytes than uploaded
    ],
)
def test_lighthouse_put_rejects_bad_responses(tmp_path, lighthouse, monkeypatch, resp):
    monkeypatch.setattr(storage_mod.requests, "post", lambda *a, **k: resp)
    src = tmp_path / "a.cvault"
    src.write_bytes(b"0123456789")
    with pytest.raises(StorageError):
        lighthouse.put(src)


def test_lighthouse_put_http_error_propagates(tmp_path, lighthouse, monkeypatch):
    monkeypatch.setattr(storage_mod.requests, "post", lambda *a, **k: _FakeResponse(status=401))
    src = tmp_path / "a.cvault"
    src.write_bytes(b"x")
    with pytest.raises(storage_mod.requests.HTTPError):
        lighthouse.put(src)


def test_lighthouse_get_streams_to_dest(tmp_path, lighthouse, monkeypatch):
    urls = []

    def fake_get(url, stream, timeout):
        urls.append(url)
        return _FakeResponse(chunks=[b"abc", b"", b"def"])

    monkeypatch.setattr(storage_mod.requests, "get", fake_get)
    lighthouse.get(_GOOD_CID, tmp_path / "out", max_bytes=6)
    assert (tmp_path / "out").read_bytes() == b"abcdef"
    assert urls == [LighthouseBackend.GATEWAY + _GOOD_CID]
    assert [p.name for p in tmp_path.iterdir()] == ["out"]  # no .get-* temp left


def test_lighthouse_get_caps_oversized_download_and_leaves_nothing(tmp_path, lighthouse, monkeypatch):
    def endless():
        while True:
            yield b"x" * 1024

    monkeypatch.setattr(storage_mod.requests, "get", lambda *a, **k: _FakeResponse(chunks=endless()))
    (tmp_path / "out").write_bytes(b"previous")
    with pytest.raises(StorageError, match="larger than"):
        lighthouse.get(_GOOD_CID, tmp_path / "out", max_bytes=10_000)
    assert (tmp_path / "out").read_bytes() == b"previous"  # untouched
    assert [p.name for p in tmp_path.iterdir()] == ["out"]


def test_lighthouse_get_mid_stream_failure_cleans_up(tmp_path, lighthouse, monkeypatch):
    def broken():
        yield b"partial"
        raise storage_mod.requests.ConnectionError("reset")

    monkeypatch.setattr(storage_mod.requests, "get", lambda *a, **k: _FakeResponse(chunks=broken()))
    with pytest.raises(storage_mod.requests.ConnectionError):
        lighthouse.get(_GOOD_CID, tmp_path / "out")
    assert list(tmp_path.iterdir()) == []


def test_vault_restore_caps_fetch_at_ledger_size(tmp_path):
    """A backend serving more bytes than the ledger recorded is cut off before it is decrypted."""
    src = tmp_path / "docs"
    src.mkdir()
    (src / "a.txt").write_text("hello")
    v = make(tmp_path)
    v.backup(src)
    caps = []

    class _Spy(LocalBackend):
        def get(self, ref, dest, max_bytes=None):
            caps.append(max_bytes)
            return super().get(ref, dest, max_bytes)

    v.backend = _Spy(tmp_path / "home" / "store")
    v.restore(tmp_path / "out")
    assert caps == [v._find(None)["encrypted_bytes"]]


def test_local_backend_get_enforces_cap(tmp_path):
    src = tmp_path / "blob"
    src.write_bytes(b"payload")
    be = LocalBackend(tmp_path / "store")
    ref = be.put(src)
    with pytest.raises(StorageError, match="larger than"):
        be.get(ref, tmp_path / "out", max_bytes=3)
    assert not (tmp_path / "out").exists()


# --- retention / prune -------------------------------------------------------

def _n_backups(tmp_path, n):
    v = make(tmp_path)
    src = tmp_path / "src.txt"
    entries = []
    for i in range(n):
        src.write_text(f"version {i}")
        entries.append(v.backup(src))
    return v, entries


def test_prune_dry_run_changes_nothing(tmp_path):
    v, entries = _n_backups(tmp_path, 3)
    before = v.ledger.path.read_bytes()
    plan = v.prune(1)
    assert plan == {"keep": [entries[2]["seq"]], "prune": [entries[0]["seq"], entries[1]["seq"]], "applied": False}
    assert v.ledger.path.read_bytes() == before
    assert all((v.backend.root / e["ref"]).exists() for e in entries)


def test_prune_apply_records_ledger_and_archives_objects(tmp_path):
    v, entries = _n_backups(tmp_path, 3)
    plan = v.prune(2, apply=True)
    assert plan["applied"] and plan["prune"] == [entries[0]["seq"]] and plan["retired_objects"] == [entries[0]["seq"]]
    last = v.ledger.entries()[-1]
    assert last["type"] == "prune" and last["pruned"] == [entries[0]["seq"]]
    assert v.ledger.verify()[0]
    # moved aside, not deleted; kept objects untouched
    assert not (v.backend.root / entries[0]["ref"]).exists()
    assert (v.backend.pruned_dir / entries[0]["ref"]).exists()
    assert (v.backend.root / entries[1]["ref"]).exists()
    with pytest.raises(LookupError, match="pruned"):
        v.restore(tmp_path / "out", seq=entries[0]["seq"])
    v.restore(tmp_path / "out", seq=entries[1]["seq"])
    assert [e["seq"] for e in v.live_backups()] == [entries[1]["seq"], entries[2]["seq"]]
    # idempotent: nothing left to prune, no extra ledger entry
    n = len(v.ledger.entries())
    assert v.prune(2, apply=True)["prune"] == []
    assert len(v.ledger.entries()) == n


def test_prune_keeps_latest_for_default_restore_and_verify(tmp_path):
    v, entries = _n_backups(tmp_path, 2)
    v.prune(1, apply=True)
    assert v.verify(record=False)["backup_seq"] == entries[1]["seq"]
    v.restore(tmp_path / "out")
    assert (tmp_path / "out" / "src.txt").read_text() == "version 1"


@pytest.mark.parametrize("bad", [0, -1, True, "2"])
def test_prune_rejects_bad_keep_last(tmp_path, bad):
    v, _ = _n_backups(tmp_path, 1)
    with pytest.raises(ValueError):
        v.prune(bad, apply=True)


def test_prune_refuses_tampered_ledger(tmp_path):
    v, entries = _n_backups(tmp_path, 2)
    lines = v.ledger.path.read_text().splitlines()
    e = json.loads(lines[0]); e["label"] = "evil"; lines[0] = json.dumps(e, sort_keys=True)
    v.ledger.path.write_text("\n".join(lines) + "\n")
    with pytest.raises(RuntimeError, match="refusing to prune"):
        v.prune(1, apply=True)
    assert (v.backend.root / entries[0]["ref"]).exists()


def test_prune_skips_objects_on_other_backends(tmp_path):
    v, entries = _n_backups(tmp_path, 2)
    retired = []
    v.backend.name = "lighthouse-elsewhere"  # entries were written by "local"
    v.backend.retire = lambda ref: retired.append(ref) or True
    plan = v.prune(1, apply=True)
    assert plan["prune"] == [entries[0]["seq"]] and plan["retired_objects"] == [] and retired == []


def test_cli_prune(tmp_path, capsys):
    home = tmp_path / "home"
    src = tmp_path / "f.txt"; src.write_text("x")
    assert main(["--home", str(home), "init"]) == 0
    for _ in range(3):
        assert main(["--home", str(home), "backup", str(src)]) == 0
    capsys.readouterr()
    assert main(["--home", str(home), "prune", "--keep-last", "1"]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["applied"] is False and "dry run" in out.err
    assert main(["--home", str(home), "prune", "--keep-last", "1", "--apply"]) == 0
    assert json.loads(capsys.readouterr().out)["applied"] is True
    assert main(["--home", str(home), "prune", "--keep-last", "0"]) == 1
    assert main(["--home", str(home), "log"]) == 0


DAY = 86400


def _aged_backups(tmp_path, monkeypatch, ages_days, now=1_800_000_000):
    """Backups whose created_at is ``now - age`` days, oldest first."""
    import cumulus_vault.vault as vmod
    v = make(tmp_path)
    src = tmp_path / "src.txt"
    entries = []
    for i, age in enumerate(ages_days):
        monkeypatch.setattr(vmod.time, "time", lambda a=age: now - a * DAY)
        src.write_text(f"version {i}")
        entries.append(v.backup(src))
    monkeypatch.undo()
    return v, entries, now


def test_prune_keep_within_drops_only_old(tmp_path, monkeypatch):
    v, entries, now = _aged_backups(tmp_path, monkeypatch, [30, 10, 3, 1])
    plan = v.prune(keep_within_days=7, now=now)
    assert plan == {"keep": [entries[2]["seq"], entries[3]["seq"]],
                    "prune": [entries[0]["seq"], entries[1]["seq"]], "applied": False}
    plan = v.prune(keep_within_days=7, now=now, apply=True)
    assert plan["applied"] and plan["retired_objects"] == [entries[0]["seq"], entries[1]["seq"]]
    last = v.ledger.entries()[-1]
    assert last["type"] == "prune" and last["keep_within_days"] == 7 and "keep_last" not in last
    assert v.ledger.verify()[0]
    assert (v.backend.pruned_dir / entries[0]["ref"]).exists()


def test_prune_keep_within_always_keeps_newest(tmp_path, monkeypatch):
    v, entries, now = _aged_backups(tmp_path, monkeypatch, [90, 60])
    plan = v.prune(keep_within_days=1, now=now)
    assert plan["keep"] == [entries[1]["seq"]] and plan["prune"] == [entries[0]["seq"]]


def test_prune_keep_last_and_within_is_union(tmp_path, monkeypatch):
    v, entries, now = _aged_backups(tmp_path, monkeypatch, [40, 30, 20, 2])
    # keep_last=2 keeps the 20d and 2d ones; the 7d window adds nothing more
    assert v.prune(2, keep_within_days=7, now=now)["prune"] == [entries[0]["seq"], entries[1]["seq"]]
    # a 35d window also keeps the 30d one
    assert v.prune(1, keep_within_days=35, now=now)["prune"] == [entries[0]["seq"]]
    v.prune(1, keep_within_days=35, now=now, apply=True)
    last = v.ledger.entries()[-1]
    assert last["keep_last"] == 1 and last["keep_within_days"] == 35


def test_prune_keep_within_keeps_entries_without_timestamp(tmp_path, monkeypatch):
    v, entries, now = _aged_backups(tmp_path, monkeypatch, [50])
    # a legacy backup entry written without created_at must not be dropped by the time rule
    legacy = v.ledger.append({k: entries[0][k] for k in
                              ("type", "label", "source", "backend", "ref", "plaintext_sha256",
                               "encrypted_bytes", "encrypted_sha256")})
    src = tmp_path / "src.txt"; src.write_text("new")
    newest = v.backup(src)
    plan = v.prune(keep_within_days=7, now=now)
    assert legacy["seq"] in plan["keep"] and newest["seq"] in plan["keep"]
    assert plan["prune"] == [entries[0]["seq"]]


@pytest.mark.parametrize("bad", [0, -2, float("nan"), float("inf"), True, "7"])
def test_prune_rejects_bad_keep_within(tmp_path, bad):
    v, _ = _n_backups(tmp_path, 1)
    with pytest.raises(ValueError):
        v.prune(keep_within_days=bad, apply=True)


def test_prune_requires_a_rule(tmp_path):
    v, _ = _n_backups(tmp_path, 2)
    with pytest.raises(ValueError, match="keep_last and/or keep_within_days"):
        v.prune()


def test_cli_prune_keep_within(tmp_path, capsys):
    home = tmp_path / "home"
    src = tmp_path / "f.txt"; src.write_text("x")
    assert main(["--home", str(home), "init"]) == 0
    for _ in range(2):
        assert main(["--home", str(home), "backup", str(src)]) == 0
    capsys.readouterr()
    # both backups are seconds old: a 1-day window keeps everything
    assert main(["--home", str(home), "prune", "--keep-within", "1", "--apply"]) == 0
    assert json.loads(capsys.readouterr().out)["prune"] == []
    assert main(["--home", str(home), "prune"]) == 1
    assert "--keep-last" in capsys.readouterr().err
    assert main(["--home", str(home), "prune", "--keep-within", "-1"]) == 1

# --- status -----------------------------------------------------------------
def test_status_fresh_vault_is_healthy(tmp_path):
    v = make(tmp_path)
    st = v.status()
    assert st["healthy"] and st["problems"] == []
    assert st["key"] == {"present": True, "format": "inf512-v1", "mode": "0o600", "retired": 0}
    assert st["ledger"]["ok"] and st["ledger"]["entries"] == 0
    assert st["backups"]["live"] == 0 and st["backups"]["latest"] is None
    assert st["last_verify"] is None and st["anchors"] == 0


def test_status_counts_backups_prune_and_verify(tmp_path):
    v = make(tmp_path)
    src = tmp_path / "f.txt"
    for i in range(3):
        src.write_text(f"v{i}")
        v.backup(src, label=f"b{i}")
    v.prune(1, apply=True)
    v.verify()
    st = v.status()
    assert st["healthy"]
    assert st["backups"]["live"] == 1 and st["backups"]["pruned"] == 2
    assert st["backups"]["latest"]["seq"] == 2 and st["backups"]["latest"]["label"] == "b2"
    assert st["backups"]["live_encrypted_bytes"] == st["backups"]["latest"]["encrypted_bytes"] > 0
    assert st["last_verify"]["restore_ok"] is True and st["last_verify"]["backup_seq"] == 2


def test_status_does_not_modify_the_vault(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("x")
    v.backup(tmp_path / "f")
    before = v.ledger.path.read_bytes()
    v.status()
    assert v.ledger.path.read_bytes() == before


def test_status_reports_missing_key_and_loose_permissions(tmp_path):
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    st = v.status()
    assert not st["healthy"] and st["key"]["present"] is False
    assert any("no vault key" in p for p in st["problems"])
    v.init()
    if os.name == "posix":
        os.chmod(v.key_path, 0o644)
        st = v.status()
        assert not st["healthy"] and any("group/others" in p for p in st["problems"])


def test_status_reports_tampered_or_corrupt_ledger(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("x")
    v.backup(tmp_path / "f", label="a")
    lines = v.ledger.path.read_text().splitlines()
    v.ledger.path.write_text(lines[0].replace('"a"', '"evil"') + "\n")
    st = v.status()
    assert not st["healthy"] and st["ledger"]["ok"] is False
    v.ledger.path.write_text("{not json\n")
    st = v.status()
    assert not st["healthy"] and "unreadable" in st["ledger"]["detail"]


def test_status_flags_failed_last_verify(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("x")
    e = v.backup(tmp_path / "f")
    (tmp_path / "home" / "store" / e["ref"]).write_bytes(b"garbage")
    assert v.verify()["restore_ok"] is False
    st = v.status()
    assert not st["healthy"] and st["last_verify"]["restore_ok"] is False


def test_cli_status_exit_codes(tmp_path, capsys):
    args = ["--home", str(tmp_path / "h")]
    assert main([*args, "status"]) == 2  # no key yet
    assert main([*args, "init"]) == 0
    capsys.readouterr()
    assert main([*args, "status"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["healthy"] is True and out["backend"] == "local"


# --- streaming backup -----------------------------------------------------------
@pytest.mark.parametrize("size", [
    0, 1, 15, 16, crypto.CHUNK - 1, crypto.CHUNK, crypto.CHUNK + 1,
    crypto.CHUNK + 16, 2 * crypto.CHUNK, 2 * crypto.CHUNK + 5,
])
def test_encrypt_writer_chunk_boundaries(size):
    key = crypto.generate_key()
    data = os.urandom(size)
    enc = io.BytesIO()
    writer = crypto.EncryptWriter(key, enc, size)
    for i in range(0, size, 10240):
        writer.write(data[i:i + 10240])
    digest = writer.finish()
    enc.seek(0)
    out = io.BytesIO()
    assert crypto.decrypt_stream(key, enc, out) == digest
    assert out.getvalue() == data


@pytest.mark.parametrize("declared,actual", [
    (10, crypto.CHUNK + 1),
    (crypto.CHUNK + 1, 10),
    (2 * crypto.CHUNK, 2 * crypto.CHUNK + 1),
])
def test_encrypt_writer_rejects_size_changing_chunk_count(declared, actual):
    writer = crypto.EncryptWriter(crypto.generate_key(), io.BytesIO(), declared)
    with pytest.raises(crypto.SourceChangedError):
        writer.write(bytes(actual))
        writer.finish()


def test_backup_writes_no_plaintext_to_disk(tmp_path, monkeypatch):
    import tempfile

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    marker = b"TOP-SECRET-PLAINTEXT-MARKER"
    src = tmp_path / "secret.bin"
    src.write_bytes(marker * 100_000)  # several chunks
    v = make(tmp_path)
    seen = {}
    real_put = v.backend.put

    def put(path):
        seen.update({p.name: marker in p.read_bytes() for p in scratch.rglob("*") if p.is_file()})
        return real_put(path)

    monkeypatch.setattr(v.backend, "put", put)
    v.backup(src)
    assert seen == {"payload.cvault": False}
    out = tmp_path / "out"
    v.restore(out)
    assert (out / "secret.bin").read_bytes() == src.read_bytes()


@pytest.mark.parametrize("before,after", [(10, 3 * crypto.CHUNK), (3 * crypto.CHUNK, 10)])
def test_backup_fails_cleanly_if_source_changes_between_passes(tmp_path, monkeypatch, before, after):
    src = tmp_path / "growing.log"
    src.write_bytes(bytes(before))
    v = make(tmp_path)
    real = Vault._write_tar
    calls = []

    def write_tar(source, sink):
        if calls:
            src.write_bytes(bytes(after))
        calls.append(1)
        real(source, sink)

    monkeypatch.setattr(Vault, "_write_tar", staticmethod(write_tar))
    with pytest.raises(RuntimeError, match="changed during backup"):
        v.backup(src)
    assert v.ledger.entries() == []
    store = v.backend.root
    assert not store.exists() or list(store.iterdir()) == []


def test_backup_missing_source_records_nothing(tmp_path):
    v = make(tmp_path)
    with pytest.raises(FileNotFoundError):
        v.backup(tmp_path / "nope")
    assert v.ledger.entries() == []


@pytest.mark.parametrize("size", [0, 5, crypto.CHUNK, 3 * crypto.CHUNK + 7])
def test_decrypt_reader_seek_and_read(size):
    key = crypto.generate_key()
    data = os.urandom(size)
    enc = io.BytesIO()
    crypto.encrypt_stream(key, io.BytesIO(data), enc)
    enc.seek(0)
    reader = crypto.DecryptReader(key, enc)
    assert reader.read() == data
    assert reader.read(10) == b""
    # backward, forward, cross-chunk and past-the-end positions all match the plaintext
    for pos, n in [(0, 3), (size // 2, crypto.CHUNK + 9), (1, 1), (max(0, size - 2), 10), (size + 5, 4)]:
        assert reader.seek(pos) == pos
        assert reader.read(n) == data[pos:pos + n]
        assert reader.tell() == max(pos, min(pos + n, size))


def test_decrypt_reader_rejects_wrong_key():
    enc = io.BytesIO()
    crypto.encrypt_stream(crypto.generate_key(), io.BytesIO(b"x" * 100), enc)
    enc.seek(0)
    with pytest.raises(crypto.DecryptionError):
        crypto.DecryptReader(crypto.generate_key(), enc).read(1)


def test_restore_and_verify_write_no_decrypted_tar(tmp_path, monkeypatch):
    import tarfile
    import tempfile

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    marker = b"TOP-SECRET-PLAINTEXT-MARKER"
    src = tmp_path / "docs"
    src.mkdir()
    (src / "big.bin").write_bytes(marker * 100_000)  # several chunks
    (src / "small.txt").write_text("after the big one")
    v = make(tmp_path)
    v.backup(src)

    def scratch_files():
        return {p.name: marker in p.read_bytes() for p in scratch.rglob("*") if p.is_file()}

    seen = []
    real_decrypt = crypto.decrypt_stream

    def decrypt(*args):
        sha = real_decrypt(*args)
        seen.append(scratch_files())
        return sha

    real_extractall = tarfile.TarFile.extractall

    def extractall(self, *args, **kwargs):
        real_extractall(self, *args, **kwargs)
        seen.append(scratch_files())

    monkeypatch.setattr(crypto, "decrypt_stream", decrypt)
    monkeypatch.setattr(tarfile.TarFile, "extractall", extractall)
    assert v.verify()["restore_ok"]
    out = tmp_path / "out"
    v.restore(out)
    assert seen == [{"fetched.cvault": False}] * 3
    assert (out / "docs" / "big.bin").read_bytes() == marker * 100_000
    assert (out / "docs" / "small.txt").read_text() == "after the big one"


def test_restore_digest_mismatch_extracts_nothing(tmp_path, monkeypatch):
    (tmp_path / "f").write_text("data")
    v = make(tmp_path)
    entry = v.backup(tmp_path / "f")
    monkeypatch.setattr(v, "_find", lambda seq: {**entry, "plaintext_sha256": "0" * 64})
    with pytest.raises(crypto.DecryptionError):
        v.restore(tmp_path / "out")
    assert not (tmp_path / "out").exists()


@pytest.mark.skipif(not hasattr(os, "link"), reason="no hard links")
@pytest.mark.parametrize("link_fails", [False, True])
def test_restore_hardlinks_through_encrypted_stream(tmp_path, monkeypatch, link_fails):
    # if the filesystem refuses to link, tarfile seeks back and re-reads the target's data
    src = tmp_path / "docs"
    src.mkdir()
    data = os.urandom(2 * crypto.CHUNK + 11)
    (src / "a.bin").write_bytes(data)
    os.link(src / "a.bin", src / "b.bin")
    (src / "c.bin").write_bytes(data[::-1])
    v = make(tmp_path)
    v.backup(src)
    if link_fails:
        def refuse(*args, **kwargs):
            raise OSError("hard links not supported")

        monkeypatch.setattr(os, "link", refuse)
    v.restore(tmp_path / "out")
    for name, want in [("a.bin", data), ("b.bin", data), ("c.bin", data[::-1])]:
        assert (tmp_path / "out" / "docs" / name).read_bytes() == want
