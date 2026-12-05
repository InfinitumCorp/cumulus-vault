import hashlib
import io
import json
import os
import shutil
import struct
import tarfile
import threading
from pathlib import Path

import pytest

from cumulus_vault import crypto
from cumulus_vault.cli import main
from cumulus_vault.ledger import Ledger
from cumulus_vault.storage import LighthouseBackend, LocalBackend
from cumulus_vault.vault import Vault, _extract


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


class _NonSeekable:
    """Minimal pipe-like reader: no peek, no seek, no tell."""

    def __init__(self, data: bytes):
        self._f = io.BytesIO(data)

    def read(self, n: int = -1) -> bytes:
        return self._f.read(n)


def test_decrypt_works_on_non_seekable_stream():
    key = crypto.generate_key()
    data = b"y" * (crypto.CHUNK + 5)
    enc = io.BytesIO()
    h1 = crypto.encrypt_stream(key, io.BytesIO(data), enc)
    out = io.BytesIO()
    assert crypto.decrypt_stream(key, _NonSeekable(enc.getvalue()), out) == h1
    assert out.getvalue() == data
    raw = enc.getvalue()
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt_stream(key, _NonSeekable(raw[:-1]), io.BytesIO())


def test_rejects_oversized_chunk_length():
    """A crafted 4 GiB length must be rejected before reading that much."""
    key = crypto.generate_key()
    raw = crypto.MAGIC + b"s" * 16 + b"n" * 8 + struct.pack(">I", crypto.MAX_CT + 1) + b"x"
    with pytest.raises(crypto.DecryptionError, match="too large"):
        crypto.decrypt_stream(key, io.BytesIO(raw), io.BytesIO())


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


def test_backup_current_directory_gets_a_label(tmp_path, monkeypatch):
    """``Path(".").name`` is empty; the label must still be meaningful and the
    backup restorable under a concrete directory name."""
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.txt").write_text("hi")
    monkeypatch.chdir(work)
    v = make(tmp_path)
    e = v.backup(Path("."))
    assert e["label"] == "work"
    v.restore(tmp_path / "out")
    assert (tmp_path / "out" / "work" / "a.txt").read_text() == "hi"


def test_backup_parent_directory_restores(tmp_path, monkeypatch):
    """Archiving ``..`` literally produced an unrestorable member name."""
    parent = tmp_path / "proj"
    work = parent / "work"
    work.mkdir(parents=True)
    (parent / "top.txt").write_text("t")
    (work / "inner.txt").write_text("i")
    monkeypatch.chdir(work)
    v = make(tmp_path)
    e = v.backup(Path(".."))
    assert e["label"] == "proj"
    v.restore(tmp_path / "out")
    assert (tmp_path / "out" / "proj" / "top.txt").read_text() == "t"
    assert (tmp_path / "out" / "proj" / "work" / "inner.txt").read_text() == "i"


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


def test_concurrent_appends_keep_chain_intact(tmp_path):
    """Concurrent writers must not reuse ``seq``/``prev_hash`` (the read-then-
    append in ``Ledger.append`` is a race without the file lock)."""
    try:
        import fcntl  # noqa: F401
    except ImportError:
        pytest.skip("no advisory file locking on this platform")

    v = make(tmp_path)
    ledger = v.ledger
    n = 25
    barrier = threading.Barrier(n)
    errors = []

    def worker():
        try:
            barrier.wait()
            ledger.append({"type": "test"})
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    entries = ledger.entries()
    assert sorted(e["seq"] for e in entries) == list(range(n))
    assert ledger.verify()[0]


def test_concurrent_init_creates_one_key(tmp_path):
    """Check-then-write in ``init`` is a TOCTOU; O_EXCL must let exactly one
    caller create the key and report the rest as already existing."""
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    results = []
    barrier = threading.Barrier(2)

    def worker():
        barrier.wait()
        try:
            v.init()
            results.append("ok")
        except FileExistsError:
            results.append("exists")

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sorted(results) == ["exists", "ok"]
    assert len(v.key_path.read_bytes()) == 32


def test_wrong_key_fails_verify(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    v.key_path.write_bytes(crypto.generate_key())
    assert v.verify(record=False)["restore_ok"] is False


def test_cli_empty_env_falls_back_to_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CVAULT_HOME", "")
    monkeypatch.setenv("CVAULT_BACKEND", "")
    assert main(["init"]) == 0
    assert (tmp_path / ".cumulus-vault" / "vault.key").exists()
    assert main(["log"]) == 0  # empty backend must fall back to local


def test_cli(tmp_path, capsys):
    home = str(tmp_path / "h")
    (tmp_path / "f.txt").write_text("cli")
    assert main(["--home", home, "init"]) == 0
    assert main(["--home", home, "backup", str(tmp_path / "f.txt")]) == 0
    assert main(["--home", home, "verify"]) == 0
    assert main(["--home", home, "restore", str(tmp_path / "r")]) == 0
    assert (tmp_path / "r" / "f.txt").read_text() == "cli"


def _make_tar_archive() -> bytes:
    """A tar with a safe file, a ``..`` traversal entry and a symlink."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("good.txt")
        payload = b"hello"
        info.size = len(payload)
        info.mtime = 0
        tar.addfile(info, io.BytesIO(payload))

        evil = tarfile.TarInfo("../../pwned.txt")
        evil.size = 5
        evil.mtime = 0
        tar.addfile(evil, io.BytesIO(b"PWNED"))

        link = tarfile.TarInfo("evil_link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc"
        link.size = 0
        link.mtime = 0
        tar.addfile(link)
    return buf.getvalue()


def test_extract_blocks_traversal_and_special_files(tmp_path):
    """Safe extraction must work on pre-3.12 (no ``filter=`` kwarg) and safe
    there: on 3.10/3.11 the stdlib performs no traversal or link checks at all,
    so an unsafe member could write outside the vault. The manual safety pass
    must reject it with our own ValueError regardless of interpreter."""
    dest = Path(tmp_path) / "a" / "out"
    with tarfile.open(fileobj=io.BytesIO(_make_tar_archive()), mode="r") as tar:
        with pytest.raises(ValueError):
            _extract(tar, dest)
    # The safe entry is extracted and the dangerous ones never escape.
    assert (dest / "good.txt").read_text() == "hello"
    assert not (Path(tmp_path) / "pwned.txt").exists()
    assert not (dest / "pwned.txt").exists()
    assert not (dest / "evil_link").exists()
    assert not os.path.lexists(dest / "evil_link")


def test_extract_blocks_directory_traversal(tmp_path):
    """A directory member that escapes the destination must be refused too.

    Regression: the safety pass only validated regular files, so on 3.10/3.11 a
    ``../../escaped`` directory entry was silently created outside the vault."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        d = tarfile.TarInfo("../../escaped_dir")
        d.type = tarfile.DIRTYPE
        d.mtime = 0
        tar.addfile(d)
        f = tarfile.TarInfo("good.txt")
        f.size = 2
        f.mtime = 0
        tar.addfile(f, io.BytesIO(b"hi"))

    buf.seek(0)
    dest = Path(tmp_path) / "a" / "out"
    with tarfile.open(fileobj=buf, mode="r") as tar:
        with pytest.raises(ValueError):
            _extract(tar, dest)
    assert not (Path(tmp_path) / "escaped_dir").exists()


def test_extract_rejects_absolute_member(tmp_path):
    """An absolute member path would otherwise be written over its absolute
    location instead of into the destination."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        f = tarfile.TarInfo(str(tmp_path / "absolute.txt"))
        f.size = 2
        f.mtime = 0
        tar.addfile(f, io.BytesIO(b"hi"))
    buf.seek(0)
    dest = Path(tmp_path) / "a" / "out"
    with tarfile.open(fileobj=buf, mode="r") as tar:
        with pytest.raises(ValueError):
            _extract(tar, dest)


def test_restore_rejects_malicious_archive_end_to_end(tmp_path):
    """A malicious payload, even one validly encrypted with the vault key,
    cannot write outside the destination during restore. Regression for the
    portable safe-extraction fix."""
    v = make(tmp_path)

    # An attacker with the vault key crafts a payload tar that escapes `dest`.
    malicious = _make_tar_archive()
    enc = io.BytesIO()
    plain_sha = crypto.encrypt_stream(v._key(), io.BytesIO(malicious), enc)
    blob = tmp_path / "malicious.cvault"
    blob.write_bytes(enc.getvalue())
    ref = v.backend.put(blob)
    v.ledger.append({
        "type": "backup",
        "label": "evil",
        "source": str(tmp_path / "evil"),
        "backend": "local",
        "ref": ref,
        "plaintext_sha256": plain_sha,
        "encrypted_bytes": blob.stat().st_size,
        "created_at": 0,
    })

    dest = tmp_path / "a" / "out"
    with pytest.raises(ValueError):
        v.restore(dest)
    # Nothing escaped the destination.
    assert not (tmp_path / "pwned.txt").exists()
    assert not (dest / "evil_link").exists()


def test_extract_safe_nested_paths(tmp_path):
    """The stricter validation must not reject ordinary nested members."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        d = tarfile.TarInfo("sub")
        d.type = tarfile.DIRTYPE
        d.mtime = 0
        tar.addfile(d)
        f = tarfile.TarInfo("sub/a.txt")
        f.size = 2
        f.mtime = 0
        tar.addfile(f, io.BytesIO(b"hi"))
    buf.seek(0)
    dest = Path(tmp_path) / "out"
    dest.mkdir()
    with tarfile.open(fileobj=buf, mode="r") as tar:
        _extract(tar, dest)
    assert (dest / "sub" / "a.txt").read_bytes() == b"hi"


def test_ots_proof_parses_with_reference_client():
    """The hand-rolled .ots serialization must be readable by the official
    OpenTimestamps library. Skipped when that optional package is absent."""
    ots = pytest.importorskip("opentimestamps")
    from opentimestamps.core.notary import PendingAttestation
    from opentimestamps.core.serialize import (
        BytesDeserializationContext,
        StreamSerializationContext,
    )
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

    import cumulus_vault.anchor as anc

    digest = hashlib.sha256(b"checkpoint").digest()
    stamps = []
    for url in ("https://a.example", "https://b.example"):
        ts = Timestamp(digest)
        ts.attestations.add(PendingAttestation(url))
        sink = io.BytesIO()
        ts.serialize(StreamSerializationContext(sink))
        stamps.append(sink.getvalue())

    proof = anc.build_ots(digest, stamps)
    parsed = DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))
    assert parsed.file_digest == digest
    # Both calendar responses must survive the fork (not just the last one).
    seen, stack = set(), [parsed.timestamp]
    while stack:
        node = stack.pop()
        seen.update(str(a) for a in node.attestations)
        stack.extend(node.ops.values())
    assert seen == {
        "PendingAttestation('https://a.example')",
        "PendingAttestation('https://b.example')",
    }


def _fake_lighthouse(monkeypatch, response=None):
    from cumulus_vault import storage

    calls = {}

    class Response:
        def __init__(self, body=b"", payload=None):
            self._body = body
            self._payload = {"Hash": "CID"} if payload is None else payload
            self.ok = True

        def raise_for_status(self):
            pass

        def json(self):
            return self._payload

        def iter_content(self, size):
            for i in range(0, len(self._body), size):
                yield self._body[i:i + size]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    class FakeRequests:
        def post(self, url, **kw):
            calls["post"] = url
            calls["headers"] = kw["headers"]
            calls["uploaded"] = kw["files"]["file"][1].read()
            return response or Response()

        def get(self, url, **kw):
            calls["get"] = url
            calls["timeout"] = kw["timeout"]
            return Response(b"ciphertext")

    monkeypatch.setattr(storage, "requests", FakeRequests())
    return calls


def test_lighthouse_roundtrip(tmp_path, monkeypatch):
    calls = _fake_lighthouse(monkeypatch)
    backend = LighthouseBackend(api_key="secret", timeout=3)
    src = tmp_path / "payload.cvault"
    src.write_bytes(b"ciphertext")
    assert backend.put(src) == "CID"
    assert calls["post"] == LighthouseBackend.UPLOAD
    assert calls["headers"] == {"Authorization": "Bearer secret"}
    assert calls["uploaded"] == b"ciphertext"
    backend.get("CID", tmp_path / "out")
    assert calls["get"] == LighthouseBackend.GATEWAY + "CID"
    assert calls["timeout"] == 3
    assert (tmp_path / "out").read_bytes() == b"ciphertext"


def test_lighthouse_rejects_response_without_hash(tmp_path, monkeypatch):
    from cumulus_vault import storage

    class NoHash:
        def raise_for_status(self):
            pass

        def json(self):
            return {}

    class FakeRequests:
        def post(self, url, **kw):
            return NoHash()

    monkeypatch.setattr(storage, "requests", FakeRequests())
    src = tmp_path / "p"
    src.write_bytes(b"x")
    with pytest.raises(RuntimeError, match="Hash"):
        LighthouseBackend(api_key="k").put(src)


def test_lighthouse_requires_api_key(monkeypatch):
    monkeypatch.delenv("LIGHTHOUSE_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="LIGHTHOUSE_API_KEY"):
        LighthouseBackend()


def test_local_put_is_atomic_for_concurrent_readers(tmp_path, monkeypatch):
    """A ``get`` racing a ``put`` of the same content must never observe a
    truncated blob. Regression: ``put`` truncated the target in place, so a
    concurrent restore/verify could fail to decrypt a half-written file."""
    backend = LocalBackend(tmp_path / "store")
    src = tmp_path / "blob"
    data = os.urandom(256 * 1024)
    src.write_bytes(data)
    ref = backend.put(src)

    real_copy = shutil.copyfileobj
    started, release = threading.Event(), threading.Event()
    writer_ident = []

    def slow_copy(srcf, dstf, *a, **k):
        dstf.write(srcf.read(100 * 1024))
        if threading.get_ident() == writer_ident[0]:
            started.set()
            assert release.wait(5)
        real_copy(srcf, dstf, *a, **k)

    def write_blob():
        writer_ident.append(threading.get_ident())
        backend.put(src)

    monkeypatch.setattr(shutil, "copyfileobj", slow_copy)
    writer = threading.Thread(target=write_blob)
    writer.start()
    assert started.wait(5)
    # The rewrite is stalled half-way; the published ref must still be whole.
    got = tmp_path / "got"
    backend.get(ref, got)
    assert got.read_bytes() == data
    release.set()
    writer.join()

    assert (backend.root / ref).read_bytes() == data
    assert list(backend.root.glob(".put-*")) == []


def test_local_put_streams_large_file(tmp_path, monkeypatch):
    """The encrypted blob must not be slurped whole into memory for hashing."""
    backend = LocalBackend(tmp_path / "store")
    src = tmp_path / "blob"
    src.write_bytes(b"z" * 100)

    class NoReadBytes(Path):
        def read_bytes(self):  # pragma: no cover - would fail the test if hit
            raise AssertionError("read_bytes used")

    path = NoReadBytes(src)
    ref = backend.put(path)
    assert (backend.root / ref).read_bytes() == b"z" * 100


def test_init_survives_short_writes(tmp_path, monkeypatch):
    """A single short ``os.write`` used to leave a truncated key file, and
    every later backup then failed inside the cipher."""
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real_write(fd, bytes(data)[:7]))
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.init()
    assert len(v.key_path.read_bytes()) == 32
    (tmp_path / "f").write_text("x")
    v.backup(tmp_path / "f")
    v.restore(tmp_path / "out")
    assert (tmp_path / "out" / "f").read_text() == "x"


def test_init_removes_partial_key_on_failure(tmp_path, monkeypatch):
    real_write = os.write
    failed = []

    def maybe_short(fd, data):
        if not failed:
            real_write(fd, bytes(data)[:5])
            failed.append(True)
            raise OSError("disk full")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", maybe_short)
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    with pytest.raises(OSError):
        v.init()
    assert not v.key_path.exists()
    v.init()  # a retry must be able to create the key
    assert len(v.key_path.read_bytes()) == 32


def test_corrupt_short_key_is_reported(tmp_path):
    v = make(tmp_path)
    v.key_path.write_bytes(b"short")
    (tmp_path / "f").write_text("x")
    with pytest.raises(ValueError, match="corrupt vault key"):
        v.backup(tmp_path / "f")


def test_ledger_recovers_from_torn_append(tmp_path, monkeypatch):
    """A failed partial write used to leave a torn line that made every later
    ``entries()`` call (and thus every append) fail to parse the ledger."""
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")

    real_write = os.write
    calls = []

    def flaky(fd, data):
        if not calls:
            calls.append(True)
            real_write(fd, bytes(data)[:10])
            raise OSError("disk full")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", flaky)
    with pytest.raises(OSError):
        v.ledger.append({"type": "test"})
    monkeypatch.undo()

    assert len(v.ledger.entries()) == 1  # the torn bytes were rolled back
    v.ledger.append({"type": "test"})
    assert v.ledger.verify()[0]


def test_ledger_ignores_and_repairs_torn_tail(tmp_path):
    """A crash between the partial write and the rollback leaves no newline at
    EOF; readers must ignore it and the next append must not glue onto it."""
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    with open(v.ledger.path, "ab") as f:
        f.write(b'{"type": "half')

    assert len(v.ledger.entries()) == 1
    assert v.ledger.verify()[0]
    v.ledger.append({"type": "test"})
    assert len(v.ledger.entries()) == 2
    assert v.ledger.verify()[0]


def test_ledger_verify_reports_non_object_entry(tmp_path):
    """A JSON array (or other non-object) line used to make verify raise
    AttributeError instead of reporting the tampering."""
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    with open(v.ledger.path, "a") as f:
        f.write("[1, 2]\n")

    assert v.ledger.verify()[0] is False
    res = v.verify(record=False)  # must report, not raise
    assert res["ledger_ok"] is False


def test_ledger_keeps_complete_entry_missing_its_newline(tmp_path):
    """A record fully written except for the terminator was committed; it must
    not be lost, and the next append must not be glued onto it."""
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    v.ledger.path.write_bytes(v.ledger.path.read_bytes().rstrip(b"\n"))

    assert len(v.ledger.entries()) == 1
    v.ledger.append({"type": "test"})
    assert len(v.ledger.entries()) == 2
    assert v.ledger.verify()[0]


def test_ledger_handles_tail_cut_inside_multibyte_char(tmp_path):
    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    with open(v.ledger.path, "ab") as f:
        f.write(b'{"label": "\xc3')  # first byte of a 2-byte UTF-8 character

    assert len(v.ledger.entries()) == 1
    v.ledger.append({"type": "test"})
    assert len(v.ledger.entries()) == 2
    assert v.ledger.verify()[0]


def test_read_salt_validates_header():
    salt = b"s" * 16
    assert crypto.read_salt(io.BytesIO(crypto.MAGIC + salt + b"n" * 8)) == salt
    with pytest.raises(crypto.DecryptionError, match="truncated"):
        crypto.read_salt(io.BytesIO(crypto.MAGIC + b"s" * 4))


def test_short_base_nonce_reports_truncation():
    key = crypto.generate_key()
    raw = crypto.MAGIC + b"s" * 16 + b"b" * 3
    with pytest.raises(crypto.DecryptionError, match="truncated"):
        crypto.decrypt_stream(key, io.BytesIO(raw), io.BytesIO())


def test_extract_restores_legacy_contiguous_regular_file(tmp_path):
    """CONTTYPE is still a regular file; the type tuple used to drop it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("cont.txt")
        info.type = tarfile.CONTTYPE
        info.size = 2
        info.mtime = 0
        tar.addfile(info, io.BytesIO(b"hi"))
    buf.seek(0)

    dest = tmp_path / "out"
    with tarfile.open(fileobj=buf) as tar:
        _extract(tar, dest)
    assert (dest / "cont.txt").read_bytes() == b"hi"


def test_submit_posts_digest_and_skips_bad_calendars(monkeypatch):
    import requests

    from cumulus_vault import anchor as anc

    calls = []

    class Response:
        def __init__(self, ok=True, content=b"proof"):
            self.ok = ok
            self.content = content

    def post(url, **kw):
        calls.append((url, kw))
        if "down" in url:
            raise requests.RequestException("offline")
        if "error" in url:
            return Response(ok=False)
        if "empty" in url:
            return Response(content=b"")
        return Response()

    monkeypatch.setattr(anc.requests, "post", post)
    calendars = ["https://down/", "https://error", "https://empty", "https://good/"]
    assert anc.submit(b"digest", calendars) == [b"proof"]
    assert [c[0] for c in calls] == [c.rstrip("/") + "/digest" for c in calendars]
    assert calls[0][1]["data"] == b"digest"
    assert calls[0][1]["headers"]["Accept"] == "application/vnd.opentimestamps.v1"


def test_submit_raises_when_all_calendars_fail(monkeypatch):
    import requests

    from cumulus_vault import anchor as anc

    def post(url, **kw):
        raise requests.RequestException("offline")

    monkeypatch.setattr(anc.requests, "post", post)
    with pytest.raises(RuntimeError, match="no OpenTimestamps calendar"):
        anc.submit(b"digest", ["https://a", "https://b"])


def test_anchor_leaves_no_checkpoint_when_calendars_fail(tmp_path, monkeypatch):
    """A failed submit must not leave a checkpoint that looks anchored."""
    from cumulus_vault import anchor as anc

    v = make(tmp_path)
    (tmp_path / "f").write_text("1")
    v.backup(tmp_path / "f")
    monkeypatch.setattr(anc, "submit", lambda d, c=None: (_ for _ in ()).throw(RuntimeError("offline")))
    out = tmp_path / "anchors"
    with pytest.raises(RuntimeError):
        anc.anchor(v.ledger.entries(), out)
    assert list(out.iterdir()) == []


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
