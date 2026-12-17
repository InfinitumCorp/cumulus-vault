"""A ledger append that stops partway must not leave a torn line behind."""
import errno
import os

import pytest

from cumulus_vault.ledger import Ledger


def _fail_after_partial_write(monkeypatch, error):
    """Let the next ``os.write`` store only 10 bytes, then raise ``error``."""
    real = os.write
    calls = []

    def write(fd, data):
        calls.append(fd)
        if len(calls) == 1:
            return real(fd, bytes(data[:10]))
        raise error

    monkeypatch.setattr(os, "write", write)


@pytest.mark.parametrize("error", [OSError(errno.ENOSPC, "No space left on device"), SystemExit(143),
                                   KeyboardInterrupt()])
def test_partial_line_is_removed(tmp_path, monkeypatch, error):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    ledger.append({"type": "backup", "backend": "local", "ref": "a", "plaintext_sha256": "b"})
    before = ledger.path.read_bytes()

    with monkeypatch.context() as m:
        _fail_after_partial_write(m, error)
        with pytest.raises(type(error)):
            ledger.append({"type": "note"})

    assert ledger.path.read_bytes() == before
    assert ledger.tail_problem() is None
    assert ledger.append({"type": "note"})["seq"] == 1
    assert ledger.verify()[0]


def test_first_entry_partial_line_is_removed(tmp_path, monkeypatch):
    ledger = Ledger(tmp_path / "ledger.jsonl")
    with monkeypatch.context() as m:
        _fail_after_partial_write(m, OSError(errno.ENOSPC, "No space left on device"))
        with pytest.raises(OSError):
            ledger.append({"type": "note"})

    assert ledger.path.read_bytes() == b""
    assert ledger.append({"type": "note"})["seq"] == 0


def test_original_error_survives_a_failed_cleanup(tmp_path, monkeypatch):
    ledger = Ledger(tmp_path / "ledger.jsonl")

    def refuse(fd, length):
        raise OSError(errno.EIO, "cannot truncate")

    with monkeypatch.context() as m:
        _fail_after_partial_write(m, OSError(errno.ENOSPC, "No space left on device"))
        m.setattr(os, "ftruncate", refuse)
        with pytest.raises(OSError) as raised:
            ledger.append({"type": "note"})

    assert raised.value.errno == errno.ENOSPC
    assert ledger.tail_problem()  # still reported, so nothing is appended after the torn line


def test_complete_line_is_kept_when_fsync_fails(tmp_path, monkeypatch):
    # the whole record reached the file; dropping it could lose the only ref to a stored archive
    ledger = Ledger(tmp_path / "ledger.jsonl")

    def fail(fd):
        raise OSError(errno.EIO, "fsync failed")

    with monkeypatch.context() as m:
        m.setattr(os, "fsync", fail)
        with pytest.raises(OSError):
            ledger.append({"type": "note"})

    assert ledger.verify() == (True, "1 entries verified")
