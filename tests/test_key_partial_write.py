"""A key write that stops partway must not leave a partial key file behind."""
import errno
import os

import pytest

from cumulus_vault.storage import make_backend
from cumulus_vault.vault import Vault

OLD = bytes(range(64))
NEW = bytes(range(64, 128))
ERRORS = [OSError(errno.ENOSPC, "No space left on device"), SystemExit(143), KeyboardInterrupt()]


def _vault(tmp_path):
    return Vault(tmp_path / "vault", make_backend("local", tmp_path / "vault" / "store"))


def _fail_write(monkeypatch, error, nth=1):
    """Cut the file of the ``nth`` fsync down to 10 bytes and raise ``error``."""
    real = os.fsync
    calls = []

    def fsync(fd):
        calls.append(fd)
        if len(calls) == nth:
            os.ftruncate(fd, 10)
            raise error
        return real(fd)

    monkeypatch.setattr(os, "fsync", fsync)


def _files(home):
    return sorted(str(p.relative_to(home)) for p in home.rglob("*") if p.is_file())


@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("install", [lambda v: v.init(), lambda v: v.import_master_key(NEW)],
                         ids=["init", "import"])
def test_failed_install_leaves_no_key(tmp_path, monkeypatch, install, error):
    vault = _vault(tmp_path)

    with monkeypatch.context() as m:
        _fail_write(m, error)
        with pytest.raises(type(error)):
            install(vault)

    assert not vault.key_path.exists()
    install(vault)  # a retry is not blocked by leftovers
    assert len(vault.key_path.read_bytes()) == 64


@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("nth", [1, 2], ids=["archive-old-key", "stage-new-key"])
def test_failed_rotation_keeps_old_key_and_no_partial_files(tmp_path, monkeypatch, nth, error):
    vault = _vault(tmp_path)
    vault.import_master_key(OLD)

    with monkeypatch.context() as m:
        _fail_write(m, error, nth)
        with pytest.raises(type(error)):
            vault.rotate_master_key(NEW)

    assert vault.key_path.read_bytes() == OLD
    assert not list(vault.home.glob("vault.key.*.new"))
    assert all(p.read_bytes() == OLD for p in vault.retired_dir.glob("*"))
    archived = vault.rotate_master_key(NEW)
    assert vault.key_path.read_bytes() == NEW
    assert archived.read_bytes() == OLD


def test_failed_swap_removes_staged_key(tmp_path, monkeypatch):
    vault = _vault(tmp_path)
    vault.import_master_key(OLD)

    def replace(src, dst):
        raise OSError(errno.EIO, "I/O error")

    with monkeypatch.context() as m:
        m.setattr(os, "replace", replace)
        with pytest.raises(OSError):
            vault.rotate_master_key(NEW)

    assert vault.key_path.read_bytes() == OLD
    assert not list(vault.home.glob("vault.key.*.new"))


def test_existing_key_is_never_removed(tmp_path):
    vault = _vault(tmp_path)
    vault.import_master_key(OLD)
    before = _files(vault.home)

    with pytest.raises(FileExistsError):
        vault.init()

    assert _files(vault.home) == before
    assert vault.key_path.read_bytes() == OLD
