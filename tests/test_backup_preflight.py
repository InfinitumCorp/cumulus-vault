"""backup must not store an archive it cannot record, and must never lose the ref of one it did."""
import pytest

from cumulus_vault.ledger import LedgerError
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.init()
    (tmp_path / "data.txt").write_text("first")
    v.backup(tmp_path / "data.txt")
    (tmp_path / "data.txt").write_text("second")
    return v


def _torn(path):
    path.write_bytes(path.read_bytes() + b'{"type": "back')


def _no_newline(path):
    path.write_bytes(path.read_bytes().rstrip(b"\n"))


def _no_hash(path):
    path.write_text(path.read_text() + '{"type": "note"}\n')


def _garbage_line(path):
    path.write_text("not json\n" + path.read_text())


@pytest.mark.parametrize("damage", [_torn, _no_newline, _no_hash, _garbage_line])
def test_unappendable_ledger_stops_backup_before_anything_is_stored(vault, tmp_path, monkeypatch, damage):
    damage(vault.ledger.path)
    before = vault.ledger.path.read_bytes()
    stored = []
    monkeypatch.setattr(vault.backend, "put", stored.append)
    with pytest.raises(LedgerError):
        vault.backup(tmp_path / "data.txt")
    assert stored == []
    assert vault.ledger.path.read_bytes() == before


@pytest.mark.parametrize("failure", [OSError("No space left on device"), LedgerError("last entry is incomplete")])
def test_failure_to_record_a_stored_archive_names_its_ref(vault, tmp_path, monkeypatch, failure):
    refs = []
    put = vault.backend.put

    def _put(path):
        refs.append(put(path))
        return refs[-1]

    def _append(_record):
        raise failure

    monkeypatch.setattr(vault.backend, "put", _put)
    monkeypatch.setattr(vault.ledger, "append", _append)
    with pytest.raises(RuntimeError) as err:
        vault.backup(tmp_path / "data.txt")
    message = str(err.value)
    assert refs[0] in message and "local" in message and str(failure) in message
