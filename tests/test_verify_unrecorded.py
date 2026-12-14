"""A verify whose result cannot be written to the ledger still reports it, and exits 2."""
import json

import pytest

from cumulus_vault.cli import main
from cumulus_vault.ledger import Ledger


@pytest.fixture
def home(tmp_path, capsys):
    home = tmp_path / "vault"
    data = tmp_path / "data"
    data.mkdir()
    (data / "a.txt").write_text("hello")
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "backup", str(data)]) == 0
    capsys.readouterr()
    return home


def _verify(home, capsys):
    code = main(["--home", str(home), "verify"])
    out, err = capsys.readouterr()
    return code, json.loads(out), err


def _strip_final_newline(home):
    """The chain still verifies, but append refuses to add to an unterminated line."""
    path = home / "ledger.jsonl"
    path.write_bytes(path.read_bytes().rstrip(b"\n"))


def test_refused_append_keeps_the_result(home, capsys):
    _strip_final_newline(home)
    before = (home / "ledger.jsonl").read_bytes()
    code, res, err = _verify(home, capsys)
    assert code == 2
    assert res["ledger_ok"] and res["restore_ok"]
    assert "incomplete" in res["record_error"]
    assert "not recorded" in err
    assert (home / "ledger.jsonl").read_bytes() == before


def test_unwritable_ledger_keeps_the_result(home, capsys, monkeypatch):
    def _denied(self, record):
        raise PermissionError(13, "Permission denied", str(self.path))

    monkeypatch.setattr(Ledger, "append", _denied)
    code, res, err = _verify(home, capsys)
    assert code == 2
    assert res["restore_ok"]
    assert "Permission denied" in res["record_error"]
    assert "not recorded" in err


def test_recorded_verify_has_no_record_error(home, capsys):
    code, res, err = _verify(home, capsys)
    assert code == 0
    assert "record_error" not in res
    assert "not recorded" not in err
