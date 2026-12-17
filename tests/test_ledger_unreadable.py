"""A ledger that cannot be read must fail the checks like a damaged one, not abort them."""
import json
from pathlib import Path

import pytest

from cumulus_vault.cli import main


@pytest.fixture
def unreadable(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    (tmp_path / "f").write_text("x")
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    capsys.readouterr()
    real = Path.read_text

    def read_text(self, *args, **kwargs):
        if self.name == "ledger.jsonl":
            raise PermissionError(13, "Permission denied", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    return home


def test_verify_prints_a_failed_report(unreadable, capsys):
    before = (unreadable / "ledger.jsonl").read_bytes()
    assert main(["--home", str(unreadable), "verify"]) == 2
    res = json.loads(capsys.readouterr().out)
    assert res["ledger_ok"] is False and res["restore_ok"] is False
    assert "unreadable" in res["ledger"]
    assert (unreadable / "ledger.jsonl").read_bytes() == before


def test_log_exits_2_with_a_warning(unreadable, capsys):
    assert main(["--home", str(unreadable), "log"]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert "ledger check failed: ledger unreadable" in out.err


@pytest.mark.parametrize("command", [["prune", "--keep-last", "1", "--apply"], ["anchor"]])
def test_changing_commands_still_refuse(unreadable, capsys, command):
    before = (unreadable / "ledger.jsonl").read_bytes()
    assert main(["--home", str(unreadable), *command]) != 0
    assert "unreadable" in capsys.readouterr().err
    assert (unreadable / "ledger.jsonl").read_bytes() == before
    assert not list((unreadable / "anchors").glob("*"))
