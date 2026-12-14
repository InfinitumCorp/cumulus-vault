"""A damaged ledger line must fail the checks cleanly, never crash with a Python error."""
import json

import pytest

from cumulus_vault.cli import main
from cumulus_vault.ledger import Ledger, LedgerError

BAD_LINES = [
    b"5", b"[1]", b'"text"', b"null", b"true", b"{broken", b"\xff\xfe",
    b"[" * 100_000,
]
IDS = ["int", "list", "str", "null", "bool", "broken", "binary", "deeply-nested"]


@pytest.fixture(params=BAD_LINES, ids=IDS)
def damaged(tmp_path, request, capsys):
    """A vault with one good backup followed by a damaged line."""
    home = tmp_path / "home"
    (tmp_path / "f").write_text("x")
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    ledger = home / "ledger.jsonl"
    ledger.write_bytes(ledger.read_bytes() + request.param + b"\n")
    capsys.readouterr()
    return home


def test_verify_reports_failure_instead_of_raising(damaged):
    ledger = Ledger(damaged / "ledger.jsonl")
    ok, detail = ledger.verify()
    assert ok is False and "ledger.jsonl" in detail
    with pytest.raises(LedgerError):
        ledger.entries()


@pytest.mark.parametrize("command", ["status", "verify", "log"])
def test_cli_checks_exit_2_and_leave_the_ledger_alone(damaged, capsys, command):
    before = (damaged / "ledger.jsonl").read_bytes()
    assert main(["--home", str(damaged), command]) == 2
    out = capsys.readouterr()
    assert "ledger.jsonl" in out.out + out.err
    assert "object has no attribute" not in out.out + out.err
    assert (damaged / "ledger.jsonl").read_bytes() == before


def test_append_is_refused(damaged):
    ledger = Ledger(damaged / "ledger.jsonl")
    before = ledger.path.read_bytes()
    with pytest.raises(LedgerError):
        ledger.append({"type": "verify"})
    assert ledger.path.read_bytes() == before


def test_bad_line_number_counts_blank_lines(tmp_path):
    path = tmp_path / "ledger.jsonl"
    path.write_text(json.dumps({"seq": 0}) + "\n\n7\n")
    assert "line 3 " in Ledger(path).verify()[1]
