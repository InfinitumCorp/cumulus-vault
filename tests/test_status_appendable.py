"""`status` must not call a vault healthy when its ledger refuses new entries."""
import json
import os

import pytest

from cumulus_vault.cli import main


@pytest.fixture
def home(tmp_path, capsys):
    home = tmp_path / "home"
    assert main(["--home", str(home), "init"]) == 0
    (tmp_path / "f").write_text("a")
    assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    capsys.readouterr()
    return home


def _status(home, capsys):
    capsys.readouterr()
    code = main(["--home", str(home), "status"])
    out, err = capsys.readouterr()
    return code, json.loads(out), err


def test_healthy_vault_reports_no_append_error(home, capsys):
    code, st, _ = _status(home, capsys)
    assert code == 0 and st["healthy"] is True
    assert st["ledger"]["append_error"] is None


def test_unterminated_last_line_is_reported_and_matches_backup(home, tmp_path, capsys):
    ledger = home / "ledger.jsonl"
    before = ledger.read_bytes()
    ledger.write_bytes(before.rstrip(b"\n"))  # chain still verifies, but append refuses
    code, st, err = _status(home, capsys)
    assert code == 2
    assert st["healthy"] is False
    assert st["ledger"]["ok"] is True
    assert "incomplete" in st["ledger"]["append_error"]
    assert "cannot take new entries" in err
    # status itself changes nothing, and backup agrees with it
    assert ledger.read_bytes() == before.rstrip(b"\n")
    (tmp_path / "g").write_text("b")
    assert main(["--home", str(home), "backup", str(tmp_path / "g")]) != 0

    ledger.write_bytes(before)
    code, st, _ = _status(home, capsys)
    assert code == 0 and st["ledger"]["append_error"] is None


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs POSIX permissions as non-root")
def test_unwritable_ledger_is_reported(home, capsys):
    ledger = home / "ledger.jsonl"
    ledger.chmod(0o400)
    try:
        code, st, err = _status(home, capsys)
    finally:
        ledger.chmod(0o600)
    assert code == 2
    assert "not writable" in st["ledger"]["append_error"]
    assert "cannot take new entries" in err


def test_broken_chain_is_not_reported_twice(home, capsys):
    ledger = home / "ledger.jsonl"
    ledger.write_text(ledger.read_text().replace('"seq": 0', '"seq": 5', 1))
    code, st, _ = _status(home, capsys)
    assert code == 2
    assert st["ledger"]["ok"] is False
    assert "append_error" not in st["ledger"]
    assert not any("cannot take new entries" in p for p in st["problems"])
