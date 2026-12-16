"""Restore still works, but says so when the history it restores from cannot be trusted."""
import json

import pytest

from cumulus_vault import anchor as anc
from cumulus_vault.cli import main


# a pending attestation, as a calendar would return
PENDING = b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + b"\x06\x05a.com"


@pytest.fixture
def home(tmp_path, monkeypatch, capsys):
    """A vault with two good backups and an anchor of the second."""
    monkeypatch.setattr(anc, "submit", lambda digest, calendars=None: [PENDING])
    home = tmp_path / "home"
    assert main(["--home", str(home), "init"]) == 0
    for text in ("old", "new"):
        (tmp_path / "f").write_text(text)
        assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    assert main(["--home", str(home), "anchor"]) == 0
    capsys.readouterr()
    return home


def _restore(home, tmp_path, capsys):
    dest = tmp_path / "out"
    assert main(["--home", str(home), "restore", str(dest)]) == 0
    return (dest / "f").read_text(), capsys.readouterr().err


def test_healthy_vault_restores_without_warnings(home, tmp_path, capsys):
    assert _restore(home, tmp_path, capsys) == ("new", "")


def test_altered_entry_is_reported(home, tmp_path, capsys):
    ledger = home / "ledger.jsonl"
    lines = ledger.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["label"] = "edited"
    ledger.write_text("\n".join([json.dumps(entry), *lines[1:]]) + "\n")
    text, err = _restore(home, tmp_path, capsys)
    assert text == "new"
    assert "warning: ledger check failed: entry 0: contents altered" in err


def test_truncated_history_is_reported_against_the_anchor(home, tmp_path, capsys):
    # dropping the newest entry leaves a valid chain, so only the anchor can tell
    ledger = home / "ledger.jsonl"
    ledger.write_text(ledger.read_text().splitlines()[0] + "\n")
    text, err = _restore(home, tmp_path, capsys)
    assert text == "old"
    assert "warning: anchor files do not match the ledger (checkpoint-000001.json" in err
    assert "ledger check failed" not in err


def test_anchor_check_error_does_not_block_restore(home, tmp_path, capsys, monkeypatch):
    def broken(entries, out_dir):
        raise OSError("no access")

    monkeypatch.setattr(anc, "mismatches", broken)
    text, err = _restore(home, tmp_path, capsys)
    assert text == "new"
    assert "warning: could not check the anchor files: no access" in err
