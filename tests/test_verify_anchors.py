"""`cvault verify` fails when the ledger no longer matches what was anchored."""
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


def _verify(home, capsys):
    code = main(["--home", str(home), "verify"])
    out = capsys.readouterr()
    return code, json.loads(out.out), out.err


def _truncate(home):
    ledger = home / "ledger.jsonl"
    ledger.write_text(ledger.read_text().splitlines()[0] + "\n")


def test_matching_anchors_pass(home, capsys):
    code, res, err = _verify(home, capsys)
    assert (code, res["anchor_mismatches"], err) == (0, [], "")


def test_truncated_history_fails_every_time(home, capsys):
    # the chain stays valid and the older backup restores, so only the anchor can tell
    _truncate(home)
    # the first run appends its result at the anchored seq; that must not hide the mismatch
    for _ in range(2):
        code, res, err = _verify(home, capsys)
        assert code == 2
        assert res["ledger_ok"] and res["restore_ok"]
        assert "checkpoint-000001.json" in res["anchor_mismatches"]
        assert "warning: anchor files do not match the ledger (checkpoint-000001.json" in err


def test_anchor_check_error_fails_but_still_tests_the_restore(home, capsys, monkeypatch):
    def broken(entries, out_dir):
        raise OSError("no access")

    monkeypatch.setattr(anc, "mismatches", broken)
    code, res, err = _verify(home, capsys)
    assert code == 2
    assert res["restore_ok"] is True
    assert res["anchor_error"] == "no access"
    assert "warning: could not check the anchor files: no access" in err
