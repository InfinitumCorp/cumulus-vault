"""Entries with wrong field types must fail the checks cleanly and not block other restores.

The bad entries are written with a correct hash chain, so only the field types are wrong.
"""
import json

import pytest

from cumulus_vault.cli import main
from cumulus_vault.ledger import GENESIS, Ledger, LedgerError, _digest

BAD_RECORDS = {
    "no-type": {},
    "type-not-text": {"type": 7},
    "pruned-int": {"type": "prune", "pruned": 5},
    "pruned-nested": {"type": "prune", "pruned": [[1]]},
    "pruned-text": {"type": "prune", "pruned": ["0"]},
    "size-text": {"type": "backup", "encrypted_bytes": "lots"},
    "size-infinite": {"type": "backup", "encrypted_bytes": float("inf")},
    "size-list": {"type": "backup", "encrypted_bytes": [1]},
    "size-negative": {"type": "backup", "encrypted_bytes": -1},
    "result-int": {"type": "verify", "result": 5},
    "result-list": {"type": "verify", "result": [1]},
}


@pytest.fixture
def vault(tmp_path, capsys):
    """A vault with one good backup (seq 0)."""
    home = tmp_path / "home"
    (tmp_path / "f").write_text("payload")
    assert main(["--home", str(home), "init"]) == 0
    assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    capsys.readouterr()
    return home


@pytest.fixture(params=list(BAD_RECORDS))
def malformed(vault, request):
    Ledger(vault / "ledger.jsonl").append(BAD_RECORDS[request.param])
    return vault


def test_ledger_verify_names_the_entry(malformed):
    ok, detail = Ledger(malformed / "ledger.jsonl").verify()
    assert ok is False and detail.startswith("entry 1: ")


@pytest.mark.parametrize("command", ["status", "verify", "log"])
def test_cli_checks_exit_2_without_crashing(malformed, capsys, command):
    before = (malformed / "ledger.jsonl").read_bytes()
    assert main(["--home", str(malformed), command]) == 2
    out = capsys.readouterr()
    assert "entry 1: " in out.out + out.err
    assert "Traceback" not in out.err and "error:" not in out.err
    assert (malformed / "ledger.jsonl").read_bytes() == before


def test_good_backup_is_still_restorable(malformed, tmp_path):
    dest = tmp_path / "out"
    assert main(["--home", str(malformed), "restore", str(dest), "--seq", "0"]) == 0
    assert (dest / "f").read_text() == "payload"


@pytest.mark.parametrize("seq", [[1], {"a": 1}, "x", None], ids=["list", "dict", "str", "null"])
def test_status_survives_a_damaged_seq(vault, capsys, seq):
    ledger = vault / "ledger.jsonl"
    entry = json.loads(ledger.read_text())
    entry["seq"] = seq
    ledger.write_text(json.dumps(entry) + "\n")
    assert main(["--home", str(vault), "status"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["ledger"]["ok"] is False and report["backups"]["live"] == 1


@pytest.mark.parametrize("head", [None, 5], ids=["missing", "int"])
def test_append_is_refused_without_a_usable_head_hash(tmp_path, head):
    path = tmp_path / "ledger.jsonl"
    record = {"seq": 0, "type": "backup", **({} if head is None else {"entry_hash": head})}
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(LedgerError):
        Ledger(path).append({"type": "verify"})
    assert path.read_text() == json.dumps(record) + "\n"


GOOD_FIELDS = {"backend": "local", "ref": "0" * 64, "plaintext_sha256": "0" * 64}
UNUSABLE = [("absent", None), ("number", 5), ("empty", "")]


@pytest.mark.parametrize("field", list(GOOD_FIELDS))
@pytest.mark.parametrize("value", [v for _, v in UNUSABLE], ids=[n for n, _ in UNUSABLE])
def test_incomplete_backup_entry_is_reported_and_blocks_prune(vault, capsys, field, value):
    record = {"type": "backup", **GOOD_FIELDS, field: value}
    if value is None:
        del record[field]
    Ledger(vault / "ledger.jsonl").append(record)
    before = (vault / "ledger.jsonl").read_bytes()
    assert Ledger(vault / "ledger.jsonl").verify() == (False, f"entry 1: missing or invalid field {field!r}")
    assert main(["--home", str(vault), "status"]) == 2
    # the incomplete entry is the newest: pruning to it would drop the only good backup
    assert main(["--home", str(vault), "prune", "--keep-last", "1", "--apply"]) == 1
    assert "refusing to prune" in capsys.readouterr().err
    assert (vault / "ledger.jsonl").read_bytes() == before


@pytest.mark.parametrize("field", ["ref", "plaintext_sha256"])
def test_restore_and_verify_say_which_field_is_missing(vault, tmp_path, capsys, field):
    record = {"type": "backup", **GOOD_FIELDS}
    del record[field]
    Ledger(vault / "ledger.jsonl").append(record)
    expected = f"backup 1: ledger entry has a missing or invalid field {field!r}"
    assert main(["--home", str(vault), "restore", str(tmp_path / "out")]) == 1
    assert expected in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
    assert main(["--home", str(vault), "verify", "--seq", "1"]) == 2
    assert json.loads(capsys.readouterr().out)["error"] == expected


def _rechain(path, entries):
    """Write ``entries`` with a correct hash chain, keeping whatever ``seq`` each one carries."""
    prev = GENESIS
    for entry in entries:
        entry["prev_hash"] = prev
        entry["entry_hash"] = prev = _digest(entry)
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries))


@pytest.mark.parametrize("seq", [True, 1.0], ids=["bool", "float"])
def test_non_integer_seq_fails_the_check_and_blocks_prune(vault, tmp_path, capsys, seq):
    # True == 1 and 1.0 == 1, so a plain comparison with the position accepts both
    assert main(["--home", str(vault), "backup", str(tmp_path / "f")]) == 0
    ledger = Ledger(vault / "ledger.jsonl")
    entries = ledger.entries()
    entries[1]["seq"] = seq
    _rechain(ledger.path, entries)
    before = ledger.path.read_bytes()
    assert ledger.verify() == (False, "entry 1: sequence mismatch")
    assert main(["--home", str(vault), "prune", "--keep-last", "1", "--apply"]) == 1
    assert "refusing to prune" in capsys.readouterr().err
    assert ledger.path.read_bytes() == before


@pytest.mark.parametrize("seq", ["absent", None, "x", [1]], ids=["absent", "null", "str", "list"])
def test_default_restore_and_verify_work_with_a_damaged_seq(vault, tmp_path, capsys, seq):
    ledger = vault / "ledger.jsonl"
    entry = json.loads(ledger.read_text())
    if seq == "absent":
        del entry["seq"]
    else:
        entry["seq"] = seq
    ledger.write_text(json.dumps(entry) + "\n")

    dest = tmp_path / "out"
    assert main(["--home", str(vault), "restore", str(dest)]) == 0
    out = capsys.readouterr()
    assert (dest / "f").read_text() == "payload"
    assert "Restored the newest backup" in out.out
    assert "damaged seq" in out.err and "cvault verify" in out.err

    assert main(["--home", str(vault), "verify"]) == 2  # the ledger itself is still damaged
    result = json.loads(capsys.readouterr().out)
    assert result["ledger_ok"] is False and result["restore_ok"] is True
    assert result["backup_seq"] is None and "error" not in result
