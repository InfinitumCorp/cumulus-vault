"""`status` must report pruned backups whose objects are still in the active local store."""
import json
import os

import pytest

from cumulus_vault.cli import main


@pytest.fixture
def home(tmp_path, capsys):
    """A vault with three backups."""
    home = tmp_path / "home"
    assert main(["--home", str(home), "init"]) == 0
    for text in ("a", "b", "c"):
        (tmp_path / "f").write_text(text)
        assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    capsys.readouterr()
    return home


def _refs(home):
    entries = [json.loads(line) for line in (home / "ledger.jsonl").read_text().splitlines()]
    return [e["ref"] for e in entries if e["type"] == "backup"]


def _status(home, capsys):
    capsys.readouterr()
    code = main(["--home", str(home), "status"])
    out, err = capsys.readouterr()
    return code, json.loads(out), err


def _prune(home):
    return main(["--home", str(home), "prune", "--keep-last", "1", "--apply"])


def _prune_with_failed_move(home, monkeypatch, ref):
    real = os.replace

    def replace(src, dst, *args, **kwargs):
        if os.path.basename(src) == ref:
            raise PermissionError(13, "Permission denied", str(src))
        return real(src, dst, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(os, "replace", replace)
        assert _prune(home) == 2


def test_object_left_by_a_failed_move_is_reported_until_retired(home, monkeypatch, capsys):
    _prune_with_failed_move(home, monkeypatch, _refs(home)[0])
    code, st, err = _status(home, capsys)
    assert code == 2
    assert st["healthy"] is False
    assert st["backups"]["pruned_not_retired"] == [0]
    assert "#0" in err and "prune" in err

    assert _prune(home) == 0
    code, st, _ = _status(home, capsys)
    assert code == 0
    assert st["backups"]["pruned_not_retired"] == []


def test_clean_prune_and_unpruned_vault_report_nothing(home, capsys):
    code, st, _ = _status(home, capsys)
    assert (code, st["backups"]["pruned_not_retired"]) == (0, [])
    assert _prune(home) == 0
    code, st, _ = _status(home, capsys)
    assert (code, st["backups"]["pruned_not_retired"]) == (0, [])


def test_status_does_not_move_anything(home, monkeypatch, capsys):
    first = _refs(home)[0]
    _prune_with_failed_move(home, monkeypatch, first)
    _status(home, capsys)
    assert (home / "store" / first).exists()
    assert not (home / "store" / "pruned" / first).exists()


@pytest.mark.parametrize("ref", [None, 5, ["x"], "../../etc/passwd"])
def test_damaged_ref_on_a_pruned_entry_does_not_crash_status(home, capsys, ref):
    assert _prune(home) == 0
    path = home / "ledger.jsonl"
    entries = [json.loads(line) for line in path.read_text().splitlines()]
    entries[0]["ref"] = ref
    path.write_text("".join(json.dumps(e) + "\n" for e in entries))
    code, st, _ = _status(home, capsys)
    assert code == 2  # the ledger check reports the damage
    assert st["backups"]["pruned_not_retired"] == []
