"""One object that cannot be moved aside must not strand the rest of a prune."""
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


def _fail_moving(monkeypatch, ref):
    real = os.replace

    def replace(src, dst, *args, **kwargs):
        if os.path.basename(src) == ref:
            raise PermissionError(13, "Permission denied", str(src))
        return real(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", replace)


def _prune(home):
    return main(["--home", str(home), "prune", "--keep-last", "1", "--apply"])


def test_other_objects_are_still_retired_and_failure_is_reported(home, monkeypatch, capsys):
    first, second, third = _refs(home)
    _fail_moving(monkeypatch, first)
    assert _prune(home) == 2
    out, err = capsys.readouterr()
    plan = json.loads(out)
    assert plan["applied"] is True
    assert plan["retired_objects"] == [1]
    assert plan["retire_failed"] == [0]
    assert "#0" in err and "Permission denied" in err
    assert (home / "store" / "pruned" / second).exists()
    assert (home / "store" / first).exists()
    assert (home / "store" / third).exists()


def test_rerun_retires_what_was_left_without_a_second_ledger_entry(home, monkeypatch, capsys):
    first = _refs(home)[0]
    with monkeypatch.context() as m:
        _fail_moving(m, first)
        assert _prune(home) == 2
    capsys.readouterr()
    ledger = (home / "ledger.jsonl").read_bytes()

    assert _prune(home) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["prune"] == []
    assert plan["retired_objects"] == [0]
    assert (home / "store" / "pruned" / first).exists()
    assert not (home / "store" / first).exists()
    assert (home / "ledger.jsonl").read_bytes() == ledger


def test_dry_run_does_not_retry(home, monkeypatch, capsys):
    first = _refs(home)[0]
    with monkeypatch.context() as m:
        _fail_moving(m, first)
        assert _prune(home) == 2
    assert main(["--home", str(home), "prune", "--keep-last", "1"]) == 0
    assert (home / "store" / first).exists()
