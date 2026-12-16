"""`cvault prune` refuses to act on a history that no longer matches what was anchored."""
import pytest

from cumulus_vault import anchor as anc
from cumulus_vault.cli import main


# a pending attestation, as a calendar would return
PENDING = b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + b"\x06\x05a.com"


@pytest.fixture
def home(tmp_path, monkeypatch, capsys):
    """A vault with three backups and an anchor of the third."""
    monkeypatch.setattr(anc, "submit", lambda digest, calendars=None: [PENDING])
    home = tmp_path / "home"
    assert main(["--home", str(home), "init"]) == 0
    for text in ("a", "b", "c"):
        (tmp_path / "f").write_text(text)
        assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    assert main(["--home", str(home), "anchor"]) == 0
    capsys.readouterr()
    return home


def _snapshot(home):
    return (home / "ledger.jsonl").read_bytes(), sorted(p.name for p in (home / "store").iterdir())


def _truncate(home):
    ledger = home / "ledger.jsonl"
    ledger.write_text("".join(ledger.read_text().splitlines(keepends=True)[:2]))


def _prune(home, *extra):
    return main(["--home", str(home), "prune", "--keep-last", "1", *extra])


def test_matching_anchors_allow_prune(home, capsys):
    assert _prune(home, "--apply") == 0
    assert '"applied": true' in capsys.readouterr().out


@pytest.mark.parametrize("extra", [(), ("--apply",)])
def test_truncated_history_is_not_pruned(home, capsys, extra):
    _truncate(home)
    before = _snapshot(home)
    assert _prune(home, *extra) == 1
    err = capsys.readouterr().err
    assert "anchor files do not match the ledger (checkpoint-000002.json" in err
    assert "refusing to prune" in err
    assert _snapshot(home) == before


def test_unreadable_anchors_block_prune(home, capsys, monkeypatch):
    def broken(entries, out_dir):
        raise OSError("no access")

    monkeypatch.setattr(anc, "mismatches", broken)
    before = _snapshot(home)
    assert _prune(home, "--apply") == 1
    assert "no access" in capsys.readouterr().err
    assert _snapshot(home) == before
