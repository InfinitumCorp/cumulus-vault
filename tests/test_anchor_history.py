"""`cvault anchor` refuses a history that no longer matches any earlier anchor, not just the head's."""
import pytest

from cumulus_vault import anchor as anc
from cumulus_vault.cli import main


# a pending attestation, as a calendar would return
PENDING = b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + b"\x06\x05a.com"


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake(digest, calendars=None):
        seen.append(digest)
        return [PENDING]

    monkeypatch.setattr(anc, "submit", fake)
    return seen


def _entries(n, tag="a", keep=0):
    """``n`` entries; the first ``keep`` are the same whatever ``tag`` is."""
    return [{"seq": i, "entry_hash": ("a" if i < keep else tag) * 63 + str(i)} for i in range(n)]


def _files(path):
    return {p.name: p.read_bytes() for p in path.iterdir()}


@pytest.mark.parametrize(
    "altered",
    [_entries(2), _entries(5, "b"), _entries(5, "b", keep=2)],
    ids=["truncated", "rewritten-and-grown", "anchored-entry-replaced"],
)
def test_altered_history_is_not_anchored(tmp_path, calls, altered):
    anc.anchor(_entries(3), tmp_path)
    before = _files(tmp_path)
    with pytest.raises(RuntimeError, match=r"do not match the ledger \(checkpoint-000002\.json"):
        anc.anchor(altered, tmp_path)
    assert _files(tmp_path) == before
    assert len(calls) == 1  # nothing was sent to the calendars


def test_grown_history_is_anchored(tmp_path, calls):
    anc.anchor(_entries(3), tmp_path)
    cp, proof = anc.anchor(_entries(5), tmp_path)
    assert cp.name == "checkpoint-000004.json" and proof.exists()
    assert len(calls) == 2


def test_cli_anchor_refuses_a_truncated_ledger(tmp_path, calls, capsys):
    home = tmp_path / "home"
    assert main(["--home", str(home), "init"]) == 0
    for text in ("a", "b"):
        (tmp_path / "f").write_text(text)
        assert main(["--home", str(home), "backup", str(tmp_path / "f")]) == 0
    assert main(["--home", str(home), "anchor"]) == 0
    ledger = home / "ledger.jsonl"
    ledger.write_text(ledger.read_text().splitlines(keepends=True)[0])
    before = _files(home / "anchors")
    capsys.readouterr()

    assert main(["--home", str(home), "anchor"]) == 1

    assert "anchor files do not match the ledger" in capsys.readouterr().err
    assert _files(home / "anchors") == before
    assert len(calls) == 1
