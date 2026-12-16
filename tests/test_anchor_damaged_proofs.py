"""A saved proof with unusable calendar data proves nothing, so it must not look healthy."""
import hashlib

import pytest

from cumulus_vault import anchor as anc
from cumulus_vault.cli import main
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault

PENDING = b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + b"\x06\x05a.com"
BITCOIN = b"\x00" + bytes.fromhex("0588960d73d71901") + b"\x03\x80\xb5\x18"
JUNK = [b"", b"<html>Please log in</html>", (b"\x08" + PENDING)[:-2], b"\x08" + PENDING + b"extra"]


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "store"))
    v.init()
    src = tmp_path / "data"
    src.mkdir()
    (src / "f").write_text("x")
    v.backup(src)
    return v


def _save_proof(vault, body):
    """Anchor files for the current head, with ``body`` as the proof's calendar data."""
    head = vault.ledger.entries()[-1]
    out = vault.home / "anchors"
    out.mkdir(exist_ok=True)
    content = anc._checkpoint_content(head["seq"], head["entry_hash"])
    checkpoint = out / f"checkpoint-{head['seq']:06d}.json"
    checkpoint.write_bytes(content)
    proof = out / (checkpoint.name + ".ots")
    proof.write_bytes(anc.HEADER + anc.OP_SHA256 + hashlib.sha256(content).digest() + body)
    return proof


@pytest.mark.parametrize("body", JUNK)
def test_status_reports_a_damaged_proof(vault, body):
    proof = _save_proof(vault, body)
    st = vault.status()
    assert st["anchor_damaged_proofs"] == [proof.name]
    assert not st["healthy"]
    assert any(proof.name in p for p in st["problems"])


@pytest.mark.parametrize("body", JUNK)
def test_anchor_does_not_claim_a_damaged_proof(vault, monkeypatch, capsys, body):
    proof = _save_proof(vault, body)
    before = proof.read_bytes()
    monkeypatch.setattr(anc.requests, "post", lambda *a, **k: pytest.fail("contacted a calendar"))
    assert main(["--home", str(vault.home), "anchor"]) == 2
    out = capsys.readouterr()
    assert "Anchored" not in out.out and "not anchored" in out.err
    assert proof.read_bytes() == before


@pytest.mark.parametrize("body", [
    b"\x08" + PENDING,
    b"\xff" + PENDING + b"\x08" + BITCOIN,  # forked: still pending at one calendar, upgraded at another
    b"\xf0\x80\x02" + b"t" * 256 + b"\x08\x08" + BITCOIN,  # upgraded, with transaction data appended
])
def test_pending_and_upgraded_proofs_are_healthy(vault, body):
    _save_proof(vault, body)
    st = vault.status()
    assert st["anchor_damaged_proofs"] == []
    assert st["healthy"], st["problems"]


def test_an_old_damaged_proof_does_not_block_prune_or_a_new_anchor(vault, tmp_path, monkeypatch):
    old = _save_proof(vault, b"junk")
    vault.backup(tmp_path / "data")
    monkeypatch.setattr(anc, "submit", lambda digest, calendars: [b"\x08" + PENDING])
    anc.anchor(vault.ledger.entries(), vault.home / "anchors")
    vault.prune(1, apply=True)
    assert vault.status()["anchor_damaged_proofs"] == [old.name]
