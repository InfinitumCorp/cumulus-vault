import hashlib

import pytest

from cumulus_vault import anchor as anc
from cumulus_vault.storage import LocalBackend
from cumulus_vault.vault import Vault

HEAD_A = [{"seq": 0, "entry_hash": "a" * 64}]
HEAD_B = [{"seq": 0, "entry_hash": "b" * 64}]


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake(digest, calendars=None):
        seen.append(digest)
        uri = b"stamp-%d" % len(seen)  # a pending attestation, as a calendar would return
        return [b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + bytes([len(uri) + 1, len(uri)]) + uri]

    monkeypatch.setattr(anc, "submit", fake)
    return seen


def test_same_head_keeps_the_first_proof(tmp_path, calls):
    cp, proof = anc.anchor(HEAD_A, tmp_path)
    first = proof.read_bytes() + b"upgraded"  # as `ots upgrade` would extend it
    proof.write_bytes(first)
    assert anc.anchor(HEAD_A, tmp_path) == (cp, proof)
    assert proof.read_bytes() == first
    assert len(calls) == 1


def test_rewritten_ledger_is_refused_and_evidence_kept(tmp_path, calls):
    cp, proof = anc.anchor(HEAD_A, tmp_path)
    before = cp.read_bytes(), proof.read_bytes()
    with pytest.raises(RuntimeError, match="does not match ledger entry 0"):
        anc.anchor(HEAD_B, tmp_path)
    assert (cp.read_bytes(), proof.read_bytes()) == before
    assert len(calls) == 1


@pytest.mark.parametrize("victim", ["checkpoint", "proof"])
def test_altered_anchor_files_are_not_overwritten(tmp_path, calls, victim):
    cp, proof = anc.anchor(HEAD_A, tmp_path)
    target = cp if victim == "checkpoint" else proof
    target.write_bytes(b"damaged")
    with pytest.raises(RuntimeError, match="does not match"):
        anc.anchor(HEAD_A, tmp_path)
    assert target.read_bytes() == b"damaged"


def test_missing_checkpoint_is_rebuilt_from_matching_proof(tmp_path, calls):
    cp, proof = anc.anchor(HEAD_A, tmp_path)
    content = cp.read_bytes()
    cp.unlink()
    anc.anchor(HEAD_A, tmp_path)
    assert cp.read_bytes() == content
    assert len(calls) == 1


def test_failed_submit_can_be_retried(tmp_path, monkeypatch):
    def offline(digest, calendars=None):
        raise RuntimeError("no OpenTimestamps calendar accepted the digest")

    monkeypatch.setattr(anc, "submit", offline)
    with pytest.raises(RuntimeError, match="no OpenTimestamps calendar"):
        anc.anchor(HEAD_A, tmp_path)
    assert not list(tmp_path.glob("*.ots"))

    monkeypatch.setattr(anc, "submit", lambda d, c=None: [b"ok"])
    cp, proof = anc.anchor(HEAD_A, tmp_path)
    digest = hashlib.sha256(cp.read_bytes()).digest()
    assert proof.read_bytes() == anc.HEADER + anc.OP_SHA256 + digest + b"ok"
    assert sorted(p.name for p in tmp_path.iterdir()) == [cp.name, proof.name]


def _vault_with_anchor(tmp_path):
    v = Vault(tmp_path / "home", LocalBackend(tmp_path / "home" / "store"))
    v.init()
    (tmp_path / "f").write_text("one")
    v.backup(tmp_path / "f", label="a")
    v.backup(tmp_path / "f", label="b")
    cp, proof = anc.anchor(v.ledger.entries(), v.home / "anchors")
    return v, cp, proof


def _rewrite_ledger(v, keep):
    """Replace history with a new, internally valid chain (passes the hash-chain check)."""
    v.ledger.path.unlink()
    for i in range(keep):
        v.ledger.append({"type": "backup", "label": f"forged{i}", "backend": "local",
                         "ref": "0" * 64, "plaintext_sha256": "0" * 64})
    assert v.ledger.verify()[0]


def test_status_accepts_anchors_as_the_ledger_grows(tmp_path, calls):
    v, _, _ = _vault_with_anchor(tmp_path)
    v.backup(tmp_path / "f", label="c")
    st = v.status()
    assert st["healthy"] and st["anchors"] == 1 and st["anchor_mismatches"] == []


@pytest.mark.parametrize("keep", [2, 3, 1, 0], ids=["same-length", "longer", "shorter", "emptied"])
def test_status_flags_a_rewritten_or_truncated_ledger(tmp_path, calls, keep):
    v, cp, proof = _vault_with_anchor(tmp_path)
    before = cp.read_bytes(), proof.read_bytes()
    _rewrite_ledger(v, keep)
    st = v.status()
    assert not st["healthy"] and st["anchor_mismatches"] == [cp.name, proof.name]
    assert any("anchor" in p for p in st["problems"])
    assert (cp.read_bytes(), proof.read_bytes()) == before
    assert len(calls) == 1  # status never contacts the calendars


@pytest.mark.parametrize("victim", ["checkpoint", "proof"])
def test_status_flags_an_altered_anchor_file(tmp_path, calls, victim):
    v, cp, proof = _vault_with_anchor(tmp_path)
    target = cp if victim == "checkpoint" else proof
    target.write_bytes(b"damaged")
    st = v.status()
    assert not st["healthy"] and st["anchor_mismatches"] == [target.name]


@pytest.mark.parametrize("victim", ["checkpoint", "proof"])
def test_status_checks_a_lone_anchor_file(tmp_path, calls, victim):
    v, cp, proof = _vault_with_anchor(tmp_path)
    survivor, removed = (cp, proof) if victim == "proof" else (proof, cp)
    removed.unlink()
    assert v.status()["healthy"]
    _rewrite_ledger(v, 2)
    assert v.status()["anchor_mismatches"] == [survivor.name]


def test_status_leaves_anchors_alone_when_the_ledger_is_unreadable(tmp_path, calls):
    v, _, _ = _vault_with_anchor(tmp_path)
    v.ledger.path.write_text("{not json\n")
    st = v.status()
    assert not st["healthy"] and st["anchor_mismatches"] == []
    assert len(st["problems"]) == 1
