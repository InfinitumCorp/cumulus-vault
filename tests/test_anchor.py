import hashlib

import pytest

from cumulus_vault import anchor as anc

HEAD_A = [{"seq": 0, "entry_hash": "a" * 64}]
HEAD_B = [{"seq": 0, "entry_hash": "b" * 64}]


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake(digest, calendars=None):
        seen.append(digest)
        return [b"stamp-%d" % len(seen)]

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
