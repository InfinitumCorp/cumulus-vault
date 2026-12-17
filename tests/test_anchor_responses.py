"""A calendar reply goes into a proof that is never overwritten, so it must be a real timestamp."""
import hashlib
import io

import pytest
import requests

from cumulus_vault import anchor as anc

HEAD = [{"seq": 0, "entry_hash": "a" * 64}]


def _varbytes(data):
    n, out = len(data), bytearray()
    while n > 0x7F:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out) + data


def _pending(uri=b"https://alice.example"):
    return b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + _varbytes(_varbytes(uri))


def _stamp(nonce=b"n" * 16):
    """What a calendar returns: prepend/append a nonce, hash, then a pending attestation."""
    return b"\xf0" + _varbytes(nonce) + b"\x08" + _pending()


@pytest.fixture
def replies(monkeypatch):
    """Serve one (status, body) per calendar URL, in order."""
    served = []

    def fake_post(url, **kwargs):
        status, body = served.pop(0)
        r = requests.Response()
        r.status_code = status
        r.raw = io.BytesIO(body)
        return r

    monkeypatch.setattr(anc.requests, "post", fake_post)
    return served


@pytest.mark.parametrize("body", [
    b"<html><body>Please log in to the Wi-Fi</body></html>",
    b"",
    _stamp()[:-3],  # cut off
    _stamp() + b"trailing",
    b"\x08" * 300 + _pending(),  # nested too deeply
    b"\xf0" + _varbytes(b"") + _pending(),  # empty argument
    b"\xf0" + _varbytes(b"x" * 4090) + _pending(),  # message grows past the limit
    b"\xf0\xff\xff\xff\xff\xff\xff\xff\x7f",  # absurd length
    b"\xff" + _stamp() + _stamp(),  # the same operation twice
    b"\x00" + b"t" * 8 + _varbytes(b"p" * 8193),  # oversized attestation
])
def test_a_reply_that_is_not_a_timestamp_is_not_saved(tmp_path, replies, body):
    replies.extend([(200, body)] * 3)
    with pytest.raises(RuntimeError, match="no OpenTimestamps calendar"):
        anc.anchor(HEAD, tmp_path)
    assert not list(tmp_path.glob("*.ots"))


def test_an_oversized_reply_is_not_saved(tmp_path, replies):
    big = b"".join(b"\xff" + _pending(b"%04d" % i + b"u" * 100) for i in range(100)) + _stamp()
    assert len(big) > anc.MAX_RESPONSE
    replies.extend([(200, big)] * 3)
    with pytest.raises(RuntimeError, match="no OpenTimestamps calendar"):
        anc.anchor(HEAD, tmp_path)


def test_an_error_status_is_not_saved(tmp_path, replies):
    replies.extend([(503, _stamp())] * 3)
    with pytest.raises(RuntimeError, match="no OpenTimestamps calendar"):
        anc.anchor(HEAD, tmp_path)


def test_bad_replies_are_left_out_and_good_ones_kept(tmp_path, replies):
    good = [_stamp(b"a" * 16), _stamp(b"b" * 16)]
    replies.extend([(200, good[0]), (200, b"<html>"), (200, good[1])])
    cp, proof = anc.anchor(HEAD, tmp_path)
    digest = hashlib.sha256(cp.read_bytes()).digest()
    assert proof.read_bytes() == anc.HEADER + anc.OP_SHA256 + digest + b"\xff" + good[0] + good[1]


def test_a_forked_reply_is_merged_into_one_well_formed_tree(tmp_path, replies):
    a, b, c = _stamp(b"a" * 16), _stamp(b"b" * 16), _stamp(b"c" * 16)
    replies.extend([(200, b"\xff" + a + b), (200, c), (503, b"")])
    cp, proof = anc.anchor(HEAD, tmp_path)
    tree = proof.read_bytes()[len(anc.HEADER) + 33:]
    assert tree == b"\xff" + a + b"\xff" + b + c
    assert anc._branches(tree) == [a, b, c]


def test_the_same_branch_from_two_calendars_is_stored_once(tmp_path, replies):
    replies.extend([(200, _stamp())] * 3)
    cp, proof = anc.anchor(HEAD, tmp_path)
    assert proof.read_bytes()[len(anc.HEADER) + 33:] == _stamp()
