"""Anchor the ledger head in Bitcoin with OpenTimestamps.

`cvault anchor` writes a small checkpoint file containing the current ledger head hash and
submits its SHA-256 to public OpenTimestamps calendars. The result is a standard `.ots` proof,
so anyone can confirm with the official client (`ots upgrade` then `ots verify`) that the ledger
existed at that time, after the calendars commit to Bitcoin (usually within a few hours).
This proves the backup history was not rewritten later, without trusting Infinitum or a storage provider.

A proof is evidence, so it is never overwritten: anchoring the same head again keeps the first
(earliest, possibly upgraded) proof, and a ledger that no longer matches an anchored entry is refused.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

import requests

# Standard OpenTimestamps file header (magic + version 1) and the SHA-256 operation tag.
HEADER = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94" + b"\x01"
OP_SHA256 = b"\x08"
OP_FORK = b"\xff"
# Wire-format limits, matching the reference python-opentimestamps client.
MAX_RESPONSE = 10_000
_MAX_DEPTH = 256
_MAX_MSG = 4096
_MAX_PAYLOAD = 8192
_MAX_PROOF = 1_000_000  # far above any real proof, pending or upgraded
_BINARY_OPS = (0xF0, 0xF1)  # append, prepend
_HASH_OPS = {0x02: 20, 0x03: 20, 0x08: 32, 0x67: 32}  # sha1, ripemd160, sha256, keccak256
_REVERSE, _HEXLIFY = 0xF2, 0xF3
CALENDARS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
)


def _varbytes_end(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    """Skip a LEB128 length and that many bytes. Returns (end position, length)."""
    length = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        length |= (byte & 0x7F) << shift
        if length > limit:
            raise ValueError("field too long")
        if not byte & 0x80:
            break
        shift += 7
        if shift > 21:
            raise ValueError("field length is malformed")
    if pos + length > len(data):
        raise ValueError("truncated")
    return pos + length, length


def _node_end(data: bytes, pos: int, msg_len: int, depth: int, branches: list | None = None) -> int:
    """Check one timestamp node starting at ``pos``; return where it ends.

    Each of its branches is added to ``branches``, without the fork marker.
    """
    if depth > _MAX_DEPTH:
        raise ValueError("nested too deeply")
    ops = set()
    forked = True
    while forked:
        forked = data[pos] == OP_FORK[0]
        pos += forked
        start, tag = pos, data[pos]
        pos += 1
        if tag == 0x00:  # attestation: 8-byte type, then its payload
            pos, _ = _varbytes_end(data, pos + 8, _MAX_PAYLOAD)
        else:
            result = msg_len
            if tag in _BINARY_OPS:
                pos, length = _varbytes_end(data, pos, _MAX_MSG)
                if not length:
                    raise ValueError("empty operation argument")
                result += length
            elif tag == _HEXLIFY:
                result *= 2
            elif tag != _REVERSE:
                result = _HASH_OPS.get(tag)
                if result is None:
                    raise ValueError("unknown operation")
            if result > _MAX_MSG:
                raise ValueError("message too long")
            op = data[start:pos]
            if op in ops:
                raise ValueError("repeated operation")
            ops.add(op)
            pos = _node_end(data, pos, result, depth + 1)
        if branches is not None:
            branches.append(data[start:pos])
    return pos


def _branches(timestamp: bytes) -> list[bytes]:
    """The top-level branches of a serialized timestamp over a SHA-256 digest.

    Raises ValueError unless ``timestamp`` is exactly one well-formed timestamp. This checks
    the structure only, not that any attestation is true.
    """
    found: list[bytes] = []
    try:
        end = _node_end(timestamp, 0, 32, 0, found)
    except IndexError:
        raise ValueError("truncated") from None
    if end != len(timestamp):
        raise ValueError("unexpected data after the timestamp")
    return found


def _root_key(branch: bytes) -> bytes:
    """What must be unique among sibling branches: the operation, or the whole attestation."""
    if branch[0] == 0x00:
        return branch
    if branch[0] in _BINARY_OPS:
        return branch[: _varbytes_end(branch, 1, _MAX_MSG)[0]]
    return branch[:1]


def submit(digest: bytes, calendars=CALENDARS, timeout: int = 20) -> list[bytes]:
    """Send the digest to each calendar. Returns the pending timestamps that succeeded.

    A reply that is not a well-formed timestamp (an error page, a captive portal, a cut-off or
    oversized body) is left out: the proof it would go into is never overwritten. A reply with
    several branches is returned as one item per branch, so ``build_ots`` can fork them.
    """
    stamps: dict[bytes, bytes] = {}
    for url in calendars:
        try:
            with requests.post(
                url.rstrip("/") + "/digest",
                data=digest,
                headers={"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "cumulus-vault"},
                timeout=timeout,
                stream=True,
            ) as r:
                if r.status_code != 200:
                    continue
                body = b""
                for chunk in r.iter_content(MAX_RESPONSE + 1):
                    body += chunk
                    if len(body) > MAX_RESPONSE:
                        raise ValueError("reply too large")
            for branch in _branches(body):
                stamps.setdefault(_root_key(branch), branch)
        except (requests.RequestException, ValueError):
            continue
    if not stamps:
        raise RuntimeError("no OpenTimestamps calendar accepted the digest")
    return list(stamps.values())


def build_ots(digest: bytes, stamps: list[bytes]) -> bytes:
    """Combine calendar responses into one detached .ots proof (fork before all but the last)."""
    body = b"".join(OP_FORK + s for s in stamps[:-1]) + stamps[-1]
    return HEADER + OP_SHA256 + digest + body


def _write_atomic(path: Path, data: bytes) -> None:
    """Write via a temp file and rename, so a crash never leaves a truncated file at ``path``."""
    fd, tmp = tempfile.mkstemp(prefix=".anchor-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _checkpoint_content(seq: int, head: str) -> bytes:
    return (json.dumps({"seq": seq, "ledger_head": head}, sort_keys=True) + "\n").encode()


def mismatches(ledger_entries: list[dict], out_dir: Path) -> list[str]:
    """Names of checkpoint and proof files in ``out_dir`` that disagree with the ledger.

    Offline and read-only. This catches a ledger rewritten or truncated after it was anchored
    (even if its new hash chain is consistent) and damaged anchor files. It does not validate
    the Bitcoin attestation itself; use the `ots` client for that.
    """
    bad = []
    for path in sorted(Path(out_dir).glob("checkpoint-*.json*")):
        m = re.fullmatch(r"checkpoint-(\d+)\.json(\.ots)?", path.name)
        if not m:
            continue
        seq = int(m[1])
        if seq >= len(ledger_entries):
            bad.append(path.name)
            continue
        expected = _checkpoint_content(seq, ledger_entries[seq].get("entry_hash"))
        if m[2]:
            expected = HEADER + OP_SHA256 + hashlib.sha256(expected).digest()
        try:
            with open(path, "rb") as f:
                # a proof continues with calendar data; a checkpoint must match exactly
                found = f.read(len(expected) if m[2] else len(expected) + 1)
        except OSError:
            found = None
        if found != expected:
            bad.append(path.name)
    return bad


def _unusable(proof: Path) -> bool:
    """True unless the calendar data after the proof's header and digest is a well-formed timestamp."""
    try:
        with open(proof, "rb") as f:
            data = f.read(_MAX_PROOF + 1)
        if len(data) > _MAX_PROOF:
            return True
        _branches(data[len(HEADER) + len(OP_SHA256) + hashlib.sha256().digest_size:])
    except (OSError, ValueError):
        return True
    return False


def damaged_proofs(out_dir: Path) -> list[str]:
    """Names of saved proofs whose calendar data is unreadable, cut off or not a timestamp.

    Offline and read-only. Says nothing about which ledger a proof belongs to (see ``mismatches``).
    """
    return [
        p.name for p in sorted(Path(out_dir).glob("checkpoint-*.json.ots"))
        if re.fullmatch(r"checkpoint-\d+\.json\.ots", p.name) and _unusable(p)
    ]


def anchor(ledger_entries: list[dict], out_dir: Path, calendars=CALENDARS) -> tuple[Path, Path]:
    """Timestamp the ledger head, keeping any proof it already has.

    Raises RuntimeError, before writing or sending anything, if any anchor file in ``out_dir``
    disagrees with the ledger: a new proof must not vouch for an altered history.
    """
    if not ledger_entries:
        raise LookupError("ledger is empty; nothing to anchor")
    head = ledger_entries[-1]
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    checkpoint = out_dir / f"checkpoint-{head['seq']:06d}.json"
    content = _checkpoint_content(head["seq"], head["entry_hash"])
    digest = hashlib.sha256(content).digest()
    proof = checkpoint.with_suffix(checkpoint.suffix + ".ots")
    if proof.exists():
        matches = proof.read_bytes().startswith(HEADER + OP_SHA256 + digest)
        if not matches or (checkpoint.exists() and checkpoint.read_bytes() != content):
            raise RuntimeError(
                f"{proof} does not match ledger entry {head['seq']}: the ledger was rewritten or replaced, "
                "or the anchor files were altered or damaged. Nothing was changed; keep these files as "
                "evidence and move them elsewhere before anchoring again."
            )
    # the head can be fine while an earlier anchor shows the history was truncated or rewritten
    bad = mismatches(ledger_entries, out_dir)
    if bad:
        raise RuntimeError(
            f"anchor files do not match the ledger ({', '.join(bad)}): the ledger was rewritten or truncated, "
            "or the files were damaged. Nothing was changed; keep these files as evidence and move them "
            "elsewhere before anchoring again."
        )
    if proof.exists():
        if not checkpoint.exists():
            _write_atomic(checkpoint, content)
        return checkpoint, proof
    _write_atomic(checkpoint, content)
    stamps = submit(digest, calendars)
    _write_atomic(proof, build_ots(digest, stamps))
    return checkpoint, proof
