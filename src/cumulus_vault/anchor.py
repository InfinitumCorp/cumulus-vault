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
CALENDARS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://a.pool.eternitywall.com",
)


def submit(digest: bytes, calendars=CALENDARS, timeout: int = 20) -> list[bytes]:
    """Send the digest to each calendar. Returns the pending timestamps that succeeded."""
    stamps = []
    for url in calendars:
        try:
            r = requests.post(
                url.rstrip("/") + "/digest",
                data=digest,
                headers={"Accept": "application/vnd.opentimestamps.v1", "User-Agent": "cumulus-vault"},
                timeout=timeout,
            )
            if r.ok and r.content:
                stamps.append(r.content)
        except requests.RequestException:
            continue
    if not stamps:
        raise RuntimeError("no OpenTimestamps calendar accepted the digest")
    return stamps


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
