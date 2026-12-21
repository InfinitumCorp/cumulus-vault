# Cumulus Vault

Encrypted, verifiable backups to Filecoin for small organizations.

Cumulus Vault is an open-source command-line tool from Infinitum Corporation®. It encrypts files on your machine, stores them on Filecoin (or a local folder), and keeps a tamper-evident log that proves each backup can still be restored. It is built for small businesses, nonprofits and newsrooms that need ransomware-resistant backups without trusting a storage provider with plaintext.

## Features

- **Client-side encryption (inf512-v1).** 512-bit key material: a 64-byte master key, AES-256-XTS + HMAC-SHA-512 per 1 MiB chunk (AES-256-GCM for short final chunks), HKDF-SHA-512 subkeys. Truncated or altered archives are rejected. Legacy ChaCha20-Poly1305 archives remain readable. See [SECURITY-ENCRYPTION.md](SECURITY-ENCRYPTION.md).
- **No plaintext temp files.** On backup the tar stream is encrypted chunk by chunk as it is produced. The source is read twice (once to size the archive, once to encrypt), and the backup fails without storing anything if a size change between the two alters the chunk count. Verify and restore check the whole archive in memory, one chunk at a time; restore then decrypts on the fly while extracting. The Lighthouse upload and download are streamed too, so memory use does not grow with the backup size.
- **Keys stay out of backups.** If the folder you back up contains the vault (for example your home directory), the key file, `retired-keys/` and the local store are left out, including hardlinks to the keys, and `backup` says so. Backing up one of them directly is refused. The ledger is included. Backups made with cvault before this rule may contain the key, encrypted with that same key. Keep an offline copy of the key either way.
- **Filecoin storage.** The Lighthouse onramp stores data on Filecoin; a local content-addressed backend works offline and for tests.
- **Tamper-evident ledger.** An append-only, SHA-256 hash-chained log of every backup and verification. A damaged line (not a JSON object) is reported with its line number as a failed check, a ledger that cannot be read also fails the check, and nothing more is appended to the ledger until it is repaired. `backup` checks that the ledger can take a new entry before it stores anything, and if recording still fails afterwards (for example a full disk) the error names the stored ref. A write that stops partway (full disk, SIGTERM, Ctrl-C) removes its own partial line, so the ledger stays usable; after a hard kill or power loss the partial line can remain and `status` reports it. An entry with a missing type, a wrong field type or a `seq` that is not its whole-number position, or a backup entry lacking `backend`, `ref` or `plaintext_sha256`, also fails the check (so `prune` refuses to run); other backups stay restorable.
- **Restore drills.** `cvault verify` re-downloads, decrypts and checks a backup against its recorded digest, then logs the result. It also compares the saved anchor files with the ledger and exits 2 if they no longer match or cannot be checked, even when the test restore succeeds. If the result cannot be written to the ledger (for example on read-only media), it is still printed, with `record_error`, and `verify` exits 2.
- **Health check.** `cvault status` prints a read-only JSON summary: key format and file permissions, ledger chain check, whether the ledger can still take new entries (`ledger.append_error`: an unterminated last line from an interrupted write, or a file this user cannot write, which would make `backup`, `verify` and `prune` fail), live/pruned backup counts, any pruned backups whose objects are still in the active local store (`pruned_not_retired`), the latest backup, the last verification result and the anchor count. It also compares every saved anchor file with the ledger, so a history rewritten or truncated after anchoring is reported even if its new hash chain is consistent (this is an offline comparison; use `ots verify` to check the Bitcoin timestamp itself). A saved proof whose calendar data is damaged or is not a timestamp at all is listed in `anchor_damaged_proofs`. It never reads key material or contacts the backend, and it exits 2 if anything needs attention, so it fits cron or monitoring.
- **Retention.** `cvault prune --keep-last N` and/or `--keep-within DAYS` drops older backups. A backup survives if either rule keeps it; the newest backup, and any backup without a timestamp, is always kept. The prune is written to the hash-chained ledger, so it is tamper-evident. Pruned backups are skipped by restore and verify. Local objects are moved to `store/pruned/`, never deleted. If an object cannot be moved, the others still are, `prune` names it and exits 2, and the next `prune --apply` tries again. Filecoin deals are left to expire on their own. `prune` (including the dry run) refuses to run if the ledger chain check fails or a saved anchor file no longer matches the ledger.
- **Bitcoin anchoring.** `cvault anchor` timestamps the ledger head with OpenTimestamps, so anyone can check with the standard `ots` client that the backup history was not rewritten later. Existing proofs are never overwritten: anchoring an unchanged ledger keeps the first proof, and if the ledger no longer matches any saved anchor file (not only the one for the current head), `anchor` fails before contacting the calendars and leaves the files as evidence. A calendar reply that is not a well-formed timestamp (an error page, a Wi-Fi login page, a cut-off or oversized body) is left out of the proof; if no calendar gives a usable one, no proof is saved and `anchor` can simply be run again. If the proof already saved for the current head is unusable, `anchor` keeps it, warns and exits 2 instead of reporting it as anchored; move that file elsewhere and run it again.
- **Safe restore.** Extraction blocks path traversal, runs in a staging folder and only moves files into place once it fully succeeds. Restore refuses to overwrite existing paths; `--force` replaces them and keeps the old copies in `.cvault-replaced-*/`. If moving the restored files into place fails or is terminated partway, the moves are undone; should an original not go back, the error names the folder holding it. Absolute symlinks, symlinks pointing outside the restore, and special files (FIFOs, devices) are not recreated; `backup`, `verify` and `restore` report them, and everything else is restored. A source path that is itself a symlink is followed. SIGTERM and SIGHUP remove the staging folder before exiting; after a hard kill (SIGKILL, power loss) a `.cvault-restore-*` folder holding decrypted data can remain in the destination, and the next restore there warns about it without deleting it. Restore also warns, without stopping, when the ledger fails its chain check or no longer matches a saved anchor file.

## Quick start

```bash
pip install git+https://github.com/InfinitumCorp/cumulus-vault
cvault init                      # creates ~/.cumulus-vault/vault.key — 64-byte inf512-v1 master key (back this up offline)
cvault backup ./documents        # local backend by default
cvault verify                    # ledger check + test restore
cvault restore ./restored
cvault restore ./restored --force   # replace existing paths, keeping the old copies
cvault log
cvault status                         # read-only health summary (JSON); exit 2 if anything needs attention
cvault prune --keep-last 7            # dry run: show which backups would be dropped
cvault prune --keep-last 7 --apply    # record the prune in the ledger; local objects move to store/pruned/
cvault prune --keep-last 3 --keep-within 30 --apply   # keep the newest 3 plus everything from the last 30 days
cvault anchor                    # Bitcoin timestamp of the ledger head (OpenTimestamps)
```

To use an externally managed master key instead:

```bash
export INF512_MASTER_KEY=<64 bytes as hex or base64>   # never commit this
cvault master-env              # installs it as this vault's key file
```

`cvault master-env --force` rotates the key. The previous key is moved to `retired-keys/` inside the vault directory (never deleted), and `restore` and `verify` fall back to it for older backups. `verify` reports `used_retired_key` when that happens, so back up retired keys offline along with the current one. If writing a key file stops partway (full disk, interrupt) during `init`, `master-env` or a rotation, the partial file is removed and the previous key stays in place, so the command can simply be run again.

### Filecoin backend

```bash
export LIGHTHOUSE_API_KEY=...    # never commit this
cvault --backend lighthouse backup ./documents
cvault --backend lighthouse verify
```

## Archive format

Current (**CVAULT03**, inf512-v1):

`CVAULT03 | chunk_count(4) | reserved(4) | [len(4) | inf512 envelope]...`

Each 1 MiB chunk *i* of *n* is sealed as its own inf512-v1 envelope: AES-256-XTS+HMAC-SHA-512 with tweak = little-endian *i*, bound to position via the info string `inf512-v1|cumulus-vault|archive-chunk|i/n`. A final chunk shorter than 16 bytes is sealed with AES-256-GCM instead (XTS requires ≥ 16 bytes). Envelope layout is frozen by [`third_party/inf512-v1/vectors/inf512-v1.json`](third_party/inf512-v1/vectors/inf512-v1.json).

Legacy (`CVAULT01`, cvault ≤ 0.2.0): `CVAULT01 | salt(16) | base_nonce(8) | [len(4) | ciphertext]...` - chunk *i* uses nonce `base_nonce || i`, ChaCha20-Poly1305, with the last chunk bound to associated data `final`. Still fully restorable.

## Roadmap

1. Scheduled backups and retention policies
2. Direct Filecoin deals and PDP proof-of-data-possession checks
3. Multi-recipient keys (age/X25519) and key escrow for organizations
4. Signed verification reports for auditors and insurers

## Development

```bash
pip install -e '.[dev]'
pytest
```

## Ontology

Cumulus Vault ships a Databricks-style semantic ontology layer (objects, links, governed metrics, lineage, policy-checked actions, and an HTTP/MCP agent surface). See [docs/ONTOLOGY.md](docs/ONTOLOGY.md) and `cvault ontology --help`.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

Contact: info@infinitumcorporation.ai - https://infinitumcorporation.ai/
