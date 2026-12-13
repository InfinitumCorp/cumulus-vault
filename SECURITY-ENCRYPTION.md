# Security: inf512-v1 encryption in Cumulus Vault

**There is no "AES-512".** inf512-v1 means *512-bit key material*: 64-byte master keys,
AES-256-XTS (which consumes a 512-bit key as two 256-bit halves), AES-256-GCM, and
SHA-512-based HKDF/HMAC. The envelope is the frozen cross-language contract defined by
`InfinitumCorp/infinitum-crypto` (vendored unmodified at `third_party/inf512-v1/`,
upstream commit `6d7b7751354059ee594cf3635e9cdf07780da371`); the Python port lives in
`src/cumulus_vault/inf512.py` and reproduces every vector in
`third_party/inf512-v1/vectors/inf512-v1.json` (enforced by `tests/test_inf512.py`).

## What is covered

| Data | How it is protected |
|---|---|
| Backup payloads (`.cvault` archives) | **CVAULT03 container**: tar stream split into 1 MiB chunks; each chunk sealed as its own inf512-v1 envelope — AES-256-XTS + HMAC-SHA-512 for full chunks, AES-256-GCM for a short (< 16 byte) final chunk |
| Chunk→position binding | Chunk *i* of *n* uses info `inf512-v1\|cumulus-vault\|archive-chunk\|i/n` and XTS tweak `tweak_from_sector(i)`; envelopes cannot be reordered, swapped between positions or replayed without failing authentication |
| Ledger integrity (not secrecy) | `ledger.jsonl` is a SHA-256 hash chain, anchored to Bitcoin via OpenTimestamps (`cvault anchor`). It is deliberately plaintext — see limits below |
| Legacy vaults | CVAULT01 archives (ChaCha20-Poly1305, cvault ≤ 0.2.0) remain fully readable; a legacy 32-byte key file still works and gains 512-bit material via HKDF-SHA-512 (`crypto._normalize_master`) for new backups |

## Plaintext on disk

- **Backup** writes no plaintext copy: the tar stream goes straight into the encryptor
  (`crypto.EncryptWriter`), and only ciphertext reaches the temporary directory.
- **Verify** decrypts into a discard sink, one chunk at a time, only to check the digest.
- **Restore** does the same full check first, then decrypts again while extracting
  (`crypto.DecryptReader`). No decrypted tar is written; the only plaintext on disk is the
  restored files, staged inside the destination directory. A failed or interrupted restore
  removes the staging folder (not securely wiped); a killed process can leave it behind.

## Key handling

- `cvault init` writes a fresh **64-byte master** (`random_master()`) to `<home>/vault.key`,
  mode 0600. One key per vault.
- `cvault master-key --save-to <home>` prints/installs an externally generated master;
  `cvault master-env` installs `INF512_MASTER_KEY` from the environment (64 bytes, hex or
  base64). Never commit or log a key.
- Per-envelope subkeys come from HKDF-SHA-512 with a fresh random 32-byte salt per chunk,
  so no two chunks share a subkey even within one archive.
- There is currently **no automated rotation command**: rotation = new vault (new key) +
  re-backup, then retire the old key. Old archives stay restorable while their key exists.

## Migration

- Reading: `decrypt_stream` dispatches on the container magic — CVAULT03 (inf512-v1) or
  CVAULT01 (legacy ChaCha20-Poly1305) — so old archives restore unchanged.
- Writing: all new backups are CVAULT03. A 32-byte key file from a pre-inf512 vault is
  accepted and expanded deterministically with HKDF-SHA-512 for new backups; the original
  32 bytes remain what decrypts old CVAULT01 archives.
- The generic record-level migration helper is `inf512.migrate_to_gcm`: data carrying a
  valid INF5 header is treated as already migrated and returned untouched; anything else
  is sealed. Call it only on data you know is legacy.

## What is deliberately NOT covered

- **Transport**: uploads/downloads use plain HTTPS to Lighthouse/IPFS gateways and public
  OpenTimestamps calendars; the encryption here is at-rest only. The encrypted blob on
  Filecoin is public-readable ciphertext — that is by design.
- **Metadata**: ledger entries are intentionally plaintext and verifiable (label, source
  path, digests, sizes, timestamps). Anyone with the ledger learns *what* was backed up
  and *when*, not the contents.
- **Searchable fields / indexes**: none exist in this product.
- **Argon2id passphrases**: the Python port implements Argon2id → 64-byte master
  (`argon2id_master`, via the native implementation in `cryptography` ≥ 44) but nothing
  in cvault derives keys from passphrases today — `derive_key` scrypt remains for opening
  legacy archives only.
- **Keys in a compromised process**, memory disclosure, side channels beyond constant-time
  MAC comparison, and third-party internals (Lighthouse, OpenTimestamps).
- **WebCrypto**: no browser component exists in this repo; per house rules XTS is never
  faked outside Node/Kotlin/Swift contexts.

## Honest limits

- Rollback/reordering of *whole chunks* inside an archive is prevented by position-bound
  info/tweak and the container's chunk_count framing, but truncation detection ultimately
  also relies on the ledger's recorded `plaintext_sha256`; verify does check this.
- Backups since 0.3.x also record `encrypted_sha256` (and `encrypted_bytes`); restore and
  verify reject fetched ciphertext that differs from what was uploaded *before* decrypting,
  for every backend (including IPFS gateways). Older entries are only size-checked.
- Fetches are capped at the ledger's `encrypted_bytes` and written atomically (temp file +
  rename), so a hostile gateway cannot fill the disk or leave a partial file. Lighthouse
  upload responses must carry a well-formed CID (and a plausible `Size`) before anything is
  written to the ledger.
- Random GCM nonces are safe up to ~2³² messages per subkey; fresh salts per envelope keep
  each chunk on its own subkey.
- Not FIPS validated.
