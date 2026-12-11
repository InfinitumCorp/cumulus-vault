# Security: inf512-v1 encryption

**There is no "AES-512".** inf512-v1 means *512-bit key material*: a 512-bit master key, AES-256-XTS
(which consumes a 512-bit key as two 256-bit halves), AES-256-GCM, and SHA-512 based HKDF/HMAC.

## Design
| Item | Choice |
|---|---|
| Master key | 64 random bytes per user/org/device, from the platform keystore or env/config. Never committed. |
| Subkeys | HKDF-SHA-512, salt = 32 random bytes per envelope, info = `inf512-v1\|<product>\|<purpose>\|<id>` |
| Records, messages, tokens | AES-256-GCM, fresh random 96-bit nonce, AAD = 8-byte header + info |
| Files / volumes / local DBs (Node, Kotlin, Swift) | AES-256-XTS (512-bit key, halves must differ, 16-byte tweak from sector/offset) **plus** HMAC-SHA-512 over header, salt, tweak, ciphertext and info, verified in constant time before decryption |
| WebCrypto (no XTS available) | AES-256-GCM with a 512-bit master. XTS is not faked. |
| Hash / MAC | SHA-512, HMAC-SHA-512 |
| Passwords | Argon2id (default 64 MiB, 3 passes, 1 lane) then HKDF-SHA-512 to a 64-byte master. Node only here; Kotlin/Swift need a vetted Argon2 library (not bundled). |

## Envelope (frozen)
`"INF5" | version=1 | alg | kdf=1 | flags=0 | salt(32) | nonce(12)/tweak(16) | ciphertext | tag(16)/mac(64)`
alg 1 = GCM, alg 2 = XTS+HMAC. See `src/format.ts` and `vectors/inf512-v1.json`.

## Honest scope and limits
- XTS alone gives confidentiality only, with no authentication; the HMAC layer covers each envelope.
  Per-envelope MAC does not stop an attacker replacing a whole envelope with an older valid one (rollback)
  or reordering sectors across envelopes; bind sector/ID into `info` and keep a manifest if that matters.
- XTS needs plaintext >= 16 bytes. Equal XTS key halves are rejected.
- Kotlin implements XTS by composing IEEE 1619 over platform single-block AES (no stock JCE/Tink XTS). It is
  checked against OpenSSL-generated vectors; prefer a platform XTS if one becomes available.
- Does not protect keys in a compromised running process, metadata (sizes, `info` strings, timing), or data
  before encryption / after decryption. Key storage and rotation are the host app's job.
- `migrateToGcm` treats data with a valid INF5 header as already migrated; plaintext that happens to begin
  with a valid 8-byte INF5 header would be skipped, so call it only on data you know is legacy.
- Random 96-bit GCM nonces are safe for ~2^32 messages per subkey; a fresh salt per envelope gives each its own subkey.
- Not FIPS validated. Swift/Kotlin were not executed on a device by the authors; CI covers Node and Kotlin (JVM).
