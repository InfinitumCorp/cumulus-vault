# Vendored upstream

- Repo: `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`
- Upstream commit: `6d7b7751354059ee594cf3635e9cdf07780da371` ("Add README and SECURITY-ENCRYPTION.md")
- Copied **byte-identical**: `src/{format,node,web,index}.ts`, `vectors/inf512-v1.json`,
  `README.md`, `SECURITY-ENCRYPTION.md` → `third_party/inf512-v1/`.
- The vectors file is the frozen contract for the envelope
  `INF5|1|alg|kdf|flags|salt|nonce-or-tweak|ct|tag-or-mac`. Do not edit any of it.
- The TypeScript here is the reference. cumulus-vault is Python; the port lives in
  `src/cumulus_vault/inf5.py` and is tested to reproduce `vectors/inf512-v1.json` exactly,
  plus a cross-language parity test that shells out to `node` against these sources.
