# Vendored upstream: infinitum-crypto (inf512-v1)

- Upstream repo: `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`
- Upstream commit SHA: `6d7b7751354059ee594cf3635e9cdf07780da371`
  ("Add README and SECURITY-ENCRYPTION.md")
- Vendored paths: `src/` (TypeScript reference), `vectors/inf512-v1.json` (frozen KAT),
  `README.md`, `SECURITY-ENCRYPTION.md`
- Copied byte-identical (`diff -r` verified). **Do not edit vendored files.**
  The envelope format is frozen; vectors are the cross-language contract.
- The Python port lives in `src/cumulus_vault/inf512.py`, reproduces every vector
  exactly and is cross-checked against the Node reference build
  (enforced by tests/test_inf512.py).
- Note: an earlier commit also dropped these files flat into
  `third_party/inf512-v1/*.ts`; the canonical copies are the ones under `src/`
  matching upstream's own layout.
