# infinitum-crypto

Shared reference for **inf512-v1** (512-bit key material: AES-256-XTS/GCM, HKDF-SHA-512, HMAC-SHA-512, Argon2id).
Read `SECURITY-ENCRYPTION.md` first. Never write "AES-512".

- `src/` TypeScript: `node.ts` (Node crypto: GCM, XTS+HMAC, Argon2id, migration) and `web.ts` (WebCrypto GCM path)
- `android/` Kotlin (JVM/Android) reference + tests, `ios/` Swift package + tests
- `vectors/inf512-v1.json` cross-language known-answer vectors. Every platform test consumes them.
  Regenerate with `npm run vectors` (deterministic; CI fails if the file drifts). Envelope bytes are frozen.

```ts
import { sealGcm, openGcm, infoString, randomMaster } from "@infinitumcorp/crypto";
const master = randomMaster(); // store in the OS keystore, never in git
const info = infoString("myapp", "notes", "note-42");
const env = sealGcm(master, info, new TextEncoder().encode("hi"));
openGcm(master, info, env);
```

`npm ci && npm test` (Node >= 24.7). Kotlin: `gradle -p android test`. Swift: `swift test` in `ios/` (macOS).
