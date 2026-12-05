// Cross-language parity helper: drives the VENDORED Node reference build.
// Usage: node _node_parity_helper.mjs <mode> [masterHex]
//   mode "seal": seals GCM+XTS envelopes with the given 64-byte master hex and
//                deterministic salt/nonce/tweak, prints one JSON object.
//   mode "kat" : re-seals every vector envelope with the Node reference and
//                reports whether they all still reproduce byte-for-byte.
import * as fs from "node:fs";

const REF = process.env.INF5_REF;
const VEC = process.env.INF5_VEC;
if (!REF || !VEC) {
  console.error("set INF5_REF (infinitum-crypto repo) and INF5_VEC (vectors file)");
  process.exit(2);
}

const N = await import("file://" + REF.replace(/\\/g, "/") + "/dist/src/node.js");
const V = JSON.parse(fs.readFileSync(VEC, "utf8"));
const h = (s) => Buffer.from(s, "hex");
const eq = (a, b) => Buffer.from(a).equals(Buffer.from(b));

const mode = process.argv[2] ?? "seal";
const masterHex = process.argv[3];

if (mode === "kat") {
  let ok = true;
  for (const g of V.gcm) {
    ok &&= eq(N.sealGcm(h(g.master), g.info, h(g.plaintext),
      { salt: h(g.salt), nonce: h(g.nonce) }), h(g.envelope));
  }
  for (const x of V.xtsEnvelope) {
    ok &&= eq(N.sealXts(h(x.master), x.info, h(x.plaintext), h(x.tweak),
      { salt: h(x.salt) }), h(x.envelope));
  }
  for (const x of V.xtsRaw) {
    ok &&= eq(N.xtsRaw(h(x.key), h(x.tweak), h(x.plaintext), true), h(x.ciphertext));
  }
  for (const k of V.hkdfSha512) {
    ok &&= Buffer.from(N.hkdfSha512(h(k.master), h(k.salt), k.info, k.length)).toString("hex") === k.okm;
  }
  console.log(JSON.stringify({ ok }));
  process.exit(ok ? 0 : 1);
}

if (mode === "seal") {
  const master = Uint8Array.from(h(masterHex));
  const info = "inf512-v1|cumulus-vault|parity|env-1";
  const salt = Uint8Array.from({ length: 32 }, (_, i) => 0x30 + i);
  const nonce = Uint8Array.from({ length: 12 }, (_, i) => 0xa0 + i);
  const tweak = N.tweakFromSector(7n);
  const pt = new TextEncoder().encode("parity plaintext");
  const ptX = Uint8Array.from({ length: 64 }, (_, i) => i);
  const gcmEnv = N.sealGcm(master, info, pt, { salt, nonce });
  const xtsEnv = N.sealXts(master, info, ptX, tweak, { salt });
  // self-check: the reference can open what it sealed
  if (!eq(N.openGcm(master, info, gcmEnv), pt)) { console.error("node openGcm self-check failed"); process.exit(1); }
  if (!eq(N.openXts(master, info, xtsEnv), ptX)) { console.error("node openXts self-check failed"); process.exit(1); }
  console.log(JSON.stringify({
    info,
    gcm_env: Buffer.from(gcmEnv).toString("hex"),
    gcm_pt: Buffer.from(pt).toString("hex"),
    xts_env: Buffer.from(xtsEnv).toString("hex"),
    xts_pt: Buffer.from(ptX).toString("hex"),
  }));
  process.exit(0);
}

console.error(`unknown mode: ${mode}`);
process.exit(2);
