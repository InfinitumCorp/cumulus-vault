// WebCrypto path (browsers, Workers, Node). No XTS in WebCrypto: GCM only.
// Produces byte-identical GCM envelopes to node.ts.
import * as F from "./format.js";

const s = globalThis.crypto.subtle;
const enc = new TextEncoder();
const cat = (...p: Uint8Array[]) => {
  const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let i = 0; for (const x of p) { o.set(x, i); i += x.length; }
  return o;
};
const bs = (u: Uint8Array) => u as unknown as BufferSource;

async function deriveKey(master: Uint8Array, salt: Uint8Array, info: string): Promise<CryptoKey> {
  if (master.length !== F.MASTER_LEN) throw new F.Inf5Error("master key must be 64 bytes");
  const ikm = await s.importKey("raw", bs(master), "HKDF", false, ["deriveKey"]);
  return s.deriveKey({ name: "HKDF", hash: "SHA-512", salt: bs(salt), info: bs(enc.encode(info)) },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function sealGcm(master: Uint8Array, info: string, pt: Uint8Array,
  o: { salt?: Uint8Array; nonce?: Uint8Array } = {}): Promise<Uint8Array> {
  const salt = o.salt ?? globalThis.crypto.getRandomValues(new Uint8Array(F.SALT_LEN));
  const nonce = o.nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(F.GCM_NONCE_LEN));
  const h = F.header(F.ALG_GCM);
  const key = await deriveKey(master, salt, info);
  const ct = new Uint8Array(await s.encrypt(
    { name: "AES-GCM", iv: bs(nonce), additionalData: bs(cat(h, enc.encode(info))), tagLength: 128 }, key, bs(pt)));
  return cat(h, salt, nonce, ct); // WebCrypto appends the 16-byte tag
}

export async function openGcm(master: Uint8Array, info: string, env: Uint8Array): Promise<Uint8Array> {
  F.parseHeader(env);
  if (env[5] !== F.ALG_GCM) throw new F.Inf5Error("not a GCM envelope");
  if (env.length < F.HEADER_LEN + F.SALT_LEN + F.GCM_NONCE_LEN + F.GCM_TAG_LEN) throw new F.Inf5Error("short envelope");
  let o = F.HEADER_LEN;
  const salt = env.subarray(o, (o += F.SALT_LEN));
  const nonce = env.subarray(o, (o += F.GCM_NONCE_LEN));
  const key = await deriveKey(master, salt, info);
  try {
    return new Uint8Array(await s.decrypt({ name: "AES-GCM", iv: bs(nonce), tagLength: 128,
      additionalData: bs(cat(env.subarray(0, F.HEADER_LEN), enc.encode(info))) }, key, bs(env.subarray(o))));
  } catch { throw new F.Inf5Error("authentication failed"); }
}

export async function hmacSha512(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await s.importKey("raw", bs(key), { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
  return new Uint8Array(await s.sign("HMAC", k, bs(data)));
}
export async function sha512(d: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await s.digest("SHA-512", bs(d)));
}
