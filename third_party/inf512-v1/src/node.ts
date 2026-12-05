import * as c from "node:crypto";
import * as F from "./format.js";

const u8 = (b: Buffer | Uint8Array) => new Uint8Array(b.buffer, b.byteOffset, b.length);

export function hkdfSha512(ikm: Uint8Array, salt: Uint8Array, info: string, len: number): Uint8Array {
  return u8(Buffer.from(c.hkdfSync("sha512", ikm, salt, Buffer.from(info, "utf8"), len)));
}
export const sha512 = (d: Uint8Array) => u8(c.createHash("sha512").update(d).digest());
export const hmacSha512 = (k: Uint8Array, d: Uint8Array) => u8(c.createHmac("sha512", k).update(d).digest());
export const randomMaster = () => u8(c.randomBytes(F.MASTER_LEN));
export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && c.timingSafeEqual(a, b);
}
function checkMaster(m: Uint8Array) {
  if (m.length !== F.MASTER_LEN) throw new F.Inf5Error("master key must be 64 bytes");
}
const cat = (...p: Uint8Array[]) => u8(Buffer.concat(p));

export interface TestOverrides { salt?: Uint8Array; nonce?: Uint8Array; tweak?: Uint8Array }

export function sealGcm(master: Uint8Array, info: string, pt: Uint8Array, o: TestOverrides = {}): Uint8Array {
  checkMaster(master);
  const salt = o.salt ?? u8(c.randomBytes(F.SALT_LEN));
  const nonce = o.nonce ?? u8(c.randomBytes(F.GCM_NONCE_LEN));
  const h = F.header(F.ALG_GCM);
  const key = hkdfSha512(master, salt, info, 32);
  const ci = c.createCipheriv("aes-256-gcm", key, nonce);
  ci.setAAD(cat(h, Buffer.from(info, "utf8")));
  const ct = Buffer.concat([ci.update(pt), ci.final()]);
  return cat(h, salt, nonce, ct, ci.getAuthTag());
}

export function openGcm(master: Uint8Array, info: string, env: Uint8Array): Uint8Array {
  checkMaster(master);
  F.parseHeader(env);
  if (env[5] !== F.ALG_GCM) throw new F.Inf5Error("not a GCM envelope");
  const min = F.HEADER_LEN + F.SALT_LEN + F.GCM_NONCE_LEN + F.GCM_TAG_LEN;
  if (env.length < min) throw new F.Inf5Error("short envelope");
  let o = F.HEADER_LEN;
  const salt = env.subarray(o, (o += F.SALT_LEN));
  const nonce = env.subarray(o, (o += F.GCM_NONCE_LEN));
  const ct = env.subarray(o, env.length - F.GCM_TAG_LEN);
  const tag = env.subarray(env.length - F.GCM_TAG_LEN);
  const key = hkdfSha512(master, salt, info, 32);
  const d = c.createDecipheriv("aes-256-gcm", key, nonce);
  d.setAAD(cat(env.subarray(0, F.HEADER_LEN), Buffer.from(info, "utf8")));
  d.setAuthTag(tag);
  try { return u8(Buffer.concat([d.update(ct), d.final()])); }
  catch { throw new F.Inf5Error("authentication failed"); }
}

export function assertXtsHalvesDiffer(k: Uint8Array) {
  if (k.length !== 64) throw new F.Inf5Error("XTS key must be 64 bytes");
  if (c.timingSafeEqual(k.subarray(0, 32), k.subarray(32))) throw new F.Inf5Error("XTS key halves are equal");
}

/** 16-byte little-endian tweak from a sector/offset number (IEEE 1619 convention). */
export function tweakFromSector(sector: bigint): Uint8Array {
  const t = Buffer.alloc(16);
  t.writeBigUInt64LE(sector & 0xffffffffffffffffn, 0);
  t.writeBigUInt64LE(sector >> 64n, 8);
  return u8(t);
}

export function xtsRaw(key: Uint8Array, tweak: Uint8Array, data: Uint8Array, enc: boolean): Uint8Array {
  assertXtsHalvesDiffer(key);
  if (tweak.length !== 16) throw new F.Inf5Error("tweak must be 16 bytes");
  if (data.length < F.XTS_MIN_LEN) throw new F.Inf5Error("XTS needs >= 16 bytes");
  const x = enc ? c.createCipheriv("aes-256-xts", key, tweak) : c.createDecipheriv("aes-256-xts", key, tweak);
  return u8(Buffer.concat([x.update(data), x.final()]));
}

export function sealXts(master: Uint8Array, info: string, pt: Uint8Array, tweak: Uint8Array, o: TestOverrides = {}): Uint8Array {
  checkMaster(master);
  const salt = o.salt ?? u8(c.randomBytes(F.SALT_LEN));
  const h = F.header(F.ALG_XTS);
  const okm = hkdfSha512(master, salt, info, 128);
  const ct = xtsRaw(okm.subarray(0, 64), tweak, pt, true);
  const body = cat(h, salt, tweak, ct);
  return cat(body, hmacSha512(okm.subarray(64), cat(body, Buffer.from(info, "utf8"))));
}

export function openXts(master: Uint8Array, info: string, env: Uint8Array): Uint8Array {
  checkMaster(master);
  F.parseHeader(env);
  if (env[5] !== F.ALG_XTS) throw new F.Inf5Error("not an XTS envelope");
  if (env.length < F.HEADER_LEN + F.SALT_LEN + F.XTS_TWEAK_LEN + F.XTS_MIN_LEN + F.MAC_LEN) throw new F.Inf5Error("short envelope");
  const salt = env.subarray(F.HEADER_LEN, F.HEADER_LEN + F.SALT_LEN);
  const okm = hkdfSha512(master, salt, info, 128);
  const body = env.subarray(0, env.length - F.MAC_LEN);
  const want = hmacSha512(okm.subarray(64), cat(body, Buffer.from(info, "utf8")));
  if (!ctEqual(want, env.subarray(env.length - F.MAC_LEN))) throw new F.Inf5Error("authentication failed");
  const t0 = F.HEADER_LEN + F.SALT_LEN;
  return xtsRaw(okm.subarray(0, 64), body.subarray(t0, t0 + 16), body.subarray(t0 + 16), false);
}

/** Argon2id (RFC 9106) -> 64-byte master via HKDF-SHA-512. Defaults: m=64MiB,t=3,p=1. */
export function argon2idMaster(password: Uint8Array, salt: Uint8Array, info: string,
  p: { memory?: number; passes?: number; parallelism?: number } = {}): Uint8Array {
  if (salt.length < 16) throw new F.Inf5Error("salt must be >= 16 bytes");
  const tag = c.argon2Sync("argon2id", {
    message: password, nonce: salt, parallelism: p.parallelism ?? 1,
    tagLength: 64, memory: p.memory ?? 65536, passes: p.passes ?? 3,
  });
  return hkdfSha512(u8(tag), salt, info, F.MASTER_LEN);
}

/** Wrap legacy/plaintext data: returns env if already INF5, else seals plaintext. */
export function migrateToGcm(master: Uint8Array, info: string, data: Uint8Array): Uint8Array {
  let isInf5 = false;
  try { F.parseHeader(data); isInf5 = true; } catch { /* legacy/plaintext */ }
  return isInf5 ? data : sealGcm(master, info, data);
}
