// inf512-v1 envelope layout (FROZEN once pushed).
//
// Header (8 bytes): "INF5" | version(1)=0x01 | alg(1) | kdf(1)=0x01 | flags(1)=0x00
// alg: 0x01 = AES-256-GCM, 0x02 = AES-256-XTS (512-bit key) + HMAC-SHA-512
// kdf: 0x01 = HKDF-SHA-512
//
// GCM: header | salt(32) | nonce(12) | ciphertext | tag(16)
//      AAD = header || utf8(info)
//      key = HKDF-SHA-512(master, salt, info, 32)
// XTS: header | salt(32) | tweak(16) | ciphertext(len>=16) | mac(64)
//      okm = HKDF-SHA-512(master, salt, info, 128): xtsKey=okm[0..64), macKey=okm[64..128)
//      xtsKey halves must differ. mac = HMAC-SHA-512(macKey, header||salt||tweak||ct||utf8(info))
//      verified (constant time) BEFORE decryption.
export const MAGIC = new Uint8Array([0x49, 0x4e, 0x46, 0x35]); // "INF5"
export const VERSION = 1;
export const ALG_GCM = 1;
export const ALG_XTS = 2;
export const KDF_HKDF_SHA512 = 1;
export const HEADER_LEN = 8;
export const SALT_LEN = 32;
export const GCM_NONCE_LEN = 12;
export const GCM_TAG_LEN = 16;
export const XTS_TWEAK_LEN = 16;
export const XTS_MIN_LEN = 16;
export const MAC_LEN = 64;
export const MASTER_LEN = 64;
export const FORMAT_ID = "inf512-v1";

export function header(alg: number): Uint8Array {
  return Uint8Array.from([...MAGIC, VERSION, alg, KDF_HKDF_SHA512, 0]);
}

/** info = "inf512-v1|<product>|<purpose>|<id>" */
export function infoString(product: string, purpose: string, id: string): string {
  for (const p of [product, purpose, id]) {
    if (p.includes("|")) throw new Error("info components must not contain '|'");
  }
  return `${FORMAT_ID}|${product}|${purpose}|${id}`;
}

export class Inf5Error extends Error {}

export function parseHeader(b: Uint8Array): { alg: number } {
  if (b.length < HEADER_LEN) throw new Inf5Error("short envelope");
  for (let i = 0; i < 4; i++) if (b[i] !== MAGIC[i]) throw new Inf5Error("bad magic");
  if (b[4] !== VERSION) throw new Inf5Error("unsupported version");
  if (b[6] !== KDF_HKDF_SHA512 || b[7] !== 0) throw new Inf5Error("unsupported kdf/flags");
  if (b[5] !== ALG_GCM && b[5] !== ALG_XTS) throw new Inf5Error("unsupported alg");
  return { alg: b[5] };
}
