/**
 * End-to-end encryption between the input UI and this server.
 *
 * Each request gets a fresh ECDH P-256 key pair. The UI (in the chat iframe or
 * the local page) makes its own ephemeral key pair, derives an AES-256-GCM key
 * with HKDF-SHA-256 and sends only ciphertext. Whatever relays the submission
 * (the chat host, logs, a future remote relay) sees ciphertext, never the value.
 * The request id is bound in as additional authenticated data.
 *
 * The same code runs in Node (globalThis.crypto) and in the browser.
 */

const subtle = globalThis.crypto.subtle;
const HKDF_INFO = new TextEncoder().encode("hushbox/v1");

export interface EncryptedPayload {
  /** UI's ephemeral public key, raw uncompressed point, base64url */
  epk: string;
  /** 12-byte AES-GCM IV, base64url */
  iv: string;
  /** ciphertext + tag, base64url */
  ct: string;
}

export function b64u(bytes: ArrayBuffer | Uint8Array): string {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function generateKeyPair(): Promise<{ privateKey: CryptoKey; publicKeyB64: string }> {
  const kp = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const raw = await subtle.exportKey("raw", kp.publicKey);
  return { privateKey: kp.privateKey, publicKeyB64: b64u(raw) };
}

async function deriveAesKey(privateKey: CryptoKey, peerPublicB64: string, salt: Uint8Array<ArrayBuffer>) {
  const peer = await subtle.importKey("raw", unb64u(peerPublicB64), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await subtle.deriveBits({ name: "ECDH", public: peer }, privateKey, 256);
  const hk = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: HKDF_INFO },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Used by the UI. */
export async function encryptForServer(
  serverPublicB64: string,
  requestId: string,
  plaintext: string,
): Promise<EncryptedPayload> {
  const eph = (await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const epk = b64u(await subtle.exportKey("raw", eph.publicKey));
  const salt = new TextEncoder().encode(requestId);
  const key = await deriveAesKey(eph.privateKey, serverPublicB64, salt);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: salt },
    key,
    new TextEncoder().encode(plaintext),
  );
  return { epk, iv: b64u(iv), ct: b64u(ct) };
}

/** Used by the server. */
export async function decryptFromUi(
  privateKey: CryptoKey,
  requestId: string,
  p: EncryptedPayload,
): Promise<string> {
  const salt = new TextEncoder().encode(requestId);
  const key = await deriveAesKey(privateKey, p.epk, salt);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64u(p.iv), additionalData: salt }, key, unb64u(p.ct));
  return new TextDecoder().decode(pt);
}
