import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";

// RFC 8410 DER prefix for an Ed25519 PKCS#8 private key wrapping a 32-byte seed.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const encoder = new TextEncoder();

export interface WebhookKeyPair {
  seed: Uint8Array;
  privateKey: KeyObject;
  publicKey: KeyObject;
}

const keyCache = new Map<string, WebhookKeyPair>();
const MAX_KEY_CACHE = 4;

export function resetKeyCache(): void {
  keyCache.clear();
}

export function webhookSeed(secret: string): Uint8Array {
  const raw = encoder.encode(secret);
  if (raw.byteLength === 0) {
    throw new Error("empty secret");
  }
  const seed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    seed[i] = raw[i % raw.byteLength];
  }
  return seed;
}

export function privateKeyFromSeed(seed: Uint8Array): KeyObject {
  if (seed.byteLength !== 32) {
    throw new Error("invalid ed25519 seed length");
  }
  const der = new Uint8Array(ED25519_PKCS8_PREFIX.byteLength + 32);
  der.set(ED25519_PKCS8_PREFIX, 0);
  der.set(seed, ED25519_PKCS8_PREFIX.byteLength);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

export function publicKeyFromSeed(seed: Uint8Array): KeyObject {
  return createPublicKey(privateKeyFromSeed(seed));
}

export function getWebhookKeyPair(secret: string): WebhookKeyPair {
  const cached = keyCache.get(secret);
  if (cached) {
    return cached;
  }
  const seed = webhookSeed(secret);
  const privateKey = privateKeyFromSeed(seed);
  const publicKey = createPublicKey(privateKey);
  const pair: WebhookKeyPair = { seed, privateKey, publicKey };
  if (keyCache.size >= MAX_KEY_CACHE) {
    const oldest = keyCache.keys().next().value;
    if (oldest !== undefined) {
      keyCache.delete(oldest);
    }
  }
  keyCache.set(secret, pair);
  return pair;
}

export function ed25519PublicKeyRaw(seed: Uint8Array): Uint8Array {
  const spki = publicKeyFromSeed(seed).export({ format: "der", type: "spki" });
  return new Uint8Array(spki.subarray(spki.byteLength - 32));
}

export function ed25519Sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  return new Uint8Array(sign(null, message, privateKeyFromSeed(seed)));
}

export function ed25519SignWithKey(privateKey: KeyObject, message: Uint8Array): Uint8Array {
  return new Uint8Array(sign(null, message, privateKey));
}

export function ed25519Verify(seed: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return ed25519VerifyWithKey(publicKeyFromSeed(seed), message, signature);
}

export function ed25519VerifyWithKey(publicKey: KeyObject, message: Uint8Array, signature: Uint8Array): boolean {
  if (signature.byteLength !== 64) {
    return false;
  }
  try {
    return verify(null, message, publicKey, signature);
  } catch {
    return false;
  }
}

export function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}
