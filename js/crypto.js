/**
 * Vault cryptography — Web Crypto API only.
 * The 4-digit passcode is never stored; a PBKDF2-derived AES-GCM key
 * encrypts the entire vault blob. Because a passcode has only 10,000
 * possible values, the PBKDF2 work factor is deliberately high to make
 * offline brute-forcing the stored blob impractical.
 */

const PBKDF2_ITERATIONS = 600_000;

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function toBase64(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function fromBase64(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Derive the AES-GCM key for a passcode + salt (exposed for the session key). */
export async function deriveKey(passcode, saltBytes) {
  const enc = new TextEncoder().encode(passcode);
  const baseKey = await crypto.subtle.importKey('raw', enc, 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt an object. Returns { salt, iv, data } as base64 strings.
 */
export async function encryptJSON(passcode, obj) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveKey(passcode, salt);
  const plaintext = new TextEncoder().encode(JSON.stringify(obj));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
  return {
    salt: toBase64(salt),
    iv: toBase64(iv),
    data: toBase64(new Uint8Array(ciphertext)),
  };
}

/**
 * Decrypt a { salt, iv, data } blob. Throws on wrong passcode
 * (AES-GCM authentication tag check fails).
 */
export async function decryptJSON(passcode, blob) {
  const key = await deriveKey(passcode, fromBase64(blob.salt));
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(blob.iv) },
    key,
    fromBase64(blob.data)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

/**
 * Escalating lockout delay to resist brute-force attempts on the lock
 * screen. With only 10,000 possible passcodes, wrong attempts must be
 * throttled hard.
 */
export function slowDown(attempt) {
  const seconds = Math.min(60, 1 * attempt * attempt + 1);
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}
