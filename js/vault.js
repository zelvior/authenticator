/**
 * Vault persistence — the encrypted blob lives in localStorage and
 * never contains plaintext secrets.
 */
import { encryptJSON, decryptJSON } from './crypto.js';

const STORAGE_KEY = 'aauth.vault';

export function vaultExists() {
  return localStorage.getItem(STORAGE_KEY) !== null;
}

/** Create a brand-new encrypted vault with the given 4-digit passcode. */
export async function createVault(passcode, accounts = []) {
  const blob = await encryptJSON(passcode, { version: 1, accounts });
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return blob;
}

/** Attempt to unlock. Throws on wrong passcode. */
export async function unlockVault(passcode) {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) throw new Error('No vault exists');
  return decryptJSON(passcode, JSON.parse(raw));
}

/** Re-encrypt and persist the current accounts. */
export async function saveVault(passcode, accounts) {
  const blob = await encryptJSON(passcode, { version: 1, accounts });
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return blob;
}

/** The blob as stored — this is exactly what a backup file contains. */
export function getVaultBlob() {
  const raw = localStorage.getItem(STORAGE_KEY);
  return raw ? JSON.parse(raw) : null;
}

/** Import a backup blob (must match the current passcode). */
export async function importVaultBlob(passcode, blob) {
  const data = await decryptJSON(passcode, blob); // throws if passcode wrong
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return data;
}

export function destroyVault() {
  localStorage.removeItem(STORAGE_KEY);
}
