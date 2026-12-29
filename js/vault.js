/**
 * Vault persistence — the encrypted blob lives in localStorage and
 * never contains plaintext secrets.
 */
import { encryptJSON, decryptJSON } from './crypto.js';

const STORAGE_KEY = 'aauth.vault';

export function vaultExists() {
  return localStorage.getItem(STORAGE_KEY) !== null;
}

/** Create a brand-new encrypted vault with the given master password. */
export async function createVault(password, accounts = []) {
  const blob = await encryptJSON(password, { version: 1, accounts });
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return blob;
}

/** Attempt to unlock. Throws on wrong password. */
export async function unlockVault(password) {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) throw new Error('No vault exists');
  return decryptJSON(password, JSON.parse(raw));
}

/** Re-encrypt and persist the current accounts. */
export async function saveVault(password, accounts) {
  const blob = await encryptJSON(password, { version: 1, accounts });
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return blob;
}

/** The blob as stored — this is exactly what a backup file contains. */
export function getVaultBlob() {
  const raw = localStorage.getItem(STORAGE_KEY);
  return raw ? JSON.parse(raw) : null;
}

/** Import a backup blob (must match the current password). */
export async function importVaultBlob(password, blob) {
  const data = await decryptJSON(password, blob); // throws if password wrong
  localStorage.setItem(STORAGE_KEY, JSON.stringify(blob));
  return data;
}

export function destroyVault() {
  localStorage.removeItem(STORAGE_KEY);
}
