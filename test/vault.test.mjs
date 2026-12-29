/**
 * Vault encryption smoke test — exercises the full create/unlock/save
 * pipeline against a stubbed localStorage. Run: npm run test:vault
 */
import assert from 'node:assert/strict';

// Stub localStorage before importing vault.js
const store = new Map();
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};

const vault = await import('../js/vault.js');

const accounts = [
  { id: '1', issuer: 'GitHub', account: 'alice', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 },
  { id: '2', issuer: 'Google', account: 'bob', secret: 'GEZDGNBVGY3TQOJQ', algorithm: 'SHA256', digits: 8, period: 60 },
];

// Create
await vault.createVault('1234', accounts);
assert.ok(vault.vaultExists(), 'vault should exist after create');

// The raw localStorage blob must not contain plaintext secrets
const raw = localStorage.getItem('aauth.vault');
assert.ok(!raw.includes('JBSWY3DPEHPK3PXP'), 'secret must not appear in plaintext in storage');
assert.ok(!raw.includes('alice'), 'account name must not appear in plaintext in storage');
assert.ok(!raw.includes('1234'), 'passcode must not appear in storage');

// Unlock with correct passcode
const data = await vault.unlockVault('1234');
assert.equal(data.accounts.length, 2);
assert.equal(data.accounts[0].secret, 'JBSWY3DPEHPK3PXP');

// Wrong passcode must fail (AES-GCM auth tag)
let wrong = false;
try {
  await vault.unlockVault('9999');
} catch {
  wrong = true;
}
assert.ok(wrong, 'wrong passcode must throw');

// Save round-trip
await vault.saveVault('1234', accounts.slice(0, 1));
const reloaded = await vault.unlockVault('1234');
assert.equal(reloaded.accounts.length, 1);

// Backup import round-trip
const blob = vault.getVaultBlob();
store.clear();
const imported = await vault.importVaultBlob('1234', blob);
assert.equal(imported.accounts[0].account, 'alice');

console.log('vault.test: all checks passed [ok]');
