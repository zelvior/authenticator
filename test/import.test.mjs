/**
 * Import parser tests — realistic export samples from other authenticators.
 * Run: npm run test:import
 */
import assert from 'node:assert/strict';
import { parseImportText } from '../js/import.js';

let passed = 0;
function check(name, actual, expected) {
  assert.deepEqual(actual, expected, name);
  passed++;
  console.log(`  [ok] ${name}`);
}

console.log('Google Authenticator text export ("Label,SECRET"):');
const ga = parseImportText('GitHub,JBSWY3DPEHPK3PXP\nGoogle,GEZDGNBVGY3TQOJQ\n');
check('GA count', ga.accounts.length, 2);
check('GA account', ga.accounts[0].account, 'GitHub');
check('GA secret', ga.accounts[0].secret, 'JBSWY3DPEHPK3PXP');
check('GA digits', ga.accounts[0].digits, 6);

console.log('CSV with header:');
const csv = parseImportText('name,issuer,secret\nalice,GitHub,JBSWY3DPEHPK3PXP\nbob,GitLab,KRSXG5CTMVRXEZLU\n');
check('CSV count', csv.accounts.length, 2);
check('CSV name', csv.accounts[0].account, 'alice');
check('CSV issuer', csv.accounts[0].issuer, 'GitHub');
check('CSV secret', csv.accounts[0].secret, 'JBSWY3DPEHPK3PXP');

console.log('JSON export (FreeOTP / Bitwarden style):');
const json = parseImportText(JSON.stringify([
  { label: 'GitHub: alice', issuer: 'GitHub', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 },
  { name: 'AWS', secret: 'KRSXG5CTMVRXEZLUOTHN2HE3X4', algorithm: 'SHA-256', digits: 8, period: 60 },
  { username: 'coinbase', secret: 'GEZDGNBVGY3TQOJQJBSWY3DP', type: 'totp' },
]));
check('JSON count', json.accounts.length, 3);
check('JSON label field', json.accounts[0].account, 'GitHub: alice');
check('JSON algo normalization', json.accounts[1].algorithm, 'SHA256');
check('JSON digits', json.accounts[1].digits, 8);
check('JSON period', json.accounts[1].period, 60);
check('JSON username field', json.accounts[2].account, 'coinbase');

console.log('JSON with otpauth URI field:');
const jsonUri = parseImportText(JSON.stringify([
  { name: 'Example', otpauth: 'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60' },
]));
check('JSON uri count', jsonUri.accounts.length, 1);
check('JSON uri issuer', jsonUri.accounts[0].issuer, 'Example');
check('JSON uri digits', jsonUri.accounts[0].digits, 8);

console.log('otpauth URI lines:');
const uris = parseImportText('otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP\notpauth://totp/GitLab:bob?secret=KRSXG5CTMVRXEZLU&issuer=GitLab&digits=8\n');
check('URI count', uris.accounts.length, 2);
check('URI account', uris.accounts[0].account, 'alice');
check('URI issuer from label', uris.accounts[0].issuer, 'GitHub');

console.log('Mixed file with invalid lines:');
const mixed = parseImportText([
  'GitHub,JBSWY3DPEHPK3PXP',
  'this line is garbage with no secret',
  'GitHub,not-base32!!!',
  '',
  'Google,GEZDGNBVGY3TQOJQ',
].join('\n'));
check('Mixed count', mixed.accounts.length, 2);
check('Mixed skipped', mixed.skipped, 2);

console.log('Empty input:');
check('Empty', parseImportText('').accounts.length, 0);

console.log(`\n${passed} passed`);
