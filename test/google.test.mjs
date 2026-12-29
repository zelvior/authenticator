/**
 * Google backup module tests — pure functions only (no network).
 * Run: npm run test:google
 */
import assert from 'node:assert/strict';
import { buildAuthUrl, buildPkcePair, redirectUri, SCOPES, BACKUP_FILENAME, CLIENT_ID, clientIdConfigured } from '../js/google.js';

let passed = 0;
function check(name, cond) {
  assert.ok(cond, name);
  passed++;
  console.log(`  [ok] ${name}`);
}

console.log('PKCE pair:');
const { verifier, challenge } = await buildPkcePair();
check('verifier length >= 40', verifier.length >= 40);
check('verifier is base64url', /^[A-Za-z0-9\-_]+$/.test(verifier));
check('challenge is base64url', /^[A-Za-z0-9\-_]+$/.test(challenge));
check('challenge differs from verifier', challenge !== verifier);

console.log('Auth URL:');
const fakeLocation = { origin: 'http://localhost:4173', pathname: '/' };
const url = new URL(buildAuthUrl('test-client-id.apps.googleusercontent.com', {
  challenge, state: 'abc123', location: fakeLocation,
}));
check('auth host', url.host, 'accounts.google.com');
check('response_type=code', url.searchParams.get('response_type'), 'code');
check('client_id', url.searchParams.get('client_id'), 'test-client-id.apps.googleusercontent.com');
check('PKCE challenge', url.searchParams.get('code_challenge'), challenge);
check('PKCE method S256', url.searchParams.get('code_challenge_method'), 'S256');
check('state', url.searchParams.get('state'), 'abc123');
check('scope has drive.file', SCOPES.includes('drive.file'));
check('offline access', url.searchParams.get('access_type'), 'offline');
check('redirect matches page', url.searchParams.get('redirect_uri'), redirectUri(fakeLocation));

console.log('Backup file naming:');
check('backup filename constant', BACKUP_FILENAME, 'aegis-backup.json');

console.log('One-click connect config:');
check('CLIENT_ID exported as string', typeof CLIENT_ID === 'string');
check('clientIdConfigured false for placeholder', !clientIdConfigured('YOUR_CLIENT_ID.apps.googleusercontent.com'));
check('clientIdConfigured true for real id', clientIdConfigured('abc123.apps.googleusercontent.com'));
check('clientIdConfigured default reads CLIENT_ID', clientIdConfigured() === !CLIENT_ID.startsWith('YOUR_CLIENT_ID'));

console.log(`\n${passed} passed`);
