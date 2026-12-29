/**
 * RFC 6238 Appendix B test vectors + base32/URI round-trips.
 * Run: npm test
 */
import { generateTOTP, base32Decode, base32Encode, parseOtpAuthUri, buildOtpAuthUri } from '../js/totp.js';

let passed = 0;
let failed = 0;

function check(name, actual, expected) {
  if (actual === expected) {
    passed++;
    console.log(`  [ok] ${name}`);
  } else {
    failed++;
    console.error(`  [FAIL] ${name}: expected ${expected}, got ${actual}`);
  }
}

// RFC 6238 test secret: ASCII "12345678901234567890"
const secret = new TextEncoder().encode('12345678901234567890');

// SHA-1, 8 digits, 30s period
const cases = [
  [59, '94287082'],
  [1111111109, '07081804'],
  [1111111111, '14050471'],
  [1234567890, '89005924'],
  [2000000000, '69279037'],
  [20000000000, '65353130'],
];

console.log('RFC 6238 (SHA-1, 8 digits):');
for (const [t, expected] of cases) {
  check(`t=${t}`, await generateTOTP(secret, { timeMs: t * 1000, digits: 8 }), expected);
}

// 6-digit truncation of the first vector: 94287082 mod 10^6
check('6-digit t=59', await generateTOTP(secret, { timeMs: 59000, digits: 6 }), '287082');

console.log('Base32 round-trip (vectors verified against Python base64):');
const raw = [0xf0, 0x11, 0x22, 0x33];
check('encode', base32Encode(raw), '6AISEMY');
check('decode', Array.from(base32Decode('6AISEMY')).join(','), raw.join(','));
check('decode GEZDGNBV', Array.from(base32Decode('GEZDGNBV')).join(','), '49,50,51,52,53');
check('decode foobar vector', Array.from(base32Decode('MZXW6YTBOI')).join(','), '102,111,111,98,97,114');

// Randomized vectors generated with Python's base64.b32encode
const fuzz = [
  [[137, 71, 149, 212, 145], 'RFDZLVER'],
  [[73, 76, 224, 231, 216, 46, 238, 148, 247], 'JFGOBZ6YF3XJJ5Y'],
  [[224, 183, 101, 219, 226, 244, 224, 52, 152, 24, 21, 208, 92], '4C3WLW7C6TQDJGAYCXIFY'],
  [[21, 190, 15, 24, 208, 234, 72, 126, 251, 104, 29, 19, 83, 71, 209, 27, 12], 'CW7A6GGQ5JEH563IDUJVGR6RDMGA'],
];
for (const [bytes, b32] of fuzz) {
  check(`encode fuzz ${b32.slice(0, 6)}...`, base32Encode(new Uint8Array(bytes)), b32);
  check(`decode fuzz ${b32.slice(0, 6)}...`, Array.from(base32Decode(b32)).join(','), bytes.join(','));
}

console.log('otpauth URI parse/build:');
const uri = 'otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60';
const acct = parseOtpAuthUri(uri);
check('issuer', acct.issuer, 'Example');
check('account', acct.account, 'alice@example.com');
check('secret', acct.secret, 'JBSWY3DPEHPK3PXP');
check('algorithm', acct.algorithm, 'SHA256');
check('digits', acct.digits, 8);
check('period', acct.period, 60);
check('rebuild secret', buildOtpAuthUri(acct).includes('secret=JBSWY3DPEHPK3PXP'), true);
check('reject garbage', parseOtpAuthUri('https://example.com'), null);
check('reject bad secret', parseOtpAuthUri('otpauth://totp/A?secret=xyz123'), null);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
