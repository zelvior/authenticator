/**
 * TOTP engine — RFC 6238 (TOTP) and RFC 4648 (Base32).
 * Pure ESM, no browser dependencies, so it can be unit-tested in Node.
 */

const ALGO_MAP = {
  SHA1: 'SHA-1',
  SHA256: 'SHA-256',
  SHA512: 'SHA-512',
};

/** Decode an unpadded or padded RFC 4648 Base32 string to Uint8Array. */
export function base32Decode(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = input.toUpperCase().replace(/=+$/, '').replace(/\s/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Base32 character: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
      value &= (1 << bits) - 1; // drop consumed bits so later shifts stay clean
    }
  }
  return new Uint8Array(out);
}

/** Encode bytes to unpadded RFC 4648 Base32 (canonical secret format). */
export function base32Encode(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

/**
 * Generate a TOTP code.
 * @param {Uint8Array} secret  raw secret bytes
 * @param {object} opts { timeMs, period, digits, algorithm }
 */
export async function generateTOTP(secret, opts = {}) {
  const period = opts.period ?? 30;
  const digits = opts.digits ?? 6;
  const algoName = ALGO_MAP[(opts.algorithm ?? 'SHA1').toUpperCase()];
  if (!algoName) throw new Error(`Unsupported algorithm: ${opts.algorithm}`);

  const counter = Math.floor((opts.timeMs ?? Date.now()) / (period * 1000));
  // RFC 4226 dynamic truncation on the HMAC
  const key = await crypto.subtle.importKey(
    'raw', secret, { name: 'HMAC', hash: algoName }, false, ['sign']
  );
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);
  const hmac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 10 ** digits).padStart(digits, '0');
}

/** Seconds until the next code rollover. */
export function secondsLeft(timeMs, period) {
  return period - (Math.floor(timeMs / 1000) % period);
}

/** Build an otpauth:// URI (for QR codes and backups). */
export function buildOtpAuthUri({ issuer, account, secret, algorithm = 'SHA1', digits = 6, period = 30 }) {
  const label = encodeURIComponent(`${issuer || 'Authenticator'}:${account}`);
  const params = new URLSearchParams({ secret, algorithm, digits: String(digits), period: String(period) });
  if (issuer) params.set('issuer', issuer);
  return `otpauth://totp/${label}?${params.toString()}`;
}

/**
 * Parse an otpauth:// URI into an account descriptor.
 * Returns null if the URI is not a valid TOTP URI.
 */
export function parseOtpAuthUri(uri) {
  let parsed;
  try {
    parsed = new URL(uri.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== 'otpauth:') return null;

  // otpauth://totp/<label>  — the "totp" segment is the host for this scheme
  const isTotpHost = parsed.host === 'totp';
  const isTotpPath = parsed.pathname.replace(/\/+$/, '').endsWith('/totp') || parsed.pathname.startsWith('/totp/');
  if (!isTotpHost && !isTotpPath) return null;

  const label = isTotpHost
    ? decodeURIComponent(parsed.pathname.replace(/^\/+/, ''))
    : decodeURIComponent(parsed.pathname.replace(/^\/+totp\/?/, ''));
  const labelParts = label.split(':');
  const account = labelParts.pop();
  let issuer = labelParts.join(':') || '';
  const params = parsed.searchParams;

  if (!params.get('secret') || !params.get('secret').match(/^[A-Z2-7=\s]+$/i)) {
    return null;
  }
  const digits = Math.min(8, Math.max(6, parseInt(params.get('digits') || '6', 10)));
  const period = Math.min(240, Math.max(1, parseInt(params.get('period') || '30', 10)));
  issuer = params.get('issuer') || issuer;

  return {
    issuer: issuer || 'Unknown',
    account: account || issuer || 'Unknown',
    secret: params.get('secret').replace(/\s/g, '').toUpperCase(),
    algorithm: (params.get('algorithm') || 'SHA1').toUpperCase(),
    digits,
    period,
  };
}

/** Generate a random secret, returned as canonical Base32. */
export function generateSecret(bytes = 20) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return base32Encode(arr);
}
