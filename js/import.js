/**
 * Import accounts from other authenticator apps' export files.
 * Supported formats (auto-detected):
 *   - otpauth:// URIs (one per line)
 *   - Google Authenticator export: "Label,SECRET" lines
 *   - CSV: "name,issuer,secret" (with or without header)
 *   - JSON: arrays from FreeOTP / Bitwarden / 1Password-style exports
 */
import { parseOtpAuthUri } from './totp.js';

const ALGO_MAP = { SHA1: 'SHA1', SHA256: 'SHA256', SHA512: 'SHA512' };
const BASE32_RE = /^[A-Z2-7=\s]+$/i;

function validSecret(s) {
  return typeof s === 'string' && BASE32_RE.test(s) && s.replace(/\s/g, '').length >= 8;
}

function normalizeAlgorithm(a) {
  const up = String(a ?? '').toUpperCase().replace(/[-\s]/g, '');
  return ALGO_MAP[up] || 'SHA1';
}

function normalizeDigits(d) {
  const n = parseInt(d, 10);
  return n === 8 ? 8 : 6;
}

function normalizePeriod(p) {
  const n = parseInt(p, 10);
  return Number.isFinite(n) && n >= 10 && n <= 240 ? n : 30;
}

function fromJsonEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  // Some exporters nest the otpauth URI instead of a raw secret
  if (entry.otpauth || entry.uri || entry.otpauthUri) {
    const fromUri = parseOtpAuthUri(entry.otpauth || entry.uri || entry.otpauthUri);
    if (fromUri) {
      fromUri.id = crypto.randomUUID();
      return fromUri;
    }
  }
  const secret = entry.secret ?? entry.totpSecret;
  if (!validSecret(secret)) return null;
  const account = entry.name ?? entry.label ?? entry.account ?? entry.username ?? 'Account';
  const issuer = entry.issuer ?? '';
  return {
    id: crypto.randomUUID(),
    issuer,
    account: String(account),
    secret: secret.replace(/\s/g, '').toUpperCase(),
    algorithm: normalizeAlgorithm(entry.algorithm ?? entry.algo),
    digits: normalizeDigits(entry.digits ?? entry.numDigits ?? 6),
    period: normalizePeriod(entry.period ?? entry.interval ?? 30),
  };
}

function fromLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('otpauth://')) {
    const acct = parseOtpAuthUri(trimmed);
    if (acct) {
      acct.id = crypto.randomUUID();
      return acct;
    }
    return null;
  }
  const fields = trimmed.split(/[,\t;]/).map((f) => f.trim());
  const secret = fields.at(-1);
  if (!validSecret(secret)) return null;

  if (fields.length === 2) {
    // Google Authenticator style: "Label,SECRET"
    return {
      id: crypto.randomUUID(),
      issuer: '',
      account: fields[0] || 'Account',
      secret: secret.replace(/\s/g, '').toUpperCase(),
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    };
  }
  if (fields.length >= 3) {
    // CSV: name,issuer,secret (extra columns ignored)
    const [name, issuer] = fields;
    return {
      id: crypto.randomUUID(),
      issuer,
      account: name || 'Account',
      secret: secret.replace(/\s/g, '').toUpperCase(),
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    };
  }
  return null;
}

/**
 * Parse an export file's text into account descriptors.
 * @returns {{ accounts: object[], skipped: number }}
 */
export function parseImportText(text) {
  const trimmed = text.trim();
  if (!trimmed) return { accounts: [], skipped: 0 };

  let accounts = [];
  let skipped = 0;

  if (trimmed.startsWith('[') || trimmed.startsWith('{')) {
    try {
      const data = JSON.parse(trimmed);
      const entries = Array.isArray(data) ? data : [data];
      for (const entry of entries) {
        const acct = fromJsonEntry(entry);
        if (acct) accounts.push(acct);
        else skipped++;
      }
      return { accounts, skipped };
    } catch {
      // Not valid JSON — fall through to line-based parsing
    }
  }

  for (const line of trimmed.split(/\r?\n/)) {
    const trimmedLine = line.trim();
    // Skip header rows and obvious non-data lines
    if (!trimmedLine || /^(name|label|account|issuer)\s*[,\t]/i.test(trimmedLine)) {
      if (/secret|account/i.test(trimmedLine)) skipped++;
      continue;
    }
    const acct = fromLine(trimmedLine);
    if (acct) accounts.push(acct);
    else skipped++;
  }
  return { accounts, skipped };
}
