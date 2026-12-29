/**
 * Google account backup — OAuth 2.0 (PKCE) + Google Drive.
 *
 * No backend: the browser talks to Google directly. PKCE keeps it a
 * public client (no secret). The `drive.file` scope only sees files the
 * app itself created, and the uploaded vault is encrypted with the user's
 * master password, so Google cannot read the secrets.
 */

const AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const DRIVE_URL = 'https://www.googleapis.com/drive/v3';
const USERINFO_URL = 'https://www.googleapis.com/oauth2/v2/userinfo';

export const SCOPES = 'openid email profile https://www.googleapis.com/auth/drive.file';
export const BACKUP_FILENAME = 'aegis-backup.json';

/**
 * OAuth Client ID — set once by the developer, baked into the app so the
 * end user gets one-click connect (no pasting). Create a "Web application"
 * OAuth client in Google Cloud Console and register BOTH redirect URIs:
 *   http://localhost:4173/                        (web app)
 *   https://appassets.androidplatform.net/         (inside the APK)
 * Then replace the placeholder below.
 */
export const CLIENT_ID = 'YOUR_CLIENT_ID.apps.googleusercontent.com';

/** True when the app still ships with the unconfigured placeholder. */
export const clientIdConfigured = (id = CLIENT_ID) =>
  typeof id === 'string' && id.startsWith('YOUR_CLIENT_ID') === false;

/** The exact redirect URI the user must register in their OAuth client. */
export function redirectUri(location = window.location) {
  return location.origin + location.pathname;
}

function toBase64Url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomString(bytes) {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** PKCE pair: random verifier + its S256 challenge. */
export async function buildPkcePair() {
  const verifier = randomString(48);
  const challenge = toBase64Url(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
  );
  return { verifier, challenge };
}

/** Build the Google sign-in URL (redirects the browser). */
export function buildAuthUrl(clientId, { challenge, state, location }) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri(location),
    scope: SCOPES,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'consent',
    access_type: 'offline',
  });
  return `${AUTH_URL}?${params.toString()}`;
}

async function tokenRequest(body) {
  const res = await fetch(TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(body).toString(),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error_description || `Google token error (${res.status})`);
  }
  return res.json();
}

/** Exchange the authorization code for tokens (PKCE). */
export function exchangeCode(code, verifier, clientId) {
  return tokenRequest({
    code,
    client_id: clientId,
    code_verifier: verifier,
    redirect_uri: redirectUri(),
    grant_type: 'authorization_code',
  });
}

/** Exchange a refresh token for a fresh access token. */
export function refreshAccessToken(refreshToken, clientId) {
  return tokenRequest({
    refresh_token: refreshToken,
    client_id: clientId,
    grant_type: 'refresh_token',
  });
}

/** Fetch the signed-in user's email. */
export async function getUserEmail(accessToken) {
  const res = await fetch(USERINFO_URL, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) throw new Error(`Could not read Google account (${res.status})`);
  return (await res.json()).email;
}

async function authFetch(accessToken, url, options = {}) {
  const res = await fetch(url, {
    ...options,
    headers: { Authorization: `Bearer ${accessToken}`, ...(options.headers || {}) },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error?.message || `Drive error (${res.status})`);
  }
  return res;
}

/** Upload (or replace) the encrypted backup under a fixed name. */
export async function backupToDrive(accessToken, content) {
  const { id } = await driveFindBackup(accessToken);
  const url = id
    ? `${DRIVE_URL}/files/${id}?uploadType=media`
    : `${DRIVE_URL}/upload/drive/v3/files?uploadType=multipart`;
  if (id) {
    await authFetch(accessToken, url, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: content,
    });
    return id;
  }
  const boundary = 'aauth' + randomString(16);
  const metadata = JSON.stringify({ name: BACKUP_FILENAME });
  const body = new Blob(
    [`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n${content}\r\n--${boundary}--`],
    { type: `multipart/related; boundary=${boundary}` }
  );
  const res = await authFetch(accessToken, url, {
    method: 'POST',
    headers: { 'Content-Type': body.type },
    body,
  });
  return (await res.json()).id;
}

/** List app-created files (drive.file scope sees only these). */
export async function driveFindBackup(accessToken) {
  const res = await authFetch(
    accessToken,
    `${DRIVE_URL}/files?spaces=appFolder&pageSize=100&fields=files(id,name)`
  );
  const files = (await res.json()).files ?? [];
  return files.find((f) => f.name === BACKUP_FILENAME) ?? { id: null };
}

/** Download the encrypted backup blob. */
export async function restoreFromDrive(accessToken) {
  const { id } = await driveFindBackup(accessToken);
  if (!id) throw new Error('No backup found in this Google account');
  const res = await authFetch(accessToken, `${DRIVE_URL}/files/${id}?alt=media`);
  return res.text();
}
