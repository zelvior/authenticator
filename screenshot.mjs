/**
 * Live render script — screenshots the app in real Chromium.
 * Uses @sparticuz/chromium (headless Chromium) + puppeteer-core.
 * Requires the NSS/NSPR libraries (built from mozilla sources) on LD_LIBRARY_PATH.
 *
 * Usage: LD_LIBRARY_PATH=/tmp/nss-build/dist/Release/lib npm run screenshot
 */
import chromium from '@sparticuz/chromium';
import puppeteer from 'puppeteer-core';
import { mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(__dirname, 'screenshots');
const BASE = process.env.BASE_URL || 'http://localhost:4173';

// Demo accounts seeded into the encrypted vault before screenshots
const DEMO_ACCOUNTS = [
  { id: crypto.randomUUID(), issuer: 'GitHub', account: 'alice@github.com', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 },
  { id: crypto.randomUUID(), issuer: 'Google', account: 'alice.g@gmail.com', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30 },
  { id: crypto.randomUUID(), issuer: 'AWS', account: 'prod-admin', secret: 'KRSXG5CTMVRXEZLUOTHN2HE3X4', algorithm: 'SHA256', digits: 8, period: 30 },
  { id: crypto.randomUUID(), issuer: 'GitLab', account: 'team-ci', secret: 'JBSWY3DPEHPK3PXPGEZDGNBV', algorithm: 'SHA256', digits: 6, period: 60 },
  { id: crypto.randomUUID(), issuer: 'Coinbase', account: 'wallet-main', secret: 'GEZDGNBVGY3TQOJQJBSWY3DP', algorithm: 'SHA1', digits: 6, period: 30 },
  { id: crypto.randomUUID(), issuer: 'Dropbox', account: 'personal', secret: 'MFRGGZDFMZTWQ2LKNNWG23TPOA', algorithm: 'SHA1', digits: 6, period: 30 },
];

const DEMO_PASSWORD = 'demopass123';

async function shot(page, name) {
  await page.screenshot({ path: path.join(OUT, name), fullPage: true });
  console.log('  saved screenshots/' + name);
}

async function main() {
  await mkdir(OUT, { recursive: true });

  const browser = await puppeteer.launch({
    executablePath: await chromium.executablePath(),
    args: chromium.args,
    headless: 'new',
  });
  const page = await browser.newPage();
  await page.setViewport({ width: 1280, height: 880, deviceScaleFactor: 2 });

  // Seed an encrypted demo vault through the app's own crypto
  await page.goto(BASE, { waitUntil: 'networkidle0' });
  await page.evaluate(async (accounts, password) => {
    const vault = await import('./js/vault.js');
    await vault.createVault(password, accounts);
  }, DEMO_ACCOUNTS, DEMO_PASSWORD);

  // 01 — Lock screen
  await page.reload({ waitUntil: 'networkidle0' });
  await page.waitForSelector('#lockScreen:not(.hidden)');
  await shot(page, '01-lock.png');

  // 02 — Unlocked vault, live codes
  await page.type('#lockPassword', DEMO_PASSWORD);
  await page.click('#lockSubmit');
  await page.waitForSelector('#app:not(.hidden)');
  await page.waitForFunction(
    () => !!document.querySelector('.account-card .code') &&
          !document.querySelector('.account-card .code').textContent.match(/^[—-]$/),
    { timeout: 8000 }
  );
  await new Promise((r) => setTimeout(r, 400));
  await shot(page, '02-vault.png');

  // 03 — Dark theme via settings
  await page.click('#menuBtn');
  await page.waitForSelector('#menuPopup:not(.hidden)');
  await page.click('[data-action="settings"]');
  await page.waitForSelector('#settingsModal:not(.hidden)');
  // The checkbox input itself is visually hidden; toggle it programmatically
  await page.evaluate(() => document.getElementById('themeToggle').click());
  await new Promise((r) => setTimeout(r, 200));
  await page.click('#settingsModal .modal-header [data-close]');
  await page.waitForSelector('#settingsModal.hidden');
  await new Promise((r) => setTimeout(r, 300));
  await shot(page, '03-dark.png');

  // 04 — Add account modal (manual tab, pre-filled)
  await page.click('#addBtn');
  await page.waitForSelector('#addModal:not(.hidden)');
  await page.click('.tab[data-tab="manual"]');
  await page.type('#manName', 'new-service@example.com');
  await page.type('#manIssuer', 'Stripe');
  await page.type('#manSecret', 'JBSWY3DPEHPK3PXP2345');
  await shot(page, '04-add.png');

  // 05 — Account detail modal with QR code
  await page.click('#addModal .modal-header [data-close]');
  await page.waitForSelector('#addModal.hidden');
  await page.click('.account-card');
  await page.waitForSelector('#detailModal:not(.hidden)');
  await page.waitForSelector('#qrBox canvas');
  await new Promise((r) => setTimeout(r, 300));
  await shot(page, '05-detail.png');

  await browser.close();
  console.log('All screenshots rendered in Chromium.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
