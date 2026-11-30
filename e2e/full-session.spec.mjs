// KeyJolt full-session and accessibility suite (v1.4.0 Tier S+).
//
//  - a full session against the local app: SSH Ed25519 + SSH RSA + PGP
//    generation, downloads, and the About modal, with ZERO
//    securitypolicyviolation events and zero console errors (skipped on the
//    read-only live run, like every key-generating test)
//  - axe scans (wcag2a, wcag2aa, wcag21a, wcag21aa) with transitions and
//    animations disabled before sampling (read-only, runs everywhere)
//  - a no-horizontal-scroll check at 390 px (read-only, runs everywhere)
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const LIVE = process.env.KEYJOLT_LIVE === '1';

/** Records every CSP violation of the document into window.__spv. */
async function armSpvRecorder(page) {
  await page.addInitScript(() => {
    window.__spv = [];
    document.addEventListener('securitypolicyviolation', (e) => {
      window.__spv.push(`${e.effectiveDirective} ${e.blockedURI} ${e.sourceFile}:${e.lineNumber}`);
    });
  });
}

/** Disables CSS transitions/animations before sampling (stable axe scans). */
async function freezeMotion(page) {
  await page.addStyleTag({ content: `*, *::before, *::after {
    transition: none !important;
    animation: none !important;
    scroll-behavior: auto !important;
  }` });
}

function expectClean(page, spv) {
  const problems = [];
  page.on('pageerror', (err) => problems.push(`pageerror: ${err.message}`));
  page.on('console', (msg) => {
    if (msg.type() === 'error') problems.push(`console.error: ${msg.text()}`);
  });
  return async () => {
    const violations = await page.evaluate(() => window.__spv || []);
    expect(problems, 'page/console errors').toEqual([]);
    expect(violations, 'securitypolicyviolation events').toEqual([]);
    expect(spv, 'securitypolicyviolation events (recorded)').toEqual([]);
  };
}

test.describe('full session (local only)', () => {
  test.skip(LIVE, 'never generate keys against the live site');

  test('Ed25519 + RSA + PGP generation, downloads and About modal with zero CSP violations', async ({ page }) => {
    let spv = [];
    page.on('securitypolicyviolation', (e) => {
      spv.push(`${e.effectiveDirective} ${e.blockedURI} ${e.sourceFile ?? ''}:${e.lineNumber ?? ''}`);
    });
    await armSpvRecorder(page);
    const assertClean = expectClean(page, spv);

    await page.goto('/');
    await freezeMotion(page);

    // --- SSH Ed25519 through the UI
    await page.click('label[for="modeSsh"]');
    await page.selectOption('#sshKeyType', 'ed25519');
    await page.fill('#sshComment', 'Test User');
    await page.fill('#sshPassphrase', 'synthetic-passphrase');
    await page.click('#generateBtn');
    await page.waitForSelector('#resultsSection:not([hidden])');
    expect(await page.textContent('#sshFingerprint')).toMatch(/^SHA256:/);

    // --- download both files through the UI
    const links = page.locator('#downloadGrid a.download-link');
    expect(await links.count()).toBe(2);
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      links.nth(1).click(),
    ]);
    expect(download.suggestedFilename()).toBe('id_ed25519');
    await page.click('.results-section .js-reset');

    // --- SSH RSA (4096) through the UI
    await page.click('label[for="modeSsh"]');
    await page.selectOption('#sshKeyType', 'rsa');
    await page.fill('#sshComment', 'Test User');
    await page.click('#generateBtn');
    await page.waitForSelector('#resultsSection:not([hidden])', { timeout: 90_000 });
    await page.click('.results-section .js-reset');

    // --- PGP (2048) through the UI, with the fingerprint panel
    await page.click('label[for="modePgp"]');
    await page.fill('#name', 'Test User');
    await page.fill('#email', 'test@example.com');
    await page.selectOption('#encryptionStrength', '2048');
    await page.click('#generateBtn');
    await page.waitForSelector('#resultsSection:not([hidden])', { timeout: 90_000 });
    await expect(page.locator('#pgpSummary')).toBeVisible();
    await expect(page.locator('#pgpFingerprint')).toHaveText(/^[0-9A-F]{40}$/);
    const pgpLinks = page.locator('#downloadGrid a.download-link');
    expect(await pgpLinks.count()).toBe(2);
    const [pgpDownload] = await Promise.all([
      page.waitForEvent('download'),
      pgpLinks.nth(0).click(),
    ]);
    expect(pgpDownload.suggestedFilename()).toBe('pgp_public.asc');

    // --- About modal (through the real footer link)
    await page.locator('footer a[href="#about"]').click();
    await expect(page.getByRole('dialog', { name: /About KeyJolt/ })).toBeVisible();

    await assertClean();
  });
});

test.describe('accessibility', () => {
  const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

  test('homepage passes axe with transitions disabled', async ({ page }) => {
    await page.goto('/');
    await freezeMotion(page);
    await page.waitForTimeout(300);
    const results = await new AxeBuilder({ page }).withTags(tags).analyze();
    expect(results.violations, JSON.stringify(results.violations, null, 2)).toEqual([]);
  });

  test('About modal passes axe with transitions disabled', async ({ page }) => {
    await page.goto('/');
    await freezeMotion(page);
    await page.evaluate(() => {
      const m = document.getElementById('aboutModal');
      m.hidden = false;
    });
    await page.waitForTimeout(300);
    const results = await new AxeBuilder({ page }).withTags(tags).analyze();
    expect(results.violations, JSON.stringify(results.violations, null, 2)).toEqual([]);
  });
});

test.describe('viewport', () => {
  test('no horizontal scroll at 390 px on the form', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await page.waitForTimeout(300);
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(390);
  });

  test('no horizontal scroll at 390 px on the results panel', async ({ page }) => {
    test.skip(LIVE, 'never generate keys against the live site');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await page.click('label[for="modeSsh"]');
    await page.selectOption('#sshKeyType', 'ed25519');
    await page.fill('#sshComment', 'Test User');
    await page.fill('#sshPassphrase', 'synthetic-passphrase');
    await page.click('#generateBtn');
    await page.waitForSelector('#resultsSection:not([hidden])');
    await page.waitForTimeout(300);
    const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(scrollWidth).toBeLessThanOrEqual(390);
  });
});
