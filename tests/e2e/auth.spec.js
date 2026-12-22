// tests/e2e/auth.spec.js — Sprint 3 hardened version (full file)
const { test, expect } = require('@playwright/test');
 
// Each test run uses a fresh random username so re-running the suite
// never collides with a previously-registered account in data/app.db.
function randomUsername() {
  return `e2e_user_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
}
 
test('register, set up 2FA, then log in with password + TOTP', async ({ page }) => {
  const username = randomUsername();
  const password = 'CorrectHorseBatteryStaple9!';
 
  // NEW in Sprint 3: listen for failed network responses so a server-side
  // 500 error produces an immediate, readable test failure (e.g. "server
  // returned 500 for /api/auth/register") instead of a 30-second timeout
  // on a <code> element that was never going to appear — this is exactly
  // what masked the real bug in the Sprint 2 testing session.
  page.on('response', (response) => {
    if (response.url().includes('/api/auth/register') && response.status() >= 500) {
      throw new Error(
        `Registration endpoint returned ${response.status()} — check the ` +
        'server terminal for a stack trace before re-running this test.'
      );
    }
  });
 
  await page.goto('/register.html');
  await page.fill('#username', username);
  await page.fill('#email', `${username}@example.com`);
  await page.fill('#contact', '01700000000');
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
 
  // Reduced from the implicit 30s default to a 7s explicit wait: if
  // registration is working, the <code> element appears almost
  // instantly, so there is no reason to wait anywhere near 30 seconds
  // for the success path.
  const secretText = await page.locator('code').textContent({ timeout: 7000 });
  expect(secretText).toBeTruthy();
 
  await page.goto('/login.html');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
 
  await expect(page.locator('#totp-code')).toBeVisible({ timeout: 7000 });
  const { computeTotpForTest } = require('../helpers/totpHelper');
  const code = computeTotpForTest(secretText);
  await page.fill('#totp-code', code);
  await page.click('#totp-form button[type="submit"]');
 
  await expect(page).toHaveURL('/', { timeout: 7000 });
});
 
test('wrong password is rejected with a generic error', async ({ page }) => {
  await page.goto('/login.html');
  await page.fill('#username', 'nonexistent_user_xyz');
  await page.fill('#password', 'whatever');
  await page.click('button[type="submit"]');
  await expect(page.locator('.alert-danger')).toContainText('Invalid username or password');
});
