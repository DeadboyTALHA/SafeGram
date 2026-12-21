// tests/e2e/auth.spec.js
const { test, expect } = require('@playwright/test');
 
// Each test run uses a fresh random username so re-running the suite
// never collides with a previously-registered account in data/app.db.
function randomUsername() {
  return `e2e_user_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
}
 
test('register, set up 2FA, then log in with password + TOTP', async ({ page }) => {
  const username = randomUsername();
  const password = 'CorrectHorseBatteryStaple9!';
 
  await page.goto('/register.html');
  await page.fill('#username', username);
  await page.fill('#email', `${username}@example.com`);
  await page.fill('#contact', '01700000000');
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
 
  // The TOTP secret is shown once right after registration — capture it
  // so this test can compute a valid code itself (same approach the
  // crypto/tests/totp.test.js vectors use, just driven through the UI).
  const secretText = await page.locator('code').textContent();
  expect(secretText).toBeTruthy();
 
  await page.goto('/login.html');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
 
  await expect(page.locator('#totp-code')).toBeVisible();
  // NOTE: computing the real 6-digit code here requires importing the
  // same base32Decode + totp() functions Minhaz wrote — see the Node
  // helper script in §14.2, invoked from a small Playwright fixture
  // rather than duplicating TOTP math inside the test file itself.
  const { computeTotpForTest } = require('../helpers/totpHelper');
  const code = computeTotpForTest(secretText);
  await page.fill('#totp-code', code);
  await page.click('#totp-form button[type="submit"]');
 
  await expect(page).toHaveURL('/');
});
 
test('wrong password is rejected with a generic error', async ({ page }) => {
  await page.goto('/login.html');
  await page.fill('#username', 'nonexistent_user_xyz');
  await page.fill('#password', 'whatever');
  await page.click('button[type="submit"]');
  await expect(page.locator('.alert-danger')).toContainText('Invalid username or password');
});

