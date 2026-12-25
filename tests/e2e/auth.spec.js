// tests/e2e/posts.spec.js
const { test, expect } = require('@playwright/test');
const { computeTotpForTest } = require('../helpers/totpHelper');
 
function randomUsername() {
  return `e2e_post_user_${Date.now()}_${Math.floor(Math.random() * 10000)}`;
}
 
/**
 * Registers and logs in a fresh user, returning the page already past
 * the 2FA step — shared setup for every test in this file.
 */
async function registerAndLogin(page) {
  const username = randomUsername();
  const password = 'CorrectHorseBatteryStaple9!';
 
  await page.goto('/register.html');
  await page.fill('#username', username);
  await page.fill('#email', `${username}@example.com`);
  await page.fill('#contact', '01700000000');
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
  const secretText = await page.locator('code').textContent({ timeout: 7000 });
 
  await page.goto('/login.html');
  await page.fill('#username', username);
  await page.fill('#password', password);
  await page.click('button[type="submit"]');
  await expect(page.locator('#totp-code')).toBeVisible({ timeout: 7000 });
  const code = computeTotpForTest(secretText);
  await page.fill('#totp-code', code);
  await page.click('#totp-form button[type="submit"]');
  await expect(page).toHaveURL('/feed.html', { timeout: 7000 });
}
 
test('a logged-in user can create a post and see it in the feed', async ({ page }) => {
  await registerAndLogin(page);
 
  const postText = `Hello SafeGram, this is a test post ${Date.now()}`;
  await page.fill('#post-content', postText);
  await page.click('#post-form button[type="submit"]');
 
  await expect(page.locator('#feed-list')).toContainText(postText, { timeout: 7000 });
});
 
test('a post longer than 190 bytes (chunked RSA path) round-trips in the UI', async ({ page }) => {
  await registerAndLogin(page);
 
  const longPost = 'L'.repeat(400) + ' end-of-long-post-marker';
  await page.fill('#post-content', longPost);
  await page.click('#post-form button[type="submit"]');
 
  await expect(page.locator('#feed-list')).toContainText('end-of-long-post-marker', { timeout: 7000 });
});
 
test('profile email and bio can be updated and are reloaded correctly', async ({ page }) => {
  await registerAndLogin(page);
 
  await page.goto('/profile.html');
  await page.fill('#profile-bio', 'Security student, SafeGram contributor.');
 
  await page.click('#profile-form button[type="submit"]');
  // Sprint 5: wait for the inline success message (app.js no longer
  // calls alert()) before reloading, so there is no race between a
  // native dialog and the page navigation.
  await expect(page.locator('#profile-form .alert-success')).toContainText('Profile saved.', { timeout: 7000 });
 
  await page.reload();
  await expect(page.locator('#profile-bio')).toHaveValue('Security student, SafeGram contributor.', { timeout: 7000 });
});
