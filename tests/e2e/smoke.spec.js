// tests/e2e/smoke.spec.js
const { test, expect } = require('@playwright/test');

test('home page loads and shows the app title', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle('SecureCryptoApp');
  await expect(page.locator('h1')).toContainText('Encrypted by design');
});

test('login and register links are present on the home page', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('a[href="/login.html"]')).toBeVisible();
  await expect(page.locator('a[href="/register.html"]')).toBeVisible();
});