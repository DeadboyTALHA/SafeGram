const { test, expect } = require('@playwright/test');
 
test('home page loads and shows the app title', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle('SafeGram');
  await expect(page.locator('h1')).toContainText('Post freely. Read only your friends.');
});
 
test('login and register links are present on the home page', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('nav a[href="/login.html"]')).toBeVisible();
  await expect(page.locator('nav a[href="/register.html"]')).toBeVisible();
});