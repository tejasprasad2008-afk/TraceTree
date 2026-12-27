import { test, expect } from '@playwright/test';

test('sort confidence percentages numerically in both directions', async ({ page }) => {
  const scans = [0.92, 0.05, 1, 0.1].map((confidence, id) => ({
    id: String(id), target: `package-${id}`, confidence,
  }));
  await page.addInitScript(() => localStorage.setItem('tracetree_setup_complete', 'true'));
  await page.route('**/api/scans*', route => route.fulfill({ json: { scans } }));
  await page.goto('/');

  const header = page.getByRole('columnheader', { name: 'Conf%' });
  const values = page.getByRole('cell', { name: /%$/ });
  await expect(values).toHaveText(['92%', '5%', '100%', '10%']);
  await header.click();
  await expect(values).toHaveText(['5%', '10%', '92%', '100%']);
  await header.click();
  await expect(values).toHaveText(['100%', '92%', '10%', '5%']);
});
