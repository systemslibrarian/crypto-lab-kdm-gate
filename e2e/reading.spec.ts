import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = ['10.1016/0022-0000(84)90070-9', '10.1109/SFCS.1997.646128', '10.1007/3-540-36492-7_6', '10.6028/NIST.SP.800-38D', '10.1007/978-3-540-85174-5_7', '10.1137/S0097539795291562', '10.1007/BFb0055718', '10.1007/3-540-44448-3_41', '10.1007/3-540-44987-6_7', '10.1007/978-3-642-01001-9_1'];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(10);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );

  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
