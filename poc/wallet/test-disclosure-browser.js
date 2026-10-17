const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {chromium} = require('../g3/node_modules/playwright-core');

async function run() {
  const browser = await chromium.launch({headless: true,
    ...(process.env.LOKI_BROWSER_EXECUTABLE ? {executablePath: process.env.LOKI_BROWSER_EXECUTABLE} : {})});
  try {
    const page = await browser.newPage();
    const vault = 'a'.repeat(64);
    await page.route('http://127.0.0.1:18801/**', async route => {
      const url = new URL(route.request().url());
      if (!url.pathname.startsWith('/api/')) {
        const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        return route.fulfill({body: await fs.readFile(path.join(__dirname, file)),
          contentType: file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : file.endsWith('.woff2') ? 'font/woff2' : 'text/html'});
      }
      let result = {};
      if (url.pathname === '/api/status') result = {phase: 'home', profile: {name: 'Alice'},
        vaults: [{name: 'Gold', vault, slot: 1, threshold: 2, members: 3}]};
      else if (url.pathname === '/api/session/pending') result = {requests: []};
      else if (url.pathname === '/api/session/actions') result = {actions: []};
      return route.fulfill({json: result, status: 200});
    });
    await page.goto('http://127.0.0.1:18801/#test-token');
    await page.locator('#home').waitFor({state: 'visible'});
    // Restore is a quiet collapsed disclosure, its body hidden until opened.
    const restore = page.locator('#restore-disclosure');
    const restoreBody = restore.locator('p').first();
    assert.equal(await restoreBody.isVisible(), false, 'restore prose hidden until expanded');
    assert.equal(await restore.locator('summary').isVisible(), true, 'restore summary visible');
    await restore.locator('summary').click();
    assert.equal(await restoreBody.isVisible(), true, 'expanding shows the restore prose');
    // The Create/Join entry choices are not collapsed — they are the way in.
    assert.equal(await page.locator('#choose-create').isVisible(), true, 'Create choice is visible');
    assert.equal(await page.locator('#choose-join').isVisible(), true, 'Join choice is visible');
    // Only the chosen form opens.
    assert.equal(await page.locator('#create').isVisible(), false, 'create form closed until chosen');
    await page.locator('#choose-create').click();
    assert.equal(await page.locator('#create').isVisible(), true, 'choosing Create opens its form');
    assert.equal(await page.locator('#join').isVisible(), false, 'the other form stays closed');
    console.log('PASS: restore stays a quiet disclosure; create/join are side-by-side entry choices');
  } finally { await browser.close(); }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
