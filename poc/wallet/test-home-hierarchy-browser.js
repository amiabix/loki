const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {chromium} = require('../g3/node_modules/playwright-core');

// Home leads with Create/Join; relay + restore are collapsed disclosures below;
// the fake one-option policy selector is gone (API still gets members=3).
async function run() {
  const browser = await chromium.launch({headless: true,
    ...(process.env.LOKI_BROWSER_EXECUTABLE ? {executablePath: process.env.LOKI_BROWSER_EXECUTABLE} : {})});
  try {
    const page = await browser.newPage();
    await page.route('http://127.0.0.1:18801/**', async route => {
      const url = new URL(route.request().url());
      if (!url.pathname.startsWith('/api/')) {
        const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
        return route.fulfill({body: await fs.readFile(path.join(__dirname, file)),
          contentType: file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : file.endsWith('.woff2') ? 'font/woff2' : 'text/html'});
      }
      const result = url.pathname === '/api/status' ? {phase: 'home', profile: {name: 'Alice'}, vaults: []}
        : url.pathname === '/api/session/pending' ? {requests: []}
        : url.pathname === '/api/session/actions' ? {actions: []} : {};
      return route.fulfill({json: result, status: 200});
    });
    await page.goto('http://127.0.0.1:18801/#test-token');
    await page.locator('#home').waitFor({state: 'visible'});

    // Create comes before the relay diagnostics in document order.
    const order = await page.evaluate(() => {
      const create = document.querySelector('#create');
      const relay = document.querySelector('#home-relays');
      return !!(create.compareDocumentPosition(relay) & Node.DOCUMENT_POSITION_FOLLOWING);
    });
    assert.equal(order, true, 'Create must appear before relay diagnostics');

    // The policy choice is a real 3-option selector (2-of-3, 2-of-4, 3-of-4).
    assert.equal(await page.locator('#create select[name="policy"] option').count(), 3, 'three real policy options');

    // Restore is a collapsed disclosure; relays is a secondary section below create.
    assert.equal(await page.locator('#restore-disclosure').evaluate(e => e.tagName.toLowerCase()), 'details', 'restore is a details');
    assert.equal(await page.locator('#restore-disclosure').evaluate(e => e.open), false, 'restore starts collapsed');

    // Create is primary; Join is secondary.
    assert.equal(await page.locator('#create button').evaluate(b => b.classList.contains('secondary')), false);
    assert.equal(await page.locator('#join button').evaluate(b => b.classList.contains('secondary')), true);

    // Empty state copy.
    assert.match(await page.locator('#vault-list').textContent(), /No vaults on this device/);
    console.log('PASS: home leads with create/join; restore collapsed; real multi-policy selector');
  } finally { await browser.close(); }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
