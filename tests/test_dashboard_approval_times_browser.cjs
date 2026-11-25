const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

(async () => {
    const fixture = fs.readFileSync(process.env.APPROVAL_FIXTURE_HTML, 'utf8');
    const assetDir = process.env.APPROVAL_TEST_STATIC;
    const browser = await chromium.launch({headless: true, executablePath: process.env.CHROME_PATH || undefined});
    for (const width of [1440, 390]) {
        const page = await browser.newPage({viewport: {width, height: 900}, timezoneId: 'Asia/Kolkata'});
        await page.route('**/approvals', route => route.fulfill({contentType: 'text/html', body: fixture}));
        if (assetDir) {
            for (const asset of ['admin.css', 'approval-times.js']) {
                await page.route('**/static/' + asset, route => route.fulfill({
                    contentType: asset.endsWith('.css') ? 'text/css' : 'application/javascript',
                    body: fs.readFileSync(path.join(assetDir, asset), 'utf8')
                }));
            }
        }
        await page.goto('http://127.0.0.1:8500/approvals');
        const rows = page.locator('#pending-approvals tr[data-requested-at]');
        await rows.first().locator('.requested-at').filter({hasText: 'IST'}).waitFor();
        const ids = await rows.locator('td:first-child a').allTextContents();
        assert.deepEqual(ids, ['inc-new', 'inc-tie', 'inc-old', 'inc-invalid', 'inc-missing']);
        const times = await rows.locator('.requested-at').allTextContents();
        assert.deepEqual(times, ['25 Nov 2026, 7:30:05 AM IST', '25 Nov 2026, 7:30:05 AM IST',
                                '25 Nov 2026, 7:30:01 AM IST', 'Time unavailable', 'Time unavailable']);
        assert.equal(await rows.nth(0).locator('a').getAttribute('href'), '/incidents/inc-new');
        assert.equal(await rows.nth(1).locator('a').getAttribute('href'), '/incidents/inc-tie');
        await page.reload();
        await page.locator('#pending-approvals tr[data-requested-at] .requested-at').first().filter({hasText: 'IST'}).waitFor();
        assert.deepEqual(await page.locator('#pending-approvals tr[data-requested-at] td:first-child a').allTextContents(), ids);
        const dimensions = await page.evaluate(() => ({width: document.documentElement.scrollWidth,
                                                       viewport: document.documentElement.clientWidth}));
        assert.ok(dimensions.width <= dimensions.viewport + 1, 'page overflows horizontally');
        if (width === 390) {
            assert.equal(await rows.first().evaluate(e => getComputedStyle(e).display), 'block');
            const time = await rows.first().locator('.requested-at').boundingBox();
            assert.ok(time.x >= 0 && time.x + time.width <= 390, 'request time is clipped');
        }
        if (process.env.APPROVAL_SCREENSHOTS) {
            await page.screenshot({path: path.join(process.env.APPROVAL_SCREENSHOTS, `approvals-fixture-${width}.png`), fullPage: true});
        }
        console.log(`PASS ${width}px: newest-first, distinct IDs, local timestamps and invalid-last`);
        await page.close();
    }
    await browser.close();
})().catch(error => { console.error(error); process.exitCode = 1; });
