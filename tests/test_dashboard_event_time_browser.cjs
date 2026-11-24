const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
    const browser = await chromium.launch({headless: true, executablePath: process.env.CHROME_PATH || undefined});
    const page = await browser.newPage({timezoneId: 'Asia/Kolkata'});
    const id = 'sec-f3-1795139931854-f3-dry-1';
    let timestamp;
    await page.route('**/api/health-events?*', route => route.fulfill({json: {events: []}}));
    await page.route('**/api/security-events?*', route => route.fulfill({json: {events: [{
        event_id: id, target: {namespace: 'staging', pod: 'f3-dry-1'}, risk_score: 0.95,
        label: 'ransomware', timestamp
    }]}}));
    await page.route('**/api/combined-events?*', route => route.fulfill({json: {events: []}}));
    await page.route('**/api/events/' + id, route => route.fulfill({json: {
        event_id: id, event_type: 'security', target: {namespace: 'staging', pod: 'f3-dry-1'},
        risk_score: 0.95, timestamp, model_score: null, heuristic_score: null, confidence_interval: null
    }}));
    for (const [value, rowExpected, detailExpected] of [
        ['1795139931854', '7:28:51 AM', '20 Nov 2026, 7:28:51 AM IST'],
        [1795139931854, '7:28:51 AM', '20 Nov 2026, 7:28:51 AM IST'],
        ['2026-11-20T01:58:51.854Z', '7:28:51 AM', '20 Nov 2026, 7:28:51 AM IST'],
        [undefined, 'Time unavailable', 'Time unavailable'],
        ['bad timestamp', 'Time unavailable', 'Time unavailable']
    ]) {
        timestamp = value;
        await page.goto('http://127.0.0.1:8500/');
        const row = page.locator('#securityEvents .row').first();
        await row.waitFor();
        assert.equal(await row.locator('.time').textContent(), rowExpected);
        await row.click();
        const detail = page.locator('#summaryTab .timestamp');
        await detail.waitFor();
        assert.equal(await detail.textContent(), detailExpected);
        console.log(JSON.stringify({input: value ?? null, row: rowExpected, detail: detailExpected}));
    }
    await browser.close();
})().catch(error => { console.error(error); process.exitCode = 1; });
