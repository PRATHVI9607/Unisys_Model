const test = require('node:test');
const assert = require('node:assert/strict');
process.env.TZ = 'Asia/Kolkata';
const times = require('../dashboard/static/event-time.js');

test('milliseconds and ISO timestamps render in the browser local timezone', () => {
    for (const value of ['1795139931854', 1795139931854, '2026-11-20T01:58:51.854Z']) {
        assert.equal(times.format(value, true), '20 Nov 2026, 7:28:51 AM IST');
        assert.equal(times.format(value, false), '7:28:51 AM');
    }
    assert.equal(times.parse(0).getTime(), 0);
});

test('missing or malformed values never display an invalid date', () => {
    for (const value of [undefined, null, '', ' ', 'not-a-date', '2026-02-31T12:00:00Z', NaN, Infinity, {}, true, '999999999999999999999']) {
        assert.equal(times.format(value, true), 'Time unavailable');
        assert.equal(times.format(value, false), 'Time unavailable');
    }
});
