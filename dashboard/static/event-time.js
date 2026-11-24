/* Shared browser-local event time parsing for overview and detail views. */
(function (root) {
    'use strict';
    function parse(value) {
        let raw;
        if (typeof value === 'number') {
            if (!Number.isFinite(value)) return null;
            raw = value;
        } else if (typeof value === 'string') {
            const text = value.trim();
            if (!text) return null;
            if (/^\d+$/.test(text)) {
                raw = Number(text);
            } else {
                const match = /^(\d{4})-(\d{2})-(\d{2})(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$/.exec(text);
                if (!match) return null;
                const day = new Date(0);
                day.setUTCFullYear(Number(match[1]), Number(match[2]) - 1, Number(match[3]));
                if (day.getUTCFullYear() !== Number(match[1]) || day.getUTCMonth() !== Number(match[2]) - 1 || day.getUTCDate() !== Number(match[3])) return null;
                raw = text;
            }
        } else {
            return null;
        }
        const date = new Date(raw);
        return Number.isNaN(date.getTime()) ? null : date;
    }
    function format(value, detailed) {
        const date = parse(value);
        if (!date) return 'Time unavailable';
        const options = {hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true};
        if (detailed) Object.assign(options, {day: 'numeric', month: 'short', year: 'numeric', timeZoneName: 'short'});
        return new Intl.DateTimeFormat('en-IN', options).format(date).replace(/\b(am|pm)\b/gi, part => part.toUpperCase());
    }
    root.KubeHealTime = {parse, format};
    if (typeof module !== 'undefined' && module.exports) module.exports = root.KubeHealTime;
})(globalThis);
