/* Render and order pending requests using the same parser as event details. */
(function () {
    'use strict';
    const body = document.getElementById('pending-approvals');
    if (!body) return;
    const rows = Array.from(body.querySelectorAll('tr[data-requested-at]'));
    const dated = rows.map((row, index) => {
        const raw = row.dataset.requestedAt;
        const parsed = KubeHealTime.parse(raw);
        row.querySelector('.requested-at').textContent = KubeHealTime.format(raw, true);
        return {row, index, time: parsed ? parsed.getTime() : null};
    });
    dated.sort((a, b) => {
        if (a.time === null) return b.time === null ? a.index - b.index : 1;
        if (b.time === null) return -1;
        return b.time - a.time || a.index - b.index;
    });
    dated.forEach(item => body.appendChild(item.row));
})();
