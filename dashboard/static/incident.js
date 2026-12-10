import { ApiError, api, bar, datetime, decisionClass, dash, dur, esc, icon, isNum, pct, pretty, riskClass, target, time } from './util.js';

const kv = (k, v, cls = '') => `<div><dt>${esc(k)}</dt><dd class="${cls}">${esc(dash(v))}</dd></div>`;
const yesNo = v => v === true ? 'yes' : v === false ? 'no' : '—';
const section = (title, body) => `<section class="panel pad"><h2>${esc(title)}</h2>${body}</section>`;

function factors(e) {
    const f = Array.isArray(e.top_factors) ? e.top_factors : [];
    if (!f.length) return '';
    const max = Math.max(...f.map(x => Math.abs(x.contribution) || 0), 1e-9);
    return section('Top factors', `<ul class="bars">${f.map(x => `<li>
        <span class="bar-label" title="${esc(x.feature)}">${esc(x.feature)} <span class="muted mono">${isNum(x.value) ? '= ' + +x.value.toFixed(4) : '= —'}</span></span>
        ${bar(Math.abs(x.contribution), max, x.contribution < 0 ? 'neg' : '')}
        <span class="num">${x.contribution >= 0 ? '+' : ''}${(+x.contribution).toFixed(3)}</span></li>`).join('')}</ul>
        <p class="hint">Contribution to the predicted label. Positive pushes toward it.</p>`);
}

function probabilities(e) {
    const p = Object.entries(e.probabilities || {}).sort((a, b) => b[1] - a[1]);
    if (!p.length) return '';
    return section('Class probabilities', `<ul class="bars">${p.map(([l, v]) =>
        `<li><span class="bar-label">${esc(pretty(l))}</span>${bar(v, 1)}<span class="num">${pct(v, 1)}</span></li>`).join('')}</ul>
        <p class="hint">${e.uncertain ? 'Uncertain: more than one label is plausible at the configured confidence.' : 'Certain: one label in the conformal set.'}</p>`);
}

function signal(e) {
    const security = e.kind === 'security';
    const win = e.window_end_ms - e.window_start_ms;
    const head = section(security ? 'Security event' : 'Health assessment', `<dl class="kv">
        ${kv('Label', pretty(e.label))}${kv('Risk', pct(e.risk, 1), `risk-text ${riskClass(e.risk)}`)}
        ${kv('Uncertain', yesNo(e.uncertain))}${kv('Model', e.model_version)}${kv('Time', datetime(e.timestamp_ms))}
        ${security ? kv('Pod', e.pod) + kv('Syscall events', e.n_events) + kv('Window', e.window_start_ms > 0 && isNum(win) ? `${Math.round(win / 1000)} s` : '—')
            : kv('Spec changed', yesNo(e.spec_changed)) + kv('Restore baseline', e.has_baseline ? 'available' : 'none')}</dl>
        ${(e.failure_reasons || []).length ? `<p class="callout"><span>Rollback rule</span> ${esc(e.failure_reasons.join(', '))}</p>` : ''}
        ${(e.changed_fields || []).length ? `<h3>Changed fields</h3><ul class="chips">${e.changed_fields.map(f => `<li class="mono">${esc(f)}</li>`).join('')}</ul>` : ''}`);
    return head + factors(e) + probabilities(e);
}

function trail(a, h, s) {
    const step = (when, title, sub, href) => `<li><span class="when mono">${esc(when)}</span><span>${href ? `<a href="${href}">${esc(title)}</a>` : esc(title)}<span class="sub">${esc(sub)}</span></span></li>`;
    const steps = [];
    if (h) steps.push([h.timestamp_ms, step(time(h.timestamp_ms), 'Spec change assessed', `${pretty(h.label)}, risk ${pct(h.risk)}`, `#/incident/health/${encodeURIComponent(h.event_id)}`)]);
    if (s) {
        if (s.window_start_ms > 0) steps.push([s.window_start_ms, step(time(s.window_start_ms), 'Syscall window opened', `${s.n_events} events`, '')]);
        steps.push([s.window_end_ms || s.timestamp_ms, step(time(s.window_end_ms || s.timestamp_ms), 'Detection', `${pretty(s.label)}, risk ${pct(s.risk)}`, `#/incident/security/${encodeURIComponent(s.event_id)}`)]);
    }
    const lag = s && s.window_end_ms > 0 ? a.timestamp_ms - s.window_end_ms : null;
    steps.push([a.timestamp_ms, step(time(a.timestamp_ms), `Fusion: ${pretty(a.decision).toLowerCase()}`,
        `${pretty(a.outcome)}${isNum(lag) && lag >= 0 ? `, ${dur(lag)} after detection` : ''}`, '')]);
    if (a.containment) steps.push([a.timestamp_ms + 1, step(time(a.timestamp_ms), `Containment ${a.containment}`, 'network freeze command to the node agent', '')]);
    return section('Decision trail', `<ol class="trail">${steps.sort((x, y) => x[0] - y[0]).map(x => x[1]).join('')}</ol>`);
}

// One line for the approval record of a HUMAN action: a 404 means the record is gone (expired) or never existed.
function approvalText(r) {
    const q = r.requested || {}, by = q.actor ? ` by ${q.actor}` : '';
    if (r.state === 'expired') return 'expired';
    if (r.state === 'rejected') return `rejected${by}`;
    const done = { release: 'released', approve: 'approved' }[q.decision];
    if (done && r.state === 'executed') return `${done}${by}`;
    if (done && r.state === 'failed') return `${done}${by} (failed)`;
    if (done) return `${q.decision === 'approve' ? 'approval' : 'release'} requested${by}`;   // pending / executing
    return q.decision ? `${q.decision} requested${by}` : pretty(r.state).toLowerCase();
}
const approvalState = id => api(`/api/approvals/${encodeURIComponent(id)}`).then(approvalText,
    e => e instanceof ApiError && e.status === 404 ? 'expired (no record)' : 'unavailable');

// Plain-language "what happened / what to do", built from this incident's own fields (no generic checklist).
const REASON = {
    ErrImagePull: ['the new image could not be pulled', 'Check the image name and tag exist in the registry and the pull secret is valid.'],
    ImagePullBackOff: ['the new image could not be pulled', 'Check the image name and tag exist in the registry and the pull secret is valid.'],
    InvalidImageName: ['the image name is not valid', 'Fix the image reference in the manifest.'],
    CrashLoopBackOff: ['the new version keeps crashing on start', 'Read the crashed container logs (kubectl logs --previous) before redeploying.'],
    OOMKilled: ['the container ran out of memory', 'Raise the memory limit or fix the memory use, then redeploy.'],
    ReadinessNeverPassed: ['the new pods never became ready', 'Check the readiness probe path and port, and the app start-up logs.'],
    ProgressDeadlineExceeded: ['the rollout did not finish in time', 'Look at the new pods\' events (kubectl describe pod) for what blocks them.'],
    'policy:privileged_added': ['the change made a container privileged', 'Remove privileged: true unless it is approved; it gives full node access.'],
    'policy:root_user_added': ['the change makes a container run as root', 'Set runAsNonRoot / a non-zero runAsUser again.'],
    'policy:capabilities_added': ['the change adds Linux capabilities', 'Drop the added capabilities unless they are needed and approved.'],
    'policy:host_namespace_added': ['the change shares the node\'s network/PID/IPC namespace', 'Remove hostNetwork / hostPID / hostIPC.'],
    'policy:host_path_added': ['the change mounts a path from the node', 'Use a PVC or emptyDir instead of hostPath.'],
    'policy:cpu_cut_10x': ['the CPU limit or request was cut more than 10x', 'Restore a realistic CPU value; a 10x cut usually throttles the app.'],
    'policy:memory_cut_10x': ['the memory limit or request was cut more than 10x', 'Restore a realistic memory value; a 10x cut usually OOM-kills the app.'],
};
const reasonText = r => (REASON[r] || [pretty(r).toLowerCase(), 'Review this change before redeploying.']);

function guidance(a, h, s) {
    const where = `${a.namespace}/${a.workload}`, out = a.outcome || '';
    const reasons = (h && h.failure_reasons) || [];
    const fields = (h && h.changed_fields) || [];
    const happened = [], todo = [];
    if (s && s.label && s.label !== 'benign') {
        happened.push(`Pod ${a.pod || '?'} in ${where} behaved like ${pretty(s.label).toLowerCase()} (risk ${pct(s.risk)}): ${s.n_events ?? '?'} file and network events in one window.`);
    }
    if (h) {
        if (reasons.length) happened.push(`A spec change to ${where} failed: ${reasons.map(r => reasonText(r)[0]).join('; ')}.`);
        else if (fields.length) happened.push(`${where} changed (${fields.slice(0, 4).join(', ')}${fields.length > 4 ? ', …' : ''}); the health model rated it ${pretty(h.label).toLowerCase()} (risk ${pct(h.risk)}).`);
    }
    const acted = {
        pod_killed: `KubeHeal froze the pod's processes, cut its network and deleted it. Its controller starts a clean replacement.`,
        patched: `KubeHeal rolled ${where} back to its last known-good version.`,
        would_kill: 'Kill switch is on observe: KubeHeal only logged that it would kill the pod. Nothing was touched.',
        would_patch: 'Kill switch is on observe: KubeHeal only logged that it would roll back. Nothing was touched.',
        skipped_protected: 'The target is protected (kubeheal.io/protected or a protected namespace), so KubeHeal did not act.',
        skipped_circuit_open: 'Too many actions on this workload recently: the circuit breaker paused automatic actions.',
        escalated_unknown_owner: 'KubeHeal could not identify the pod\'s owner safely, so it escalated instead of acting.',
        escalated_unsafe_baseline: 'The stored good version looked unsafe to restore, so KubeHeal escalated instead of rolling back.',
        pod_already_gone: 'The pod was already gone when KubeHeal acted.',
    }[out] || (out.startsWith('failed:') ? `KubeHeal tried to act but it failed (${out.slice(7)}); the pod stays frozen and quarantined if it was frozen.` : '');
    if (acted) happened.push(acted);
    else if (a.decision === 'HUMAN') happened.push('The evidence was strong but not certain enough to act automatically, so KubeHeal asked for a human decision.');
    else if (a.decision === 'BENIGN' || a.decision === 'OBSERVE') happened.push('Nothing harmful enough to act on: KubeHeal only recorded it.');

    if (out === 'pod_killed' || out === 'would_kill' || (s && a.decision === 'HUMAN')) {
        todo.push('Find how the process got in: check the image digest and recent pushes, the pod\'s service account and any exposed endpoint.');
        todo.push('Restore the affected volume from backup if files were encrypted before the kill.');
    }
    reasons.forEach(r => todo.push(reasonText(r)[1]));
    if (out === 'patched' && !reasons.length) todo.push('Review the change that was rolled back before applying it again.');
    if (a.decision === 'HUMAN') todo.push('Open Approvals to approve or reject the proposed action.');
    if (out === 'skipped_circuit_open') todo.push('Check why this workload keeps triggering actions before the breaker closes.');
    if (out.startsWith('failed:')) todo.push('Check the fusion agent logs and the pod; release it from Approvals once it is safe.');
    if (!happened.length) return '';
    const list = xs => `<ul class="prose">${[...new Set(xs)].map(x => `<li>${esc(x)}</li>`).join('')}</ul>`;
    return section('What happened', list(happened)) + (todo.length ? section('What to do', list(todo)) : '');
}

// What KubeHeal measured: Prometheus window (health) and the syscall window (security), in plain units.
const n = (v, d = 2) => isNum(v) ? (+v).toFixed(d).replace(/\.?0+$/, '') : null;
const share = v => isNum(v) ? `${Math.round(v * 100)}%` : null;
const HEALTH_METRICS = [
    ['Latency p99 (avg / max)', f => isNum(f.latency_p99_mean_s) ? `${n(f.latency_p99_mean_s * 1000, 0)} ms / ${n(f.latency_p99_max_s * 1000, 0)} ms` : null],
    ['Latency trend', f => isNum(f.latency_trend) ? (f.latency_trend > 0.05 ? 'rising' : f.latency_trend < -0.05 ? 'falling' : 'flat') : null],
    ['Error ratio', f => share(f.error_ratio)],
    ['Requests', f => isNum(f.request_rate_log) ? `${n(Math.expm1(f.request_rate_log), 1)} /s` : null],
    ['CPU use of limit (avg / max)', f => isNum(f.cpu_util_mean) ? `${share(f.cpu_util_mean)} / ${share(f.cpu_util_max)}` : null],
    ['CPU throttled', f => share(f.cpu_throttle_mean)],
    ['Memory use of limit (avg / max)', f => isNum(f.mem_util_mean) ? `${share(f.mem_util_mean)} / ${share(f.mem_util_max)}` : null],
    ['Restarts in window', f => n(f.restarts_delta, 0)],
    ['Pods ready', f => share(f.ready_ratio)],
    ['CPU limit vs before', f => isNum(f.cpu_limit_ratio) && f.cpu_limit_ratio !== 1 ? `${n(f.cpu_limit_ratio)}x` : null],
    ['Memory limit vs before', f => isNum(f.mem_limit_ratio) && f.mem_limit_ratio !== 1 ? `${n(f.mem_limit_ratio)}x` : null],
    ['Replicas vs before', f => isNum(f.replicas_ratio) && f.replicas_ratio !== 1 ? `${n(f.replicas_ratio)}x` : null],
];
const SECURITY_METRICS = [
    ['Events in window', f => n(f.n_events, 0)],
    ['Event rate', f => isNum(f.events_per_s) ? `${n(f.events_per_s, 1)} /s` : null],
    ['Files written', f => isNum(f.files_written_per_s) ? `${n(f.files_written_per_s, 1)} /s` : null],
    ['Files read then overwritten', f => share(f.frac_write_from_read)],
    ['Files transformed (read, then rewritten or renamed)', f => n(f.n_files_transformed, 0)],
    ['Renames adding an extension (.locked …)', f => share(f.frac_rename_suffix_added)],
    ['Suspicious extensions', f => share(f.suspicious_ext_ratio)],
    ['Ransom note written', f => f.ransom_note > 0 ? 'yes' : isNum(f.ransom_note) ? 'no' : null],
    ['Written data entropy (avg / max of 8 bits)', f => isNum(f.entropy_mean) ? `${n(f.entropy_mean)} / ${n(f.entropy_max)}` : null],
    ['Writes that look encrypted', f => share(f.entropy_high_frac)],
    ['Write volume', f => isNum(f.write_bytes_per_s) ? `${n(f.write_bytes_per_s / 1048576, 2)} MiB/s` : null],
    ['Network out', f => isNum(f.net_out_bytes_per_s) ? `${n(f.net_out_bytes_per_s / 1024, 1)} KiB/s` : null],
    ['Distinct files / folders', f => isNum(f.unique_paths) ? `${n(f.unique_paths, 0)} / ${n(f.unique_dirs, 0)}` : null],
];
function measured(e, security) {
    const f = e && e.features;
    if (!f || typeof f !== 'object') return '';
    const rows = (security ? SECURITY_METRICS : HEALTH_METRICS).map(([k, g]) => [k, g(f)]).filter(([, v]) => v != null);
    if (!rows.length) return section(security ? 'What the sensor measured' : 'What Prometheus measured',
        '<p class="prose">No metrics were available for this window (Prometheus down or the app exports none), so the verdict relied on the spec change only.</p>');
    return section(security ? 'What the sensor measured' : 'What Prometheus measured',
        `<dl class="kv">${rows.map(([k, v]) => kv(k, v)).join('')}</dl>
        <p class="hint">${security ? 'One window of file and network syscalls from this pod (eBPF sensor).' : 'Prometheus window right after the change, the same numbers the health model scored.'}</p>`);
}

function action(a, h, s, approval) {
    const body = section('Decision', `<dl class="kv">
        ${kv('Decision', pretty(a.decision).toLowerCase())}${kv('Mode', a.mode === 'observe' ? 'observe (dry-run)' : a.mode)}
        ${kv('Outcome', pretty(a.outcome))}${kv('Score', pct(a.score, 1))}${kv('Compound score', pct(a.compound_score, 1))}
        ${kv('Containment', a.containment || 'not attempted')}${kv('Pod', a.pod)}${kv('Time', datetime(a.timestamp_ms))}
        ${approval ? kv('Approval', approval) : ''}${a.approved_by ? kv('Approved by', a.approved_by) : ''}</dl>
        <h3>Rationale</h3><p class="prose">${esc(dash(a.rationale))}</p>
        ${a.summary ? `<h3>Summary</h3><p class="prose">${esc(a.summary)}</p>` : ''}`);
    return `<div class="stack">${guidance(a, h, s)}${body}${s ? measured(s, true) + signal(s) : ''}${h ? measured(h, false) + signal(h) : ''}</div><aside class="stack">${trail(a, h, s)}</aside>`;
}

export function mount(root, { kind, id }) {
    let dead = false;
    root.innerHTML = `<a class="back" href="#/overview">${icon('back')}Overview</a><p class="sub" role="status">Loading</p>`;
    (async () => {
        let ev, h = null, s = null, approval = null;
        try {
            ev = await api(`/api/events/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`);
            if (kind === 'action') {
                const get = (k, i) => i ? api(`/api/events/${k}/${encodeURIComponent(i)}`).catch(() => null) : null;
                [h, s, approval] = await Promise.all([get('health', ev.health_event_id), get('security', ev.security_event_id),
                    ev.decision === 'HUMAN' ? approvalState(ev.event_id) : null]);
            }
        } catch (e) {
            if (!dead) root.querySelector('.sub').textContent = e instanceof ApiError && e.status === 404 ? 'Event not found. It may have expired.' : `Could not load this event (${e.message})`;
            return;
        }
        if (dead) return;
        const dc = kind === 'action' ? decisionClass(ev.decision) : '';
        root.innerHTML = `<a class="back" href="#/overview">${icon('back')}Overview</a>
            <header class="page-head"><div><h1>${esc(target(ev))}</h1>
                <p class="sub mono">${esc(kind)} ${esc(ev.event_id)}${ev.pod ? ' · ' + esc(ev.pod) : ''}</p></div>
                ${kind === 'action' ? `<p class="verdict ${dc}"><span>${esc(pretty(ev.decision).toLowerCase())}</span> ${esc(pretty(ev.outcome))}${ev.mode === 'observe' ? ' <span class="tag">dry-run</span>' : ''}</p>` : ''}</header>
            <div class="cols detail">${kind === 'action' ? action(ev, h, s, approval) : `<div class="stack">${measured(ev, kind === 'security')}${signal(ev)}</div>`}</div>`;
        root.querySelector('h1')?.focus?.();
    })();
    return () => { dead = true; };
}
