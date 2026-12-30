'use strict';

const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,80}$/;

const EVENT_LABELS = {
    PORT_SCAN: 'Port Scan Alert',
    SERVICE_PROBE: 'Service Probe Alert',
    SSH_FAILED_LOGIN: 'SSH Failed Login',
    SSH_SUCCESS_LOGIN: 'SSH Successful Login',
    SUDO_EXECUTION: 'Sudo Activity',
    USER_SWITCH: 'User-Switch Activity',
    NEW_CONNECTION: 'SSH Session Opened',
    SSH_SESSION_CLOSED: 'SSH Session Closed',
    REPEATED_MESSAGE_SUMMARY: 'Repeated Log Message Summary',
};

const state = {
    lastTriggerElement: null,
    activeIncidentId: null,
    polling: {
        status: false,
        events: false,
        incidents: false,
    },
};

function safeSeverity(sev) {
    return ALLOWED_SEVERITIES.has(sev) ? sev : 'LOW';
}

function humanEventType(eventType) {
    return EVENT_LABELS[eventType] || String(eventType || 'Unknown Event');
}

function formatDuration(seconds) {
    const val = Number(seconds ?? 0);
    if (!Number.isFinite(val)) return 'Unknown';
    if (val === 1) return '1s';
    if (Number.isInteger(val)) return `${val}s`;
    return `${val.toFixed(1)}s`;
}

function formatTimeOnly(iso) {
    if (!iso || typeof iso !== 'string') return 'Unknown';
    const parts = iso.split('T');
    if (parts.length === 2) return parts[1].replace(/\.\d+/, '');
    return iso;
}

function markerClass(eventType) {
    if (eventType === 'PORT_SCAN' || eventType === 'SERVICE_PROBE') return 'marker-recon';
    if (eventType === 'SSH_FAILED_LOGIN') return 'marker-fail';
    if (eventType === 'SSH_SUCCESS_LOGIN') return 'marker-success';
    if (eventType === 'SUDO_EXECUTION' || eventType === 'USER_SWITCH') return 'marker-priv';
    return '';
}

function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
}

function clearAndAppend(container, nodes) {
    container.textContent = '';
    for (const node of nodes) {
        container.appendChild(node);
    }
}

function createSeverityBadge(sev) {
    const level = safeSeverity(sev);
    return el('span', `badge badge-${level}`, level);
}

function createStatusPill(status) {
    const normalized = status === 'closed' ? 'closed' : 'open';
    return el('span', `status-pill status-${normalized}`, normalized);
}

function setStat(id, value) {
    const node = document.getElementById(id);
    if (node) node.textContent = value !== undefined && value !== null ? String(value) : '—';
}

/* --- Polling --- */

async function updateStatus() {
    if (state.polling.status) return;
    state.polling.status = true;
    const modeBadge = document.getElementById('mode-badge');
    const conn = document.getElementById('connection-status');
    const banner = document.getElementById('demo-banner');
    try {
        const res = await fetch('/api/status');
        if (!res.ok) {
            conn.textContent = `Status error (HTTP ${res.status})`;
            return;
        }
        const data = await res.json();
        setStat('stat-events', data.total_events);
        setStat('stat-incidents', data.total_incidents);
        setStat('stat-critical', data.critical_incidents ?? 0);
        setStat('stat-high', data.high_incidents ?? 0);
        setStat('stat-open', data.open_incidents ?? 0);

        if (data.mode === 'demo') {
            modeBadge.textContent = 'Offline Demonstration';
            modeBadge.className = 'mode-badge mode-demo';
            banner.textContent = data.demo_label || 'Synthetic offline replay';
            banner.classList.remove('hidden');
        } else {
            modeBadge.textContent = 'Live Monitoring';
            modeBadge.className = 'mode-badge mode-live';
            banner.classList.add('hidden');
        }
        conn.textContent = `Updated ${new Date().toLocaleTimeString()}`;
    } catch {
        modeBadge.textContent = 'Disconnected';
        modeBadge.className = 'mode-badge';
        conn.textContent = 'Unable to reach backend';
    } finally {
        state.polling.status = false;
    }
}

async function fetchEvents() {
    if (state.polling.events) return;
    state.polling.events = true;
    const feed = document.getElementById('event-feed');
    const meta = document.getElementById('event-feed-meta');
    const prevScroll = feed.scrollTop;
    try {
        const res = await fetch('/api/events?limit=100');
        if (!res.ok) {
            meta.textContent = `Error (${res.status})`;
            clearAndAppend(feed, [el('div', 'error-state', 'Unable to load normalized events.')]);
            return;
        }
        const events = await res.json();
        if (!Array.isArray(events) || events.length === 0) {
            meta.textContent = '0 shown';
            clearAndAppend(feed, [el('div', 'empty-state', 'No normalized events available.')]);
            return;
        }

        meta.textContent = `Latest ${events.length}`;
        const rows = events.map((ev) => {
            const sev = safeSeverity(ev.severity);
            const row = el('div', `event-row sev-${sev}`);

            const top = el('div', 'event-row-top');
            top.appendChild(el('span', 'event-type', humanEventType(ev.event_type)));
            top.appendChild(el('span', 'event-ts', ev.timestamp || 'Unknown time'));
            row.appendChild(top);

            const details = el('div', 'event-row-meta');
            details.appendChild(el('span', 'event-sev-tag', sev));
            if (ev.source_ip) {
                details.appendChild(el('span', '', `src: ${ev.source_ip}`));
            }
            if (ev.user) {
                details.appendChild(el('span', '', `user: ${ev.user}`));
            }
            const target = ev.dest_ip || ev.host;
            if (target) {
                details.appendChild(el('span', '', `target: ${target}`));
            }
            row.appendChild(details);
            return row;
        });

        clearAndAppend(feed, rows);
        feed.scrollTop = prevScroll;
    } catch {
        meta.textContent = 'Unavailable';
        clearAndAppend(feed, [el('div', 'error-state', 'Connection failed while loading events.')]);
    } finally {
        state.polling.events = false;
    }
}

async function fetchIncidents() {
    if (state.polling.incidents) return;
    state.polling.incidents = true;
    const list = document.getElementById('incident-list');
    const meta = document.getElementById('incident-list-meta');
    const prevScroll = list.scrollTop;
    const focusedId = document.activeElement?.dataset?.incidentId || null;
    try {
        const res = await fetch('/api/incidents?limit=100');
        if (!res.ok) {
            meta.textContent = `Error (${res.status})`;
            clearAndAppend(list, [el('div', 'error-state', 'Unable to load reconstructed incidents.')]);
            return;
        }
        const incidents = await res.json();
        if (!Array.isArray(incidents) || incidents.length === 0) {
            meta.textContent = '0 visible';
            clearAndAppend(list, [el('div', 'empty-state', 'No reconstructed incidents detected.')]);
            return;
        }

        meta.textContent = `${incidents.length} shown`;
        const cards = incidents.map((inc) => {
            const sev = safeSeverity(inc.severity);
            const card = el('button', `incident-card sev-${sev}`);
            card.type = 'button';
            if (typeof inc.id === 'string' && INCIDENT_ID_PATTERN.test(inc.id)) {
                card.dataset.incidentId = inc.id;
                card.addEventListener('click', () => openInvestigation(inc.id, card));
            }

            const top = el('div', 'incident-card-top');
            top.appendChild(el('span', 'incident-title', inc.name || inc.chain_id || 'Incident'));
            const badges = el('div', 'badge-group');
            badges.appendChild(createStatusPill(inc.status));
            badges.appendChild(createSeverityBadge(sev));
            top.appendChild(badges);
            card.appendChild(top);

            const metaRow = el('div', 'incident-meta');
            metaRow.appendChild(el('span', '', inc.source_ip || inc.user || 'Unknown source'));
            if (inc.target_host) metaRow.appendChild(el('span', '', `→ ${inc.target_host}`));
            if (inc.start_time) metaRow.appendChild(el('span', '', formatTimeOnly(inc.start_time)));
            metaRow.appendChild(el('span', '', formatDuration(inc.duration_seconds)));
            metaRow.appendChild(el('span', '', `${inc.event_count ?? 0} ev`));
            card.appendChild(metaRow);

            const preview = inc.summary || inc.narrative || 'No narrative available.';
            card.appendChild(el('div', 'incident-summary', preview));
            return card;
        });

        clearAndAppend(list, cards);
        list.scrollTop = prevScroll;
        if (focusedId && !state.activeIncidentId) {
            const restore = list.querySelector(`[data-incident-id="${focusedId}"]`);
            if (restore) restore.focus();
        }
    } catch {
        meta.textContent = 'Unavailable';
        clearAndAppend(list, [el('div', 'error-state', 'Connection failed while loading incidents.')]);
    } finally {
        state.polling.incidents = false;
    }
}

/* --- Investigation Modal --- */

function buildOverviewCell(label, value) {
    const cell = el('div', 'overview-cell');
    cell.appendChild(el('div', 'overview-label', label));
    cell.appendChild(el('div', 'overview-value', value || 'Unavailable'));
    return cell;
}

function groupConsecutiveFailures(timeline) {
    const groups = [];
    for (const ev of timeline) {
        const last = groups[groups.length - 1];
        if (
            ev.event_type === 'SSH_FAILED_LOGIN' &&
            last &&
            last.isGroup &&
            last.event_type === 'SSH_FAILED_LOGIN'
        ) {
            last.events.push(ev);
        } else if (ev.event_type === 'SSH_FAILED_LOGIN') {
            groups.push({ isGroup: true, event_type: ev.event_type, events: [ev] });
        } else {
            groups.push({ isGroup: false, event_type: ev.event_type, events: [ev] });
        }
    }
    return groups;
}

function buildTimelineSection(timeline) {
    const section = el('section', 'inv-section');
    const hdr = el('div', 'inv-section-header');
    hdr.appendChild(el('h3', 'inv-section-title', 'Chronological Timeline'));
    section.appendChild(hdr);

    if (!Array.isArray(timeline) || timeline.length === 0) {
        section.appendChild(el('div', 'empty-state', 'No timeline events recorded.'));
        return section;
    }

    const list = el('div', 'timeline');
    const grouped = groupConsecutiveFailures(timeline);

    for (const entry of grouped) {
        const item = el('div', 'timeline-item');
        item.appendChild(el('div', `timeline-marker ${markerClass(entry.event_type)}`));

        if (entry.isGroup && entry.events.length > 1) {
            const first = entry.events[0];
            const last = entry.events[entry.events.length - 1];
            const range = first.timestamp === last.timestamp
                ? `${formatTimeOnly(first.timestamp)} (same timestamp)`
                : `${formatTimeOnly(first.timestamp)} – ${formatTimeOnly(last.timestamp)}`;
            item.appendChild(el('div', 'timeline-ts', range));
            item.appendChild(
                el('div', 'timeline-label', `${entry.events.length} failed SSH authentication attempts`)
            );
            const users = [...new Set(entry.events.map((e) => e.user).filter(Boolean))];
            const sources = [...new Set(entry.events.map((e) => e.source_ip).filter(Boolean))];
            const metaBits = [];
            if (sources.length) metaBits.push(`from ${sources.join(', ')}`);
            if (users.length) metaBits.push(`account: ${users.join(', ')}`);
            if (metaBits.length) item.appendChild(el('div', 'timeline-meta', metaBits.join(' · ')));

            const details = el('details', 'timeline-group-details');
            details.appendChild(
                el('summary', 'timeline-group-summary', `Inspect all ${entry.events.length} individual attempts`)
            );
            const ul = el('ul', 'timeline-sublist');
            for (const sub of entry.events) {
                ul.appendChild(
                    el(
                        'li',
                        'timeline-subitem',
                        `${sub.timestamp} · ${sub.source_ip || 'unknown'} · user: ${sub.user || 'unknown'} · ${sub.event_id || ''}`
                    )
                );
            }
            details.appendChild(ul);
            item.appendChild(details);
        } else {
            const ev = entry.events[0];
            item.appendChild(el('div', 'timeline-ts', ev.timestamp || 'Unknown timestamp'));
            item.appendChild(el('div', 'timeline-label', humanEventType(ev.event_type)));
            const metaBits = [];
            if (ev.source_ip) {
                const origin = ev.source_ip_origin ? ` (${ev.source_ip_origin})` : '';
                metaBits.push(`from ${ev.source_ip}${origin}`);
            } else if (ev.source_ip_origin === 'unknown') {
                metaBits.push('source: unknown');
            }
            if (ev.user) metaBits.push(`user: ${ev.user}`);
            if (ev.target_user) metaBits.push(`target: ${ev.target_user}`);
            if (ev.auth_method) metaBits.push(`method: ${ev.auth_method}`);
            if (metaBits.length) item.appendChild(el('div', 'timeline-meta', metaBits.join(' · ')));
        }

        list.appendChild(item);
    }

    section.appendChild(list);
    return section;
}

function buildConditionsSection(inc) {
    const section = el('section', 'inv-section');
    const hdr = el('div', 'inv-section-header');
    hdr.appendChild(el('h3', 'inv-section-title', 'Why This Incident Was Detected'));
    section.appendChild(hdr);

    const exp = inc.explanation || {};
    const conditions = Array.isArray(exp.matched_conditions) ? exp.matched_conditions : [];
    const list = el('div', 'condition-list');

    for (const cond of conditions) {
        const row = el('div', 'condition-row');
        const main = el('div', 'condition-main');
        main.appendChild(el('span', 'condition-tag', cond.satisfied ? 'Matched' : 'Not Matched'));
        const label = cond.operator === 'any_of'
            ? `${humanEventType(cond.event_type)} (OR alternative satisfied)`
            : humanEventType(cond.event_type);
        main.appendChild(el('span', 'condition-text', label));
        row.appendChild(main);
        row.appendChild(
            el('span', 'condition-counts', `Required: ${cond.required_count} · Observed: ${cond.observed_count}`)
        );
        list.appendChild(row);
    }

    if (inc.window_seconds) {
        const row = el('div', 'condition-row');
        const main = el('div', 'condition-main');
        main.appendChild(el('span', 'condition-tag', 'Matched'));
        main.appendChild(el('span', 'condition-text', 'Correlation time window'));
        row.appendChild(main);
        row.appendChild(
            el('span', 'condition-counts', `Allowed: ${inc.window_seconds}s · Observed: ${formatDuration(inc.duration_seconds)}`)
        );
        list.appendChild(row);
    }

    section.appendChild(list);
    if (inc.rationale || exp.rationale) {
        section.appendChild(el('p', 'rationale-text', inc.rationale || exp.rationale));
    }
    return section;
}

function buildNarrativeSection(inc) {
    const section = el('section', 'inv-section');
    const hdr = el('div', 'inv-section-header');
    hdr.appendChild(el('h3', 'inv-section-title', 'Investigation Narrative'));
    const label = inc.narrative_source === 'deterministic'
        ? 'Evidence-based summary'
        : (inc.narrative_source || 'Summary');
    hdr.appendChild(el('span', 'provenance-badge', label));
    section.appendChild(hdr);
    section.appendChild(el('p', 'narrative-text', inc.narrative || 'No narrative available.'));
    return section;
}

function buildEvidenceSection(events) {
    const section = el('section', 'inv-section');
    const details = el('details', 'evidence-details');
    const count = Array.isArray(events) ? events.length : 0;
    details.appendChild(
        el('summary', 'evidence-summary', `Supporting Evidence (${count} normalized ${count === 1 ? 'record' : 'records'})`)
    );

    const list = el('div', 'evidence-list');
    for (const ev of (events || [])) {
        const card = el('div', 'evidence-card');
        const grid = el('div', 'evidence-grid');
        grid.appendChild(el('span', '', `type: ${ev.event_type || 'Unknown'}`));
        grid.appendChild(el('span', '', `id: ${ev.event_id || 'Unavailable'}`));
        grid.appendChild(el('span', '', `time: ${ev.timestamp || 'Unknown'}`));
        grid.appendChild(el('span', '', `src: ${ev.source_ip || 'Unknown'}`));
        grid.appendChild(el('span', '', `origin: ${ev.source_ip_origin || 'unknown'}`));
        grid.appendChild(el('span', '', `dest/host: ${ev.dest_ip || ev.host || 'Unknown'}`));
        grid.appendChild(el('span', '', `user: ${ev.user || 'N/A'}`));
        if (ev.target_user) grid.appendChild(el('span', '', `target_user: ${ev.target_user}`));
        if (ev.auth_method) grid.appendChild(el('span', '', `method: ${ev.auth_method}`));
        if (ev.pid !== null && ev.pid !== undefined) grid.appendChild(el('span', '', `pid: ${ev.pid}`));
        card.appendChild(grid);
        if (ev.log_excerpt) {
            card.appendChild(el('div', 'evidence-excerpt', ev.log_excerpt));
        }
        list.appendChild(card);
    }
    details.appendChild(list);
    section.appendChild(details);
    return section;
}

function buildLimitationsSection(limitations) {
    if (!Array.isArray(limitations) || limitations.length === 0) return null;
    const section = el('section', 'inv-section inv-limitations');
    const hdr = el('div', 'inv-section-header');
    hdr.appendChild(el('h3', 'inv-section-title', 'Evidence Limitations'));
    section.appendChild(hdr);
    const ul = el('ul', 'limitations-list');
    for (const text of limitations) {
        ul.appendChild(el('li', '', text));
    }
    section.appendChild(ul);
    return section;
}

function renderInvestigation(inc) {
    const exp = inc.explanation || {};
    const nodes = [];

    // Section A: Incident Overview
    const overview = el('section', 'inv-section');
    const heading = el('div', 'inv-heading');
    const title = el('h2', 'modal-title', inc.name || inc.chain_id || 'Incident');
    title.id = 'modal-title';
    heading.appendChild(title);
    const badges = el('div', 'badge-group');
    badges.appendChild(createStatusPill(inc.status));
    badges.appendChild(createSeverityBadge(inc.severity));
    heading.appendChild(badges);
    overview.appendChild(heading);

    const grid = el('div', 'overview-grid');
    grid.appendChild(buildOverviewCell('Incident ID', inc.id));
    grid.appendChild(buildOverviewCell('Rule ID', inc.chain_id));
    grid.appendChild(buildOverviewCell('Source Address', inc.source_ip || 'Unknown'));
    grid.appendChild(buildOverviewCell('Target Host', inc.target_host || 'Unknown'));
    grid.appendChild(buildOverviewCell('Authenticated Account', inc.user || 'Unknown'));
    const targetAccounts = (exp.target_accounts || []).join(', ');
    if (targetAccounts) grid.appendChild(buildOverviewCell('Target Account', targetAccounts));
    grid.appendChild(buildOverviewCell('Start Time', inc.start_time || 'Unknown'));
    grid.appendChild(buildOverviewCell('End Time', inc.end_time || 'Unknown'));
    grid.appendChild(buildOverviewCell('Duration', formatDuration(inc.duration_seconds)));
    grid.appendChild(buildOverviewCell('Supporting Events', String((inc.events || []).length)));
    overview.appendChild(grid);
    nodes.push(overview);

    // Section B: Timeline
    nodes.push(buildTimelineSection(exp.timeline || inc.events));

    // Section C: Why Detected
    nodes.push(buildConditionsSection(inc));

    // Section D: Narrative
    nodes.push(buildNarrativeSection(inc));

    // Section E: Supporting Evidence
    nodes.push(buildEvidenceSection(inc.events));

    // Section F: Limitations
    const lims = buildLimitationsSection(inc.limitations || exp.limitations);
    if (lims) nodes.push(lims);

    clearAndAppend(document.getElementById('modal-content'), nodes);
}

async function openInvestigation(incidentId, triggerEl) {
    if (typeof incidentId !== 'string' || !INCIDENT_ID_PATTERN.test(incidentId)) return;
    state.lastTriggerElement = triggerEl || document.activeElement;
    state.activeIncidentId = incidentId;

    const modal = document.getElementById('modal');
    const content = document.getElementById('modal-content');
    const dialog = document.getElementById('modal-dialog');

    clearAndAppend(content, [el('div', 'empty-state', 'Loading investigation evidence...')]);
    modal.classList.remove('hidden');
    document.body.classList.add('modal-open');
    dialog.focus();

    try {
        const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}`);
        if (!res.ok) {
            clearAndAppend(content, [
                el('div', 'error-state', `Unable to load incident details (HTTP ${res.status}).`),
            ]);
            return;
        }
        const inc = await res.json();
        if (state.activeIncidentId === incidentId) {
            renderInvestigation(inc);
        }
    } catch {
        clearAndAppend(content, [
            el('div', 'error-state', 'Connection failed while loading incident details.'),
        ]);
    }
}

function closeInvestigation() {
    const modal = document.getElementById('modal');
    modal.classList.add('hidden');
    document.body.classList.remove('modal-open');
    state.activeIncidentId = null;
    if (state.lastTriggerElement && typeof state.lastTriggerElement.focus === 'function') {
        state.lastTriggerElement.focus();
    }
    state.lastTriggerElement = null;
}

document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('modal-close-btn')?.addEventListener('click', closeInvestigation);
    document.getElementById('modal-close-top')?.addEventListener('click', closeInvestigation);
    document.getElementById('modal')?.addEventListener('click', (event) => {
        if (event.target.id === 'modal') closeInvestigation();
    });
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && state.activeIncidentId) closeInvestigation();
    });

    updateStatus();
    fetchEvents();
    fetchIncidents();

    setInterval(updateStatus, 5000);
    setInterval(fetchEvents, 5000);
    setInterval(fetchIncidents, 5000);
});
