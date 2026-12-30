'use strict';

const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,80}$/;

const EVENT_INFO = {
    PORT_SCAN: { label: 'Port Scan Alert', category: 'Recon', cls: 'cat-recon' },
    SERVICE_PROBE: { label: 'Service Probe Alert', category: 'Recon', cls: 'cat-recon' },
    SSH_FAILED_LOGIN: { label: 'SSH Failed Login', category: 'Failure', cls: 'cat-failure' },
    SSH_SUCCESS_LOGIN: { label: 'SSH Login Succeeded', category: 'Auth', cls: 'cat-success' },
    SUDO_EXECUTION: { label: 'Sudo Activity', category: 'Privileged', cls: 'cat-privileged' },
    USER_SWITCH: { label: 'User Switch', category: 'Switch', cls: 'cat-switch' },
    NEW_CONNECTION: { label: 'SSH Session Opened', category: 'Session', cls: 'cat-neutral' },
    SSH_SESSION_CLOSED: { label: 'SSH Session Closed', category: 'Session', cls: 'cat-neutral' },
    REPEATED_MESSAGE_SUMMARY: { label: 'Repeated Log Summary', category: 'Summary', cls: 'cat-neutral' },
};

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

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

function eventMeta(eventType) {
    return EVENT_INFO[eventType] || {
        label: String(eventType || 'Unknown Event'),
        category: 'Event',
        cls: 'cat-neutral',
    };
}

function parseIsoParts(iso) {
    if (!iso || typeof iso !== 'string') return null;
    const match = iso.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d+))?/);
    if (!match) return null;
    const [, year, monthIdx, day, time] = match;
    const monthName = MONTHS[Number(monthIdx) - 1] || monthIdx;
    return {
        dateKey: `${year}-${monthIdx}-${day}`,
        dateLabel: `${day} ${monthName} ${year}`,
        time,
    };
}

function formatReadableTimestamp(iso) {
    const parts = parseIsoParts(iso);
    if (!parts) return iso || 'Unknown';
    return `${parts.dateLabel} · ${parts.time}`;
}

function formatTimeOnly(iso) {
    const parts = parseIsoParts(iso);
    return parts ? parts.time : (iso || 'Unknown');
}

function formatDuration(seconds) {
    const val = Number(seconds ?? 0);
    if (!Number.isFinite(val)) return 'Unknown';
    if (val === 1) return '1s';
    if (Number.isInteger(val)) return `${val}s`;
    return `${val.toFixed(1)}s`;
}

function computeGapSeconds(prevIso, nextIso) {
    const p1 = parseIsoParts(prevIso);
    const p2 = parseIsoParts(nextIso);
    if (!p1 || !p2) return null;
    // Compare using raw ISO values without converting naive timestamps to UTC/local.
    const t1 = Date.parse(`${p1.dateKey}T${p1.time}Z`);
    const t2 = Date.parse(`${p2.dateKey}T${p2.time}Z`);
    if (Number.isNaN(t1) || Number.isNaN(t2) || t2 < t1) return null;
    return Math.round((t2 - t1) / 1000);
}

function pluralize(count, singular, plural) {
    return `${count} ${count === 1 ? singular : (plural || `${singular}s`)}`;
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
        if (node) container.appendChild(node);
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
    const badge = document.getElementById('mode-badge');
    const conn = document.getElementById('connection-status');
    try {
        const res = await fetch('/api/status');
        if (!res.ok) {
            conn.textContent = `Status error (${res.status})`;
            return;
        }
        const data = await res.json();
        setStat('stat-events', data.total_events);
        setStat('stat-incidents', data.total_incidents);
        setStat('stat-critical', data.critical_incidents ?? 0);
        setStat('stat-high', data.high_incidents ?? 0);
        setStat('stat-open', data.open_incidents ?? 0);

        if (data.mode === 'demo') {
            badge.textContent = 'Offline Demo';
            badge.className = 'mode-badge mode-demo';
            conn.textContent = 'Synthetic dataset';
        } else if (data.status === 'degraded') {
            badge.textContent = 'Live Degraded';
            badge.className = 'mode-badge mode-degraded';
            conn.textContent = `Checked ${new Date().toLocaleTimeString()}`;
        } else {
            badge.textContent = 'Live Monitoring';
            badge.className = 'mode-badge mode-live';
            conn.textContent = `Updated ${new Date().toLocaleTimeString()}`;
        }
    } catch {
        badge.textContent = 'Disconnected';
        badge.className = 'mode-badge';
        conn.textContent = 'Backend unreachable';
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
            meta.textContent = '0 events';
            clearAndAppend(feed, [el('div', 'empty-state', 'No normalized events available.')]);
            return;
        }

        meta.textContent = `Latest ${events.length}`;
        const nodes = [];
        let lastDate = null;

        for (const ev of events) {
            const parts = parseIsoParts(ev.timestamp);
            if (parts && parts.dateKey !== lastDate) {
                lastDate = parts.dateKey;
                nodes.push(el('div', 'event-date-divider', parts.dateLabel));
            }

            const info = eventMeta(ev.event_type);
            const row = el('div', 'event-row');
            row.appendChild(el('span', `event-dot ${info.cls}`));
            row.appendChild(el('span', 'event-time', formatTimeOnly(ev.timestamp)));

            const main = el('div', 'event-main');
            const titleLine = el('div', 'event-title-line');
            titleLine.appendChild(el('span', 'event-type', info.label));
            titleLine.appendChild(el('span', 'event-cat-label', info.category));
            main.appendChild(titleLine);

            const details = el('div', 'event-details');
            if (ev.source_ip) details.appendChild(el('span', '', ev.source_ip));
            if (ev.user) {
                const acct = ev.target_user ? `${ev.user} → ${ev.target_user}` : ev.user;
                details.appendChild(el('span', '', acct));
            }
            const target = ev.dest_ip || ev.host;
            if (target) details.appendChild(el('span', '', target));
            main.appendChild(details);

            row.appendChild(main);
            nodes.push(row);
        }

        clearAndAppend(feed, nodes);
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
            meta.textContent = '0 incidents';
            clearAndAppend(list, [el('div', 'empty-state', 'No reconstructed incidents detected.')]);
            return;
        }

        meta.textContent = pluralize(incidents.length, 'incident');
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

            const route = el('div', 'incident-route');
            const srcText = inc.source_ip || 'Unknown source';
            route.appendChild(el('span', '', inc.target_host ? `${srcText} → ${inc.target_host}` : srcText));
            if (inc.user) route.appendChild(el('span', '', inc.user));
            card.appendChild(route);

            const preview = inc.summary || inc.narrative || 'No narrative available.';
            card.appendChild(el('div', 'incident-summary', preview));

            const footer = el('div', 'incident-card-footer');
            const footerMeta = el('div', 'incident-footer-meta');
            footerMeta.appendChild(el('span', '', formatReadableTimestamp(inc.start_time)));
            footerMeta.appendChild(el('span', '', formatDuration(inc.duration_seconds)));
            footerMeta.appendChild(el('span', '', pluralize(inc.event_count ?? 0, 'event')));
            footer.appendChild(footerMeta);
            footer.appendChild(el('span', 'investigate-link', 'Investigate →'));
            card.appendChild(footer);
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

function buildOverviewItem(label, value) {
    const item = el('div', 'overview-item');
    item.appendChild(el('span', 'overview-label', label));
    item.appendChild(el('span', 'overview-value', value || 'Unknown'));
    return item;
}

function groupConsecutiveFailures(timeline) {
    const groups = [];
    for (const ev of timeline) {
        const last = groups[groups.length - 1];
        if (ev.event_type === 'SSH_FAILED_LOGIN' && last && last.isGroup) {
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
    let prevEndTs = null;

    for (const entry of grouped) {
        const item = el('div', 'timeline-item');
        const info = eventMeta(entry.event_type);
        item.appendChild(el('div', `timeline-dot ${info.cls}`));

        const first = entry.events[0];
        const last = entry.events[entry.events.length - 1];
        const gapSec = prevEndTs ? computeGapSeconds(prevEndTs, first.timestamp) : null;

        const timeLine = el('div', 'timeline-time');
        if (entry.isGroup && entry.events.length > 1) {
            const range = first.timestamp === last.timestamp
                ? `${formatTimeOnly(first.timestamp)} (same timestamp)`
                : `${formatTimeOnly(first.timestamp)} – ${formatTimeOnly(last.timestamp)}`;
            timeLine.appendChild(el('span', '', range));
        } else {
            timeLine.appendChild(el('span', '', formatTimeOnly(first.timestamp)));
        }
        if (gapSec !== null && gapSec > 0) {
            timeLine.appendChild(el('span', 'timeline-gap', `+${gapSec}s`));
        }
        item.appendChild(timeLine);

        if (entry.isGroup && entry.events.length > 1) {
            item.appendChild(
                el('div', 'timeline-label', `${entry.events.length} failed SSH authentication attempts`)
            );
            const users = [...new Set(entry.events.map((e) => e.user).filter(Boolean))];
            const sources = [...new Set(entry.events.map((e) => e.source_ip).filter(Boolean))];
            const metaBits = [];
            if (users.length) metaBits.push(users.join(', '));
            if (sources.length) metaBits.push(sources.join(', '));
            if (metaBits.length) item.appendChild(el('div', 'timeline-meta', metaBits.join(' · ')));

            const details = el('details', 'inline-details');
            const toggleLabel = el('summary', 'inline-summary', `Show ${entry.events.length} attempts`);
            details.addEventListener('toggle', () => {
                toggleLabel.textContent = details.open
                    ? `Hide ${entry.events.length} attempts`
                    : `Show ${entry.events.length} attempts`;
            });
            details.appendChild(toggleLabel);
            const ul = el('ul', 'subevent-list');
            for (const sub of entry.events) {
                ul.appendChild(
                    el(
                        'li',
                        'subevent-item',
                        `${formatTimeOnly(sub.timestamp)} · ${sub.user || 'unknown'} · ${sub.source_ip || 'unknown'} · ${sub.event_id || ''}`
                    )
                );
            }
            details.appendChild(ul);
            item.appendChild(details);
        } else {
            const targetNote = first.target_user ? ` targeting ${first.target_user}` : '';
            item.appendChild(el('div', 'timeline-label', `${info.label}${targetNote}`));
            const metaBits = [];
            if (first.user) metaBits.push(first.user);
            if (first.source_ip) {
                const origin = first.source_ip_origin
                    ? `${first.source_ip_origin.charAt(0).toUpperCase()}${first.source_ip_origin.slice(1)} source (${first.source_ip})`
                    : first.source_ip;
                metaBits.push(origin);
            } else if (first.source_ip_origin === 'unknown') {
                metaBits.push('Unknown source');
            }
            if (first.auth_method) metaBits.push(`${first.auth_method} auth`);
            if (metaBits.length) item.appendChild(el('div', 'timeline-meta', metaBits.join(' · ')));
        }

        prevEndTs = last.timestamp;
        list.appendChild(item);
    }

    section.appendChild(list);
    return section;
}

function buildCriteriaSection(inc) {
    const section = el('section', 'inv-section');
    const hdr = el('div', 'inv-section-header');
    hdr.appendChild(el('h3', 'inv-section-title', 'Why Aegis Flagged This Incident'));
    section.appendChild(hdr);

    const exp = inc.explanation || {};
    const conditions = Array.isArray(exp.matched_conditions) ? exp.matched_conditions : [];

    const table = el('table', 'criteria-table');
    const thead = document.createElement('thead');
    const hrow = document.createElement('tr');
    hrow.appendChild(el('th', '', 'Condition'));
    hrow.appendChild(el('th', 'num', 'Required'));
    hrow.appendChild(el('th', 'num', 'Observed'));
    thead.appendChild(hrow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    for (const cond of conditions) {
        const tr = document.createElement('tr');
        const tdLabel = document.createElement('td');
        tdLabel.appendChild(el('span', 'criteria-check', cond.satisfied ? '✓' : '—'));
        const baseName = eventMeta(cond.event_type).label;
        const suffix = cond.operator === 'any_of' ? ' (OR alternative)' : '';
        tdLabel.appendChild(document.createTextNode(`${baseName}${suffix}`));
        tr.appendChild(tdLabel);
        tr.appendChild(el('td', 'num', String(cond.required_count)));
        tr.appendChild(el('td', 'num', String(cond.observed_count)));
        tbody.appendChild(tr);
    }

    if (inc.window_seconds) {
        const tr = document.createElement('tr');
        const tdLabel = document.createElement('td');
        tdLabel.appendChild(el('span', 'criteria-check', '✓'));
        tdLabel.appendChild(document.createTextNode('Correlation window'));
        tr.appendChild(tdLabel);
        tr.appendChild(el('td', 'num', `≤${inc.window_seconds}s`));
        tr.appendChild(el('td', 'num', formatDuration(inc.duration_seconds)));
        tbody.appendChild(tr);
    }

    table.appendChild(tbody);
    section.appendChild(table);

    if (inc.rationale || exp.rationale) {
        section.appendChild(el('p', 'rationale-text', inc.rationale || exp.rationale));
    }
    return section;
}

function buildEvidenceSection(events) {
    const section = el('section', 'inv-section');
    const details = document.createElement('details');
    const count = Array.isArray(events) ? events.length : 0;
    details.appendChild(
        el('summary', 'evidence-summary', `Supporting Evidence (${pluralize(count, 'record')})`)
    );

    const list = el('div', 'evidence-list');
    for (const ev of (events || [])) {
        const card = el('div', 'evidence-card');
        const grid = el('div', 'evidence-grid');
        grid.appendChild(el('span', '', `id: ${ev.event_id || 'Unavailable'}`));
        grid.appendChild(el('span', '', `time: ${ev.timestamp || 'Unknown'}`));
        grid.appendChild(el('span', '', `type: ${ev.event_type || 'Unknown'}`));
        grid.appendChild(el('span', '', `source: ${ev.source_ip || 'Unknown'}`));
        grid.appendChild(el('span', '', `origin: ${ev.source_ip_origin || 'unknown'}`));
        grid.appendChild(el('span', '', `target: ${ev.dest_ip || ev.host || 'Unknown'}`));
        if (ev.user) grid.appendChild(el('span', '', `account: ${ev.user}`));
        if (ev.target_user) grid.appendChild(el('span', '', `target_account: ${ev.target_user}`));
        if (ev.auth_method) grid.appendChild(el('span', '', `method: ${ev.auth_method}`));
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

function renderInvestigation(inc) {
    const exp = inc.explanation || {};

    // Sticky single modal header
    const header = document.getElementById('modal-header');
    const headerMain = el('div', 'modal-header-main');
    const title = el('h2', 'modal-title', inc.name || inc.chain_id || 'Incident');
    title.id = 'modal-title';
    headerMain.appendChild(title);
    const headerBadges = el('div', 'badge-group');
    headerBadges.appendChild(createSeverityBadge(inc.severity));
    headerBadges.appendChild(createStatusPill(inc.status));
    headerMain.appendChild(headerBadges);

    const headerControls = el('div', 'modal-header-controls');
    const closeBtn = el('button', 'btn-close', 'Close');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Close investigation');
    closeBtn.addEventListener('click', closeInvestigation);
    headerControls.appendChild(closeBtn);
    clearAndAppend(header, [headerMain, headerControls]);

    const nodes = [];

    // A. Overview
    const overview = el('section', 'inv-section');
    const grid = el('div', 'overview-grid');
    grid.appendChild(buildOverviewItem('Source', inc.source_ip || 'Unknown'));
    grid.appendChild(buildOverviewItem('Target Host', inc.target_host || 'Unknown'));
    if (inc.user || (exp.accounts && exp.accounts.length)) {
        grid.appendChild(buildOverviewItem('Authenticated Account', inc.user || exp.accounts.join(', ')));
    }
    const targetAccounts = (exp.target_accounts || []).join(', ');
    if (targetAccounts) {
        grid.appendChild(buildOverviewItem('Target Account', targetAccounts));
    }
    grid.appendChild(buildOverviewItem('Start Time', formatReadableTimestamp(inc.start_time)));
    grid.appendChild(buildOverviewItem('End Time', formatReadableTimestamp(inc.end_time)));
    grid.appendChild(buildOverviewItem('Duration', formatDuration(inc.duration_seconds)));
    grid.appendChild(buildOverviewItem('Evidence Count', pluralize((inc.events || []).length, 'record')));
    overview.appendChild(grid);

    const idsRow = el('div', 'overview-ids');
    idsRow.appendChild(el('span', '', `Incident: ${inc.id || 'Unavailable'}`));
    idsRow.appendChild(el('span', '', `Rule: ${inc.chain_id || 'Unavailable'}`));
    if (inc.id) {
        const copyBtn = el('button', 'btn-copy', 'Copy ID');
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(inc.id);
                copyBtn.textContent = 'Copied';
                setTimeout(() => { copyBtn.textContent = 'Copy ID'; }, 1500);
            } catch {
                copyBtn.textContent = 'Unavailable';
            }
        });
        idsRow.appendChild(copyBtn);
    }
    overview.appendChild(idsRow);
    nodes.push(overview);

    // B. Investigation Summary (near top!)
    const narrativeSection = el('section', 'inv-section');
    const narrHdr = el('div', 'inv-section-header');
    narrHdr.appendChild(el('h3', 'inv-section-title', 'Investigation Summary'));
    const provLabel = inc.narrative_source === 'deterministic'
        ? 'Evidence-based summary'
        : (inc.narrative_source || 'Summary');
    narrHdr.appendChild(el('span', 'provenance-badge', provLabel));
    narrativeSection.appendChild(narrHdr);
    const narrPanel = el('div', 'narrative-panel');
    narrPanel.appendChild(el('p', 'narrative-text', inc.narrative || 'No narrative available.'));
    narrativeSection.appendChild(narrPanel);
    nodes.push(narrativeSection);

    // C. Chronological Timeline
    nodes.push(buildTimelineSection(exp.timeline || inc.events));

    // D. Why Aegis Flagged This Incident
    nodes.push(buildCriteriaSection(inc));

    // E. Evidence Limitations
    const limitations = inc.limitations || exp.limitations;
    if (Array.isArray(limitations) && limitations.length > 0) {
        const limSection = el('section', 'inv-section');
        const limHdr = el('div', 'inv-section-header');
        limHdr.appendChild(el('h3', 'inv-section-title', 'Evidence Limitations'));
        limSection.appendChild(limHdr);
        const limBox = el('div', 'limitations-box');
        const ul = el('ul', 'limitations-list');
        for (const text of limitations) {
            ul.appendChild(el('li', '', text));
        }
        limBox.appendChild(ul);
        limSection.appendChild(limBox);
        nodes.push(limSection);
    }

    // F. Supporting Evidence
    nodes.push(buildEvidenceSection(inc.events));

    clearAndAppend(document.getElementById('modal-content'), nodes);
}

async function openInvestigation(incidentId, triggerEl) {
    if (typeof incidentId !== 'string' || !INCIDENT_ID_PATTERN.test(incidentId)) return;
    state.lastTriggerElement = triggerEl || document.activeElement;
    state.activeIncidentId = incidentId;

    const modal = document.getElementById('modal');
    const header = document.getElementById('modal-header');
    const content = document.getElementById('modal-content');
    const dialog = document.getElementById('modal-dialog');

    const title = el('h2', 'modal-title', 'Loading investigation...');
    title.id = 'modal-title';
    const closeBtn = el('button', 'btn-close', 'Close');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', closeInvestigation);
    clearAndAppend(header, [title, closeBtn]);
    clearAndAppend(content, [el('div', 'empty-state', 'Loading evidence...')]);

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
    document.getElementById('modal').classList.add('hidden');
    document.body.classList.remove('modal-open');
    state.activeIncidentId = null;
    if (state.lastTriggerElement && typeof state.lastTriggerElement.focus === 'function') {
        state.lastTriggerElement.focus();
    }
    state.lastTriggerElement = null;
}

function trapModalFocus(event) {
    if (event.key !== 'Tab' || !state.activeIncidentId) return;
    const dialog = document.getElementById('modal-dialog');
    const focusables = dialog.querySelectorAll(
        'button:not([disabled]), [href], input:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'
    );
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
    }
}

document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('modal')?.addEventListener('click', (event) => {
        if (event.target.id === 'modal') closeInvestigation();
    });
    document.addEventListener('keydown', (event) => {
        if (!state.activeIncidentId) return;
        if (event.key === 'Escape') closeInvestigation();
        else trapModalFocus(event);
    });

    updateStatus();
    fetchEvents();
    fetchIncidents();

    setInterval(updateStatus, 5000);
    setInterval(fetchEvents, 5000);
    setInterval(fetchIncidents, 5000);
});
