'use strict';

const ALLOWED_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const INCIDENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,80}$/;

function safeSeverity(sev) {
    return ALLOWED_SEVERITIES.has(sev) ? sev : 'LOW';
}

function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
        node.className = className;
    }
    if (text !== undefined && text !== null) {
        node.textContent = String(text);
    }
    return node;
}

function createSeverityBadge(sev) {
    const level = safeSeverity(sev);
    return el('span', `badge badge-${level}`, level);
}

function clearAndAppend(container, nodes) {
    container.textContent = '';
    for (const node of nodes) {
        container.appendChild(node);
    }
}

async function updateStatus() {
    const statusBar = document.getElementById('status-bar');
    try {
        const res = await fetch('/api/status');
        if (!res.ok) {
            statusBar.textContent = 'Status unavailable';
            return;
        }
        const data = await res.json();
        statusBar.textContent =
            `Events: ${data.total_events} | Incidents: ${data.total_incidents} | ${data.status}`;
    } catch {
        statusBar.textContent = 'Connection error';
    }
}

async function fetchEvents() {
    const feed = document.getElementById('event-feed');
    try {
        const res = await fetch('/api/events');
        if (!res.ok) {
            return;
        }
        const events = await res.json();
        if (!Array.isArray(events) || events.length === 0) {
            clearAndAppend(feed, [el('div', 'empty-state', 'Waiting for events...')]);
            return;
        }

        const rows = events.map((ev) => {
            const row = el('div', `event-row sev-${safeSeverity(ev.severity)}`);
            row.appendChild(el('span', 'event-ts', ev.timestamp || ''));
            row.appendChild(el('span', 'event-type', ev.event_type || 'UNKNOWN'));
            if (ev.source_ip) {
                row.appendChild(el('span', 'event-ip', ev.source_ip));
            }
            if (ev.user) {
                row.appendChild(el('span', 'event-user', ev.user));
            }
            return row;
        });
        clearAndAppend(feed, rows);
    } catch (err) {
        console.error('Event fetch failed:', err);
    }
}

async function fetchIncidents() {
    const list = document.getElementById('incident-list');
    try {
        const res = await fetch('/api/incidents');
        if (!res.ok) {
            return;
        }
        const incidents = await res.json();
        if (!Array.isArray(incidents) || incidents.length === 0) {
            clearAndAppend(list, [el('div', 'empty-state', 'No incidents detected yet.')]);
            return;
        }

        const cards = incidents.map((inc) => {
            const sev = safeSeverity(inc.severity);
            const card = el('button', `incident-card sev-${sev}`);
            card.type = 'button';
            if (typeof inc.id === 'string' && INCIDENT_ID_PATTERN.test(inc.id)) {
                card.dataset.incidentId = inc.id;
                card.addEventListener('click', () => showDetail(inc.id));
            }

            const header = el('div', 'incident-header');
            header.appendChild(el('span', 'incident-name', inc.name || inc.chain_id || 'Incident'));
            header.appendChild(createSeverityBadge(sev));
            card.appendChild(header);

            const metaText = `${inc.source_ip || inc.user || 'unknown'} · ${inc.start_time || ''} · ${inc.duration_seconds ?? 0}s · ${inc.status || 'open'}`;
            card.appendChild(el('div', 'incident-meta', metaText));

            const preview = inc.summary || inc.narrative || 'No narrative available.';
            const clipped = preview.length > 180 ? `${preview.slice(0, 180)}...` : preview;
            card.appendChild(el('div', 'incident-summary', clipped));
            return card;
        });

        clearAndAppend(list, cards);
    } catch (err) {
        console.error('Incident fetch failed:', err);
    }
}

function addMetaRow(parent, label, value) {
    const row = el('div');
    row.textContent = `${label}: `;
    row.appendChild(el('span', 'detail-meta-value', value ?? 'N/A'));
    parent.appendChild(row);
}

function renderTimeline(events) {
    const container = el('div', 'timeline');
    if (!Array.isArray(events) || events.length === 0) {
        container.appendChild(el('div', 'empty-state', 'No supporting events recorded.'));
        return container;
    }

    for (const ev of events) {
        const item = el('div', 'timeline-item');
        item.appendChild(el('div', 'timeline-dot'));

        const body = el('div');
        body.appendChild(el('div', 'timeline-ts', ev.timestamp || ''));
        body.appendChild(el('div', 'timeline-type', ev.event_type || 'UNKNOWN'));

        const parts = [];
        if (ev.source_ip) {
            const origin = ev.source_ip_origin ? ` (${ev.source_ip_origin})` : '';
            parts.push(`from ${ev.source_ip}${origin}`);
        }
        if (ev.user) {
            parts.push(`user: ${ev.user}`);
        }
        if (ev.target_user) {
            parts.push(`target: ${ev.target_user}`);
        }
        if (parts.length > 0) {
            body.appendChild(el('div', 'timeline-sub', parts.join(' · ')));
        }

        item.appendChild(body);
        container.appendChild(item);
    }
    return container;
}

async function showDetail(incidentId) {
    if (typeof incidentId !== 'string' || !INCIDENT_ID_PATTERN.test(incidentId)) {
        return;
    }

    const modalContent = document.getElementById('modal-content');
    try {
        const res = await fetch(`/api/incidents/${encodeURIComponent(incidentId)}`);
        if (!res.ok) {
            return;
        }
        const inc = await res.json();
        const nodes = [];

        const header = el('div', 'incident-header');
        const title = el('h2', 'modal-title', inc.name || inc.chain_id || 'Incident');
        title.id = 'modal-title';
        header.appendChild(title);
        header.appendChild(createSeverityBadge(inc.severity));
        nodes.push(header);

        const meta = el('div', 'detail-meta');
        addMetaRow(meta, 'Rule ID', inc.chain_id || 'N/A');
        addMetaRow(meta, 'Status', inc.status || 'open');
        addMetaRow(meta, 'Source IP', inc.source_ip || 'unknown');
        addMetaRow(meta, 'Target Host', inc.target_host || 'N/A');
        addMetaRow(meta, 'Account', inc.user || 'N/A');
        addMetaRow(meta, 'Started', inc.start_time || 'N/A');
        addMetaRow(meta, 'Ended', inc.end_time || 'N/A');
        addMetaRow(meta, 'Duration', `${inc.duration_seconds ?? 0}s`);
        if (inc.narrative_source) {
            addMetaRow(meta, 'Narrative Source', inc.narrative_source);
        }
        nodes.push(meta);

        const narrativeBox = el('div', 'detail-box');
        narrativeBox.appendChild(el('div', 'detail-label', 'Incident Narrative'));
        narrativeBox.appendChild(el('div', '', inc.narrative || 'No narrative available.'));
        nodes.push(narrativeBox);

        if (inc.rationale) {
            const rationaleBox = el('div', 'detail-box');
            rationaleBox.appendChild(el('div', 'detail-label', 'Detection Rationale'));
            rationaleBox.appendChild(el('div', '', inc.rationale));
            nodes.push(rationaleBox);
        }

        if (Array.isArray(inc.limitations) && inc.limitations.length > 0) {
            const limBox = el('div', 'detail-box');
            limBox.appendChild(el('div', 'detail-label', 'Evidentiary Limitations'));
            const ul = el('ul', 'limitations-list');
            for (const item of inc.limitations) {
                ul.appendChild(el('li', '', item));
            }
            limBox.appendChild(ul);
            nodes.push(limBox);
        }

        nodes.push(el('div', 'detail-label', 'Evidence Timeline'));
        const timelineEvents =
            inc.explanation && Array.isArray(inc.explanation.timeline)
                ? inc.explanation.timeline
                : inc.events;
        nodes.push(renderTimeline(timelineEvents));

        clearAndAppend(modalContent, nodes);
        document.getElementById('modal').classList.remove('hidden');
    } catch (err) {
        console.error('Incident detail fetch failed:', err);
    }
}

function closeModal() {
    document.getElementById('modal').classList.add('hidden');
}

document.addEventListener('DOMContentLoaded', () => {
    const closeBtn = document.getElementById('modal-close-btn');
    const modal = document.getElementById('modal');
    if (closeBtn) {
        closeBtn.addEventListener('click', closeModal);
    }
    if (modal) {
        modal.addEventListener('click', (event) => {
            if (event.target === modal) {
                closeModal();
            }
        });
    }

    fetchEvents();
    fetchIncidents();
    updateStatus();

    setInterval(fetchEvents, 3000);
    setInterval(fetchIncidents, 5000);
    setInterval(updateStatus, 5000);
});
