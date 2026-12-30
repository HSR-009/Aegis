let incidentCache = [];

// --- Severity helpers ---
function severityBadge(sev) {
    return `<span class="badge-${sev} text-xs px-2 py-0.5 rounded font-bold">${sev}</span>`;
}

// --- Status bar ---
async function updateStatus() {
    try {
        const res = await fetch('/api/status');
        const data = await res.json();
        document.getElementById('status-bar').textContent =
            `Events: ${data.total_events} | Incidents: ${data.total_incidents} | ${data.status}`;
    } catch {
        document.getElementById('status-bar').textContent = 'Connection error';
    }
}

// --- Event feed ---
async function fetchEvents() {
    try {
        const res = await fetch('/api/events');
        const events = await res.json();
        const feed = document.getElementById('event-feed');
        if (events.length === 0) return;

        feed.innerHTML = events.map(e => `
            <div class="sev-${e.severity || 'LOW'} px-2 py-1 rounded-sm">
                <span class="text-gray-500">${e.timestamp}</span>
                <span class="text-gray-200 ml-2 font-semibold">${e.event_type}</span>
                <span class="text-gray-400 ml-2">${e.source_ip || ''}</span>
                <span class="text-gray-600 ml-2">${e.user || ''}</span>
            </div>
        `).join('');
    } catch (err) {
        console.error('Event fetch failed:', err);
    }
}

// --- Incidents ---
async function fetchIncidents() {
    try {
        const res = await fetch('/api/incidents');
        const incidents = await res.json();
        incidentCache = incidents;
        const list = document.getElementById('incident-list');

        if (incidents.length === 0) {
            list.innerHTML = '<div class="text-gray-600 italic text-xs">No incidents detected yet.</div>';
            return;
        }

        list.innerHTML = incidents.map(inc => `
            <div class="sev-${inc.severity} rounded p-3 cursor-pointer hover:opacity-80 transition-opacity"
                 onclick="showDetail('${inc.id}')">
                <div class="flex justify-between items-start mb-1">
                    <span class="font-bold text-sm">${inc.name}</span>
                    ${severityBadge(inc.severity)}
                </div>
                <div class="text-xs text-gray-400 mb-2">
                    ${inc.source_ip || inc.user || 'unknown'} &nbsp;·&nbsp;
                    ${inc.start_time} &nbsp;·&nbsp;
                    ${inc.duration_seconds}s
                </div>
                <div class="text-xs text-gray-300 leading-relaxed">
                    ${inc.narrative
                        ? inc.narrative.slice(0, 150) + (inc.narrative.length > 150 ? '...' : '')
                        : '<span class="text-gray-600 italic">No narrative available.</span>'}
                </div>
            </div>
        `).join('');
    } catch (err) {
        console.error('Incident fetch failed:', err);
    }
}

// --- Incident detail modal ---
function showDetail(incidentId) {
    const inc = incidentCache.find(i => i.id === incidentId);
    if (!inc) return;

    document.getElementById('modal-content').innerHTML = `
        <div class="flex justify-between items-start mb-4">
            <h2 class="text-lg font-bold">${inc.name}</h2>
            ${severityBadge(inc.severity)}
        </div>

        <div class="text-xs text-gray-400 mb-4 space-y-1">
            <div>Source IP: <span class="text-gray-200">${inc.source_ip || 'N/A'}</span></div>
            <div>User: <span class="text-gray-200">${inc.user || 'N/A'}</span></div>
            <div>Started: <span class="text-gray-200">${inc.start_time}</span></div>
            <div>Duration: <span class="text-gray-200">${inc.duration_seconds}s</span></div>
        </div>

        <div class="bg-gray-700 rounded p-4 mb-6 text-sm leading-relaxed text-gray-100">
            ${inc.narrative || '<span class="text-gray-500 italic">No narrative available.</span>'}
        </div>

        <div class="text-xs text-gray-400 uppercase tracking-widest mb-3">Attack Timeline</div>
        <div class="pl-2">
            ${renderTimeline(inc.events)}
        </div>
    `;

    document.getElementById('modal').classList.remove('hidden');
}

function renderTimeline(events) {
    return events.map((e, idx) => `
        <div class="flex items-start gap-3 mb-4 relative">
            ${idx < events.length - 1
                ? '<div class="absolute left-[5px] top-4 w-0.5 bg-gray-600" style="height: calc(100% + 8px)"></div>'
                : ''}
            <div class="w-3 h-3 rounded-full bg-orange-500 mt-1 flex-shrink-0 z-10"></div>
            <div>
                <div class="text-xs text-gray-500">${e.timestamp}</div>
                <div class="text-sm font-semibold text-gray-100">${e.event_type}</div>
                <div class="text-xs text-gray-400">
                    ${e.source_ip ? 'from ' + e.source_ip : ''}
                    ${e.user ? '· user: ' + e.user : ''}
                </div>
            </div>
        </div>
    `).join('');
}

function closeModal() {
    document.getElementById('modal').classList.add('hidden');
}

// Close modal on background click
document.getElementById('modal').addEventListener('click', function(e) {
    if (e.target === this) closeModal();
});

// --- Polling ---
setInterval(fetchEvents, 3000);
setInterval(fetchIncidents, 5000);
setInterval(updateStatus, 5000);

// Initial load
fetchEvents();
fetchIncidents();
updateStatus();
