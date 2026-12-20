/*
 * burritoSec Dashboard - WebSocket Client
 *
 * Manages real-time communication, agent list, and command execution.
 * Layout: Left sidebar (agents + commands) + Right content (form + output).
 * Supports sending commands to multiple agents simultaneously.
 */

let ws = null;
let wsConnected = false;

// Pagination state for agents dropdown
let agentsList = [];
let agentsPage = 1;
const AGENTS_PER_PAGE = 10;

// Persistent agent selection - survives re-renders
let selectedAgentIds = new Set();
let isRenderingDropdown = false;

// ============================================================
// Theme Management
// ============================================================

function loadTheme() {
    const saved = localStorage.getItem('burritosec-theme');
    if (saved) {
        document.documentElement.setAttribute('data-theme', saved);
    } else {
        document.documentElement.removeAttribute('data-theme');
    }
}

function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    const next = current === 'dark' ? null : 'dark';

    if (next) {
        document.documentElement.setAttribute('data-theme', next);
        localStorage.setItem('burritosec-theme', next);
    } else {
        document.documentElement.removeAttribute('data-theme');
        localStorage.setItem('burritosec-theme', 'light');
    }

    const btn = document.getElementById('theme-toggle');
    if (btn) {
        btn.textContent = next === 'dark' ? '\u2600\uFE0F Light' : '\uD83C\uDF19 Dark';
    }
}

// ============================================================
// API Key Management
// ============================================================

function getApiKey() {
    const input = document.getElementById('api-key-input');
    return input ? input.value.trim() : '';
}

function saveApiKey() {
    const key = getApiKey();
    if (key) {
        localStorage.setItem('burritosec-apikey', key);
        // Connect right away - on first use there is no saved key on page
        // load, so without this the live feed stays off until a reload.
        connectWebSocket();
    }
}

function loadApiKey() {
    const saved = localStorage.getItem('burritosec-apikey');
    if (saved) {
        const input = document.getElementById('api-key-input');
        if (input) input.value = saved;
    }
}

// ============================================================
// WebSocket Connection
// ============================================================

function connectWebSocket() {
    if (ws && ws.readyState === WebSocket.OPEN) return;

    const apiKey = getApiKey();
    if (!apiKey) {
        updateWsStatus(false);
        return;
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const url = `${protocol}//${host}/ws?key=${encodeURIComponent(apiKey)}`;

    ws = new WebSocket(url);

    ws.onopen = function() {
        wsConnected = true;
        updateWsStatus(true);
        showToast('Connected to server', 'success');
    };

    ws.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            handleWsMessage(data);
        } catch (e) {
            console.error('Failed to parse WebSocket message:', e);
        }
    };

    ws.onclose = function() {
        wsConnected = false;
        updateWsStatus(false);
        setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = function() {
        wsConnected = false;
        updateWsStatus(false);
    };
}

function updateWsStatus(connected) {
    const dot = document.getElementById('ws-status-dot');
    const label = document.getElementById('ws-status-label');
    if (dot) dot.className = 'ws-status-dot ' + (connected ? 'connected' : 'disconnected');
    if (label) label.textContent = connected ? 'Connected' : 'Disconnected';
}

function handleWsMessage(data) {
    switch (data.type) {
        case 'client_connected':
            showToast(`Agent connected: ${data.client.agent_name}`, 'info');
            refreshClientList();
            break;
        case 'client_disconnected':
            showToast(`Agent ${data.client_id} disconnected`, 'info');
            refreshClientList();
            break;
        case 'command_result':
            displayCommandResult(data);
            break;
        default:
            console.log('Unknown message type:', data.type);
    }
}

// ============================================================
// Client List Management
// ============================================================

function refreshClientList() {
    const apiKey = getApiKey();
    if (!apiKey) {
        agentsList = [];
        renderAgentsPage();
        return;
    }

    fetch('/api/clients', {
        headers: { 'X-API-Key': apiKey }
    })
    .then(response => {
        if (!response.ok) throw new Error('Failed to fetch clients');
        return response.json();
    })
    .then(data => {
        agentsList = data.clients || [];
        agentsPage = 1;
        renderAgentsPage();
    })
    .catch(err => {
        console.error('Error refreshing client list:', err);
    });
}

function renderAgentsPage() {
    const dropdown = document.getElementById('agents-dropdown');
    const prevBtn = document.getElementById('agents-prev');
    const nextBtn = document.getElementById('agents-next');
    const pageInfo = document.getElementById('agents-page-info');
    if (!dropdown) return;

    isRenderingDropdown = true;

    const totalPages = Math.max(1, Math.ceil(agentsList.length / AGENTS_PER_PAGE));
    if (agentsPage > totalPages) agentsPage = totalPages;

    const startIdx = (agentsPage - 1) * AGENTS_PER_PAGE;
    const endIdx = Math.min(startIdx + AGENTS_PER_PAGE, agentsList.length);
    const pageItems = agentsList.slice(startIdx, endIdx);

    // Save current page selections to Set BEFORE clearing the DOM
    for (const opt of dropdown.options) {
        const id = parseInt(opt.value);
        if (isNaN(id)) continue;
        if (opt.selected) {
            selectedAgentIds.add(id);
        }
    }

    dropdown.innerHTML = '';

    // Clean up selected IDs for agents that no longer exist
    const currentIds = new Set(agentsList.map(a => a.id));
    for (const id of selectedAgentIds) {
        if (!currentIds.has(id)) selectedAgentIds.delete(id);
    }

    if (pageItems.length === 0) {
        const opt = document.createElement('option');
        opt.disabled = true;
        opt.textContent = getApiKey() ? 'No agents connected' : 'Enter API key above to connect';
        dropdown.appendChild(opt);
    } else {
        for (const client of pageItems) {
            const opt = document.createElement('option');
            opt.value = client.id;
            const label = `[${client.id}] ${client.agent_name} (${client.address})`;
            opt.textContent = label;
            opt.title = label;
            dropdown.appendChild(opt);
        }
        // Restore selection from persistent Set
        for (const opt of dropdown.options) {
            opt.selected = selectedAgentIds.has(parseInt(opt.value));
        }
    }

    if (prevBtn) prevBtn.disabled = agentsPage <= 1;
    if (nextBtn) nextBtn.disabled = agentsPage >= totalPages;
    if (pageInfo) pageInfo.textContent = `${agentsPage}/${totalPages}`;

    isRenderingDropdown = false;
}

function agentsPrevPage() {
    if (agentsPage > 1) {
        agentsPage--;
        renderAgentsPage();
    }
}

function agentsNextPage() {
    const totalPages = Math.ceil(agentsList.length / AGENTS_PER_PAGE);
    if (agentsPage < totalPages) {
        agentsPage++;
        renderAgentsPage();
    }
}

// ============================================================
// Command Result Display (via WebSocket)
// ============================================================

// Request IDs for commands THIS browser sent through /api/exec.
//
// Why this exists: every command result arrives twice at the dashboard -
// once in the HTTP response of the /api/exec call (rendered as "Agent N"),
// and once as a WebSocket "command_result" broadcast (rendered as
// "Agent N (live)"). The broadcast is meant for OTHER viewers (the shell
// console, other browser tabs); for our own commands it would duplicate the
// output. So we tag our requests with an ID and skip our own echo.
const myRequestIds = new Map(); // id -> Date.now() when sent
const REQUEST_ID_TTL_MS = 5 * 60 * 1000; // forget stale ids after 5 minutes

function registerRequestId(id) {
    // Prune old entries so the map doesn't grow forever.
    const now = Date.now();
    for (const [key, sentAt] of myRequestIds) {
        if (now - sentAt > REQUEST_ID_TTL_MS) myRequestIds.delete(key);
    }
    myRequestIds.set(id, now);
}

function displayCommandResult(data) {
    // Skip the echo of a command this browser sent - it is already on
    // screen from the /api/exec HTTP response.
    if (data.request_id && myRequestIds.has(data.request_id)) {
        myRequestIds.delete(data.request_id);
        return;
    }

    const outputEl = document.getElementById('output-area');
    if (outputEl && data.result) {
        const agentId = data.client_id !== undefined ? data.client_id : '?';
        const block = document.createElement('div');
        block.className = 'output-block';
        block.innerHTML = `
            <div class="output-block-header">Agent ${agentId} (live)</div>
            <pre class="output-pre">${escapeHtml(data.result)}</pre>
        `;
        outputEl.appendChild(block);
        outputEl.scrollTop = outputEl.scrollHeight;
    }
}

// ============================================================
// Utility Functions
// ============================================================

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function showToast(message, type) {
    const existing = document.querySelector('.toast');
    if (existing) existing.remove();

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    document.body.appendChild(toast);

    requestAnimationFrame(() => toast.classList.add('show'));

    setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}
