/*
 * burritoSec Client Builder - Feature Selection & Build Logic
 *
 * Per-command toggles with group headers. Every command is toggleable.
 */

const COMMANDS = {
    core: {
        name: 'Core',
        platform: 'all',
        commands: [
            { name: 'exec', desc: 'Execute shell command', feature: 'exec' },
            { name: 'upload', desc: 'Upload file to agent', feature: 'upload' },
            { name: 'download', desc: 'Download file from agent', feature: 'download' },
            { name: 'rm', desc: 'Remove file', feature: 'rm' },
            { name: 'rmdir', desc: 'Remove directory', feature: 'rmdir' },
            { name: 'movefile', desc: 'Move/rename file', feature: 'movefile' },
            { name: 'movedir', desc: 'Move directory', feature: 'movedir' },
            { name: 'dir', desc: 'List directory', feature: 'dir' },
            { name: 'mkdir', desc: 'Create directory', feature: 'mkdir' },
            { name: 'cat', desc: 'Read file contents', feature: 'cat' },
            { name: 'sysbasic', desc: 'Basic system info', feature: 'sysbasic' },
            { name: 'proclist', desc: 'Detailed process list', feature: 'proclist' },
            { name: 'kproc', desc: 'Kill process by PID', feature: 'kproc' },
            { name: 'pwd', desc: 'Print working directory', feature: 'pwd' },
            { name: 'setcwd', desc: 'Change working directory', feature: 'setcwd' },
            { name: 'env', desc: 'Environment variables', feature: 'env' },
            { name: 'features', desc: 'Show compiled features', feature: 'features' },
        ],
    },
    forensic_light: {
        name: 'Forensic (Light)',
        platform: 'all',
        commands: [
            { name: 'svcstats', desc: 'Service statistics', feature: 'svcstats' },
            { name: 'usergroup', desc: 'Enumerate users & groups', feature: 'usergroup' },
            { name: 'netstats', desc: 'Network interfaces + connections', feature: 'netstats' },
            { name: 'netcheck', desc: 'Port connectivity check', feature: 'netcheck' },
            { name: 'portverify', desc: 'Pre-simulation port verification', feature: 'portverify' },
            { name: 'bodyfile', desc: 'Forensic timeline body file', feature: 'bodyfile' },
            { name: 'cronlist', desc: 'Enumerate cron jobs', feature: 'cronlist' },
            { name: 'scheduled_tasks', desc: 'List scheduled tasks', feature: 'scheduled_tasks' },
            { name: 'forensic_info', desc: 'Show available commands', feature: 'forensic_info' },
        ],
    },
    forensic_heavy: {
        name: 'Forensic (Heavy)',
        platform: 'all',
        commands: [
            { name: 'mbr_analyze', desc: 'MBR forensic analysis', feature: 'mbr_analyze', deps: 'mbr-forensic' },
            { name: 'reg_read', desc: 'Read offline registry HIVE', feature: 'reg_read', deps: 'forensic-rs, frnsc-hive' },
            { name: 'triage', desc: 'Collect artifacts to ZIP', feature: 'triage', deps: 'zip' },
            { name: 'collect', desc: 'Full forensic collection', feature: 'collect', deps: 'zip' },
        ],
    },
    netscan_group: {
        name: 'Network Scanning',
        platform: 'all',
        commands: [
            { name: 'netscan', desc: 'Bounded TCP port scan with port-number service labels', feature: 'netscan', deps: 'tokio' },
        ],
    },
    smb_group: {
        name: 'SMB Lateral Movement',
        platform: 'all',
        commands: [
            { name: 'connect_smb', desc: 'Persistent SMB connection', feature: 'connect_smb', deps: 'smolder, tokio' },
            { name: 'remote_exec', desc: 'Execute via SMB', feature: 'remote_exec' },
            { name: 'disconnect_smb', desc: 'Close SMB connection', feature: 'disconnect_smb' },
        ],
    },
    ssh_group: {
        name: 'SSH Lateral Movement',
        platform: 'all',
        commands: [
            { name: 'connect_ssh', desc: 'Persistent SSH connection', feature: 'connect_ssh' },
            { name: 'remote_ssh', desc: 'Execute via SSH', feature: 'remote_ssh' },
            { name: 'disconnect_ssh', desc: 'Close SSH connection', feature: 'disconnect_ssh' },
        ],
    },
    win_forensics: {
        name: 'Windows Forensics',
        platform: 'windows',
        commands: [
            { name: 'reg_live', desc: 'Read live Windows registry', feature: 'reg_live', deps: 'forensic-rs, frnsc-liveregistry-rs' },
            { name: 'reg_analyze', desc: 'Analyze registry hive for evidences', feature: 'reg_analyze', deps: 'forensic-rs, frnsc-hive' },
            { name: 'amcache', desc: 'Parse Amcache.hve', feature: 'amcache', deps: 'forensic-rs, frnsc-hive, frnsc-amcache' },
            { name: 'prefetch', desc: 'Parse Prefetch files', feature: 'prefetch', deps: 'frnsc-prefetch' },
            { name: 'memexec', desc: 'Execute PE from memory', feature: 'memexec', deps: 'memexec' },
        ],
    },
};

let selectedPlatform = 'linux';
let selectedProfile = 'release';
let enabledFeatures = new Set();
let buildId = null;
let pollTimer = null;

function setPlatform(platform) {
    selectedPlatform = platform;
    document.querySelectorAll('#btn-linux, #btn-windows, #btn-macos').forEach(b => b.style.background = '');
    const btn = document.getElementById('btn-' + platform);
    if (btn) btn.style.background = 'var(--green)';
    if (platform !== 'windows') {
        for (const cmd of COMMANDS.win_forensics.commands) enabledFeatures.delete(cmd.feature);
    }
    renderFeatures();
    updatePreview();
}

function setProfile(profile) {
    selectedProfile = profile;
    document.getElementById('btn-release').style.background = profile === 'release' ? 'var(--green)' : '';
    document.getElementById('btn-debug').style.background = profile === 'debug' ? 'var(--green)' : '';
    updatePreview();
}

function renderFeatures() {
    const grid = document.getElementById('feature-grid');
    let html = '';
    for (const [groupKey, group] of Object.entries(COMMANDS)) {
        const locked = group.platform !== 'all' && group.platform !== selectedPlatform;
        const allOn = group.commands.every(cmd => enabledFeatures.has(cmd.feature));
        html += `<div class="feature-group ${locked ? 'locked' : ''}">`;
        html += `<div class="group-header" onclick="toggleGroup('${groupKey}')">`;
        html += `<div class="group-left">`;
        html += `<label class="toggle-switch" onclick="event.stopPropagation()"><input type="checkbox" ${allOn ? 'checked' : ''} ${locked ? 'disabled' : ''} onchange="toggleGroup('${groupKey}')"><span class="toggle-slider"></span></label>`;
        html += `<span class="group-name">${group.name}</span>`;
        if (locked) html += `<span class="feature-badge badge-win">Windows Only</span>`;
        html += `</div></div>`;
        html += `<div class="group-commands">`;
        for (const cmd of group.commands) {
            const on = enabledFeatures.has(cmd.feature);
            html += `<div class="cmd-row ${on ? 'on' : ''}" onclick="toggleCmd('${cmd.feature}')">`;
            html += `<label class="toggle-switch sm" onclick="event.stopPropagation()"><input type="checkbox" ${on ? 'checked' : ''} ${locked ? 'disabled' : ''} onchange="toggleCmd('${cmd.feature}')"><span class="toggle-slider"></span></label>`;
            html += `<div class="cmd-info"><span class="cmd-name">${cmd.name}</span><span class="cmd-desc">${cmd.desc}</span></div>`;
            if (cmd.deps) html += `<span class="cmd-deps">${cmd.deps}</span>`;
            html += `</div>`;
        }
        html += `</div></div>`;
    }
    grid.innerHTML = html;
}

function toggleCmd(feature) {
    if (enabledFeatures.has(feature)) enabledFeatures.delete(feature);
    else enabledFeatures.add(feature);
    renderFeatures();
    updatePreview();
}

function toggleGroup(groupKey) {
    const group = COMMANDS[groupKey];
    if (!group) return;
    const locked = group.platform !== 'all' && group.platform !== selectedPlatform;
    if (locked) return;
    const allOn = group.commands.every(cmd => enabledFeatures.has(cmd.feature));
    for (const cmd of group.commands) {
        if (allOn) enabledFeatures.delete(cmd.feature);
        else enabledFeatures.add(cmd.feature);
    }
    renderFeatures();
    updatePreview();
}

function updatePreview() {
    const features = Array.from(enabledFeatures).sort();
    const f = features.join(',');
    const pf = selectedProfile === 'release' ? '--release' : '--debug';
    let cmd = `cargo build ${pf} --no-default-features`;
    if (f) cmd += ` --features "${f}"`;
    document.getElementById('build-preview').textContent = cmd;
    document.getElementById('stat-features').textContent = features.length;
    document.getElementById('stat-output').textContent = selectedProfile === 'release' ? 'target/release/' : 'target/debug/';
    const parts = ['multi_rvclient', selectedPlatform, ...features];
    document.getElementById('stat-binary').textContent = parts.join('_');
}

function startBuild() {
    const apiKey = getApiKey();
    if (!apiKey) { alert('Please enter an API key'); return; }
    const features = Array.from(enabledFeatures).sort();
    const buildBtn = document.getElementById('build-btn');
    const statusEl = document.getElementById('build-status');
    const outputEl = document.getElementById('build-output');
    const dl = document.getElementById('download-link');
    buildBtn.disabled = true;
    statusEl.className = 'status-badge status-building';
    statusEl.innerHTML = '<span class="spinner"></span> Building...';
    outputEl.textContent = 'Starting build...\n';
    dl.style.display = 'none';
    fetch('/api/build', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({ features, platform: selectedPlatform, profile: selectedProfile })
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) { buildId = data.build_id; outputEl.textContent += `Build ID: ${buildId}\n`; pollBuildStatus(); }
        else { outputEl.textContent += `Error: ${data.error}\n`; buildBtn.disabled = false; statusEl.className = 'status-badge status-error'; statusEl.textContent = 'Failed'; }
    })
    .catch(err => { outputEl.textContent += `Error: ${err.message}\n`; buildBtn.disabled = false; statusEl.className = 'status-badge status-error'; statusEl.textContent = 'Failed'; });
}

function pollBuildStatus() {
    if (!buildId) return;
    const apiKey = getApiKey();
    const outputEl = document.getElementById('build-output');
    const statusEl = document.getElementById('build-status');
    const buildBtn = document.getElementById('build-btn');
    const dl = document.getElementById('download-link');
    fetch(`/api/build/status?id=${buildId}`, { headers: { 'X-API-Key': apiKey } })
    .then(r => r.json())
    .then(data => {
        if (data.output) { outputEl.textContent = data.output; outputEl.scrollTop = outputEl.scrollHeight; }
        if (data.status === 'building') pollTimer = setTimeout(pollBuildStatus, 1000);
        else if (data.status === 'success') {
            statusEl.className = 'status-badge status-success'; statusEl.textContent = 'Build Complete';
            buildBtn.disabled = false; dl.style.display = 'inline-block';
            dl.href = `/api/build/download?id=${buildId}`;
            dl.textContent = `Download: ${data.binary_name || 'binary'}`;
        } else if (data.status === 'error') {
            statusEl.className = 'status-badge status-error'; statusEl.textContent = 'Build Failed';
            buildBtn.disabled = false;
        }
    })
    .catch(() => { pollTimer = setTimeout(pollBuildStatus, 2000); });
}

function initBuildPage() { renderFeatures(); updatePreview(); }
