/* Client-side tabs and command catalog filter for docs/index.html */

function initTabs(tabSelector, panelSelector) {
    const tabs = Array.from(document.querySelectorAll(tabSelector));
    const panels = Array.from(document.querySelectorAll(panelSelector));
    if (!tabs.length || !panels.length) return;

    function activate(targetId) {
        for (const tab of tabs) {
            const match = tab.getAttribute('data-target') === targetId;
            tab.setAttribute('aria-selected', match ? 'true' : 'false');
            tab.tabIndex = match ? 0 : -1;
        }
        for (const panel of panels) {
            const match = panel.id === targetId;
            panel.classList.toggle('active', match);
        }
        const activeTab = tabs.find((t) => t.getAttribute('data-target') === targetId);
        if (activeTab) {
            const caption = document.getElementById('hero-viewer-caption');
            if (caption && activeTab.getAttribute('data-caption')) {
                caption.textContent = activeTab.getAttribute('data-caption');
            }
        }
    }

    for (const tab of tabs) {
        tab.addEventListener('click', () => {
            activate(tab.getAttribute('data-target'));
        });
        tab.addEventListener('keydown', (e) => {
            const idx = tabs.indexOf(tab);
            if (e.key === 'ArrowRight') {
                e.preventDefault();
                const next = tabs[(idx + 1) % tabs.length];
                next.focus();
                activate(next.getAttribute('data-target'));
            } else if (e.key === 'ArrowLeft') {
                e.preventDefault();
                const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
                prev.focus();
                activate(prev.getAttribute('data-target'));
            }
        });
    }

    activate(tabs[0].getAttribute('data-target'));
}

function initCommandFilter() {
    const buttons = Array.from(document.querySelectorAll('.filter-btn[data-group]'));
    const rows = Array.from(document.querySelectorAll('#cmd-tbody tr'));
    const counter = document.getElementById('cmd-visible-count');
    if (!buttons.length || !rows.length) return;

    function applyGroup(group) {
        let shown = 0;
        for (const btn of buttons) {
            btn.classList.toggle('active', btn.getAttribute('data-group') === group);
        }
        for (const row of rows) {
            const rowGroup = row.getAttribute('data-group');
            const visible = group === 'all' || rowGroup === group;
            row.style.display = visible ? '' : 'none';
            if (visible) shown += 1;
        }
        if (counter) {
            counter.textContent = `${shown} of ${rows.length} commands`;
        }
    }

    for (const btn of buttons) {
        btn.addEventListener('click', () => applyGroup(btn.getAttribute('data-group')));
    }

    applyGroup('all');
}

document.addEventListener('DOMContentLoaded', () => {
    initTabs('.viewer-tab', '.viewer-panel');
    initTabs('.demo-tab', '.demo-output-box');
    initCommandFilter();
});
