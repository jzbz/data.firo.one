// data.firo.one — Zero-bundler native ES module enhancements:
// theme toggle, live /ws indicator, map mount, and interactive tools forms.

// 1. Dark / light theme toggle
const themeBtn = document.querySelector('[data-theme-toggle]');
function syncThemeGlyph() {
  if (!themeBtn) return;
  const light = document.documentElement.dataset.theme === 'light';
  themeBtn.textContent = light ? '☀' : '☾';
}
syncThemeGlyph();
if (themeBtn) {
  themeBtn.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('theme', next); } catch (_) {}
    syncThemeGlyph();
    window.dispatchEvent(new CustomEvent('firo:theme', { detail: next }));
  });
}

// 2. Mount world map when present
const mapEl = document.getElementById('world-map');
const mapDataEl = document.getElementById('world-map-data');
if (mapEl && mapDataEl && window.FiroWorldMap) {
  try {
    const nodes = JSON.parse(mapDataEl.textContent || '[]');
    window.FiroWorldMap.mount(mapEl, nodes);
  } catch (err) {
    console.error('Failed mounting world map:', err);
  }
}

// 3. Live WebSocket feed (/ws) — updates live status pill & soft-refreshes mempool/dashboard
const liveLabel = document.querySelector('[data-ws-label]');
function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws`);
  ws.addEventListener('open', () => {
    if (liveLabel) liveLabel.textContent = 'Live';
  });
  ws.addEventListener('message', (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'new_block' && liveLabel) {
        liveLabel.textContent = `Block #${Number(msg.height).toLocaleString('en-US')}`;
      } else if (msg.type === 'chain_lock' && liveLabel) {
        liveLabel.textContent = `ChainLock #${Number(msg.height).toLocaleString('en-US')}`;
      }
    } catch (_) {}
  });
  ws.addEventListener('close', () => {
    if (liveLabel) liveLabel.textContent = 'Reconnecting…';
    setTimeout(connectWs, 5000);
  });
}
if (liveLabel && typeof WebSocket !== 'undefined') {
  connectWs();
}

// 4. Interactive Tools page forms (raw tx decode, broadcast, verify message)
function wireJsonForm(formId, outId, endpoint) {
  const form = document.getElementById(formId);
  const out = document.getElementById(outId);
  if (!form || !out) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    out.hidden = false;
    out.textContent = 'Working…';
    const body = Object.fromEntries(new FormData(form).entries());
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await resp.json();
      out.textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      out.textContent = `Request failed: ${err}`;
    }
  });
}
wireJsonForm('tool-decode-form', 'tool-decode-out', '/api/v1/tools/decode');
wireJsonForm('tool-broadcast-form', 'tool-broadcast-out', '/api/v1/tools/broadcast');
wireJsonForm('tool-verify-form', 'tool-verify-out', '/api/v1/tools/verify-message');
