(() => {
  'use strict';

  const state = {
    tab: 'dashboard',
    username: 'admin',
    totpEnabled: false,
    inbounds: [],
    inboundSearch: '',
    dashTimer: null,
    act: {
      hours: 24,
      client: '',
      search: '',
      action: '',
      hideNoise: true,
      subView: 'history',
      data: null,
    },
  };

  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n <= 0) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, v = n;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return `${i === 0 ? v : v.toFixed(v >= 100 ? 0 : 2)} ${u[i]}`;
  }

  function fmtUptime(sec) {
    const s = Math.floor(Number(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${s % 60}s`;
  }

  function fmtDateTime(tsSec) {
    if (!tsSec) return 'Never';
    return new Date(tsSec * 1000).toLocaleString(undefined, {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
    });
  }

  function toast(msg) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    $('toastBox').appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.json !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.json);
      delete opts.json;
    }
    const resp = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
    const ct = resp.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await resp.json() : await resp.text();
    if (resp.status === 401 && !path.includes('api/auth/login')) {
      showLogin();
      throw new Error('Session expired');
    }
    if (!resp.ok) {
      const err = new Error((data && data.detail) ? data.detail : `HTTP ${resp.status}`);
      err.data = data;
      throw err;
    }
    return data;
  }

  function openModal(html, wide = false) {
    const box = $('modalBox');
    box.classList.toggle('wide', wide);
    box.innerHTML = html;
    $('modalBg').classList.remove('hidden');
  }

  function closeModal() {
    $('modalBox').innerHTML = '';
    $('modalBg').classList.add('hidden');
  }

  $('modalBg').addEventListener('click', (e) => {
    if (e.target === $('modalBg')) closeModal();
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$('modalBg').classList.contains('hidden')) closeModal();
  });

  // Auth
  function showLogin() {
    $('appShell').classList.add('hidden');
    $('loginView').classList.remove('hidden');
  }

  function showApp() {
    $('loginView').classList.add('hidden');
    $('appShell').classList.remove('hidden');
    $('adminNameBadge').textContent = state.username;
    switchTab(state.tab);
    if (state.dashTimer) clearInterval(state.dashTimer);
    state.dashTimer = setInterval(() => {
      if ($('appShell').classList.contains('hidden')) return;
      if (state.tab === 'dashboard') refreshDashboardLive();
      else if (state.tab === 'activity' && state.act.subView === 'live') refreshActivityLive();
    }, 3000);
  }

  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('loginErr').classList.add('hidden');
    try {
      const res = await api('api/auth/login', {
        method: 'POST',
        json: {
          username: $('loginUser').value.trim(),
          password: $('loginPass').value,
          totpCode: $('loginTotp').value.trim(),
        },
      });
      state.username = res.username;
      $('loginPass').value = '';
      $('loginTotp').value = '';
      showApp();
    } catch (err) {
      if (err.data && err.data.requireTotp) {
        $('totpFieldWrap').classList.remove('hidden');
        $('loginTotp').focus();
      }
      $('loginErr').textContent = err.message;
      $('loginErr').classList.remove('hidden');
    }
  });

  $('logoutBtn').addEventListener('click', async () => {
    try { await api('api/auth/logout', { method: 'POST' }); } catch (_) {}
    showLogin();
  });

  $('mobileMenuBtn').addEventListener('click', () => {
    $('sidebar').classList.toggle('open');
  });

  $('quickAddInboundBtn').addEventListener('click', () => {
    if (state.tab !== 'inbounds') switchTab('inbounds');
    openInboundModal(null);
  });

  const tabTitles = {
    dashboard: 'System Overview & Xray Core',
    inbounds: 'Inbounds & Client Accounts',
    activity: 'Client Website / SNI Activity Analytics',
    routing: 'Routing Rules, DNS, Adblock & WARP',
    settings: 'Panel Settings, SSL, Telegram & 3x-ui Migration',
  };

  document.querySelectorAll('.nav-item[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      $('sidebar').classList.remove('open');
      switchTab(btn.dataset.tab);
    });
  });

  function switchTab(tab) {
    state.tab = tab;
    $('pageTitle').textContent = tabTitles[tab] || 'SPW X-UI';
    document.querySelectorAll('.nav-item[data-tab]').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tab);
    });
    if (tab === 'dashboard') renderDashboardSkeleton();
    else if (tab === 'inbounds') loadInboundsTab();
    else if (tab === 'activity') loadActivityTab();
    else if (tab === 'routing') loadRoutingTab();
    else if (tab === 'settings') loadSettingsTab();
  }

  function updateTopXrayPill(xr) {
    const pill = $('topXrayPill');
    if (xr.running) {
      pill.className = 'pill green';
      pill.textContent = `Xray ${xr.version} • Running`;
    } else if (!xr.binaryFound) {
      pill.className = 'pill amber';
      pill.textContent = 'Xray Core Not Installed';
    } else {
      pill.className = 'pill red';
      pill.textContent = 'Xray Stopped';
    }
  }

  // -----------------------
  // 1. DASHBOARD TAB
  // -----------------------
  function renderDashboardSkeleton() {
    $('pageBody').innerHTML = `
      <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px">
        <div>
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px">
            <strong style="font-size:17px">Xray-Core Engine</strong>
            <span id="dashXrayBadge" class="pill">Loading...</span>
          </div>
          <div id="dashXrayMeta" style="font-size:12.5px;color:var(--text-muted)">Checking process supervisor...</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button id="xrStartBtn" class="btn btn-emerald btn-sm">Start</button>
          <button id="xrRestartBtn" class="btn btn-primary btn-sm">Restart</button>
          <button id="xrStopBtn" class="btn btn-danger btn-sm">Stop</button>
          <button id="xrVersionBtn" class="btn btn-sm">Install / Switch Version</button>
          <button id="xrConfigBtn" class="btn btn-sm">Preview JSON</button>
          <button id="xrLogsBtn" class="btn btn-sm">Logs</button>
        </div>
      </div>

      <div class="grid-4">
        <div class="stat-card">
          <div class="stat-label"><span>CPU Load</span><span id="dCores">--</span></div>
          <div class="stat-val" id="dCpu">--%</div>
          <div class="bar-track"><div id="dCpuBar" class="bar-fill" style="width:0%"></div></div>
          <div id="dLoadAvg" style="font-size:11.5px;color:var(--text-dim);margin-top:7px">Load: --</div>
        </div>
        <div class="stat-card">
          <div class="stat-label"><span>Memory</span><span id="dSwap">Swap: --</span></div>
          <div class="stat-val" id="dMem">--</div>
          <div class="bar-track"><div id="dMemBar" class="bar-fill" style="width:0%"></div></div>
          <div id="dMemSub" style="font-size:11.5px;color:var(--text-dim);margin-top:7px">--</div>
        </div>
        <div class="stat-card">
          <div class="stat-label"><span>Live Network Speed</span><span id="dSockets">TCP/UDP: --</span></div>
          <div class="stat-val" id="dSpeed" style="font-size:18px">&darr; 0 B/s &bull; &uarr; 0 B/s</div>
          <div id="dNetTotals" style="font-size:11.5px;color:var(--text-dim);margin-top:12px">Total RX/TX: --</div>
        </div>
        <div class="stat-card">
          <div class="stat-label"><span>Active Clients &amp; Traffic</span><span id="dUptime">Up: --</span></div>
          <div class="stat-val" id="dClients">--</div>
          <div id="dTunnelTraffic" style="font-size:11.5px;color:#34d399;margin-top:12px;font-weight:600">Tunnel Total: --</div>
        </div>
      </div>
    `;

    $('xrStartBtn').onclick = async () => {
      try { await api('api/xray/start', { method: 'POST' }); toast('Xray started'); refreshDashboardLive(); }
      catch (e) { toast(e.message); }
    };
    $('xrRestartBtn').onclick = async () => {
      try { await api('api/xray/restart', { method: 'POST' }); toast('Xray restarted'); refreshDashboardLive(); }
      catch (e) { toast(e.message); }
    };
    $('xrStopBtn').onclick = async () => {
      try { await api('api/xray/stop', { method: 'POST' }); toast('Xray stopped'); refreshDashboardLive(); }
      catch (e) { toast(e.message); }
    };
    $('xrVersionBtn').onclick = openXrayVersionModal;
    $('xrConfigBtn').onclick = openXrayConfigPreview;
    $('xrLogsBtn').onclick = () => openXrayLogsModal('error');

    refreshDashboardLive();
  }

  async function refreshDashboardLive() {
    try {
      const d = await api('api/dashboard');
      updateTopXrayPill(d.xray);
      if (state.tab !== 'dashboard' || !$('dashXrayBadge')) return;

      const xr = d.xray;
      const sys = d.system;
      const tot = d.totals;

      $('dashXrayBadge').className = xr.running ? 'pill green' : (xr.binaryFound ? 'pill red' : 'pill amber');
      $('dashXrayBadge').textContent = xr.running ? `Running (PID ${xr.pid})` : (xr.binaryFound ? 'Stopped' : 'Binary Missing');
      $('dashXrayMeta').textContent = `Core Version: ${xr.version} • OS: ${sys.os}/${sys.arch}${xr.lastError ? ' • Last Error: ' + xr.lastError : ''}`;

      $('dCores').textContent = `${sys.cpuCores} Cores`;
      $('dCpu').textContent = `${sys.cpuPercent.toFixed(1)}%`;
      $('dCpuBar').style.width = `${Math.min(100, sys.cpuPercent)}%`;
      $('dLoadAvg').textContent = `Load Avg: ${sys.loadAvg.map((x) => x.toFixed(2)).join(' / ')}`;

      const memPct = sys.memTotal > 0 ? Math.min(100, (sys.memUsed / sys.memTotal) * 100) : 0;
      $('dMem').textContent = `${memPct.toFixed(1)}%`;
      $('dMemBar').style.width = `${memPct.toFixed(1)}%`;
      $('dMemSub').textContent = `${fmtBytes(sys.memUsed)} / ${fmtBytes(sys.memTotal)}`;
      $('dSwap').textContent = `Swap: ${fmtBytes(sys.swapUsed)}`;

      $('dSockets').textContent = `TCP ${sys.tcpCount} • UDP ${sys.udpCount}`;
      $('dSpeed').innerHTML = `&darr; ${fmtBytes(sys.netRxSpeedBps)}/s &bull; &uarr; ${fmtBytes(sys.netTxSpeedBps)}/s`;
      $('dNetTotals').textContent = `NIC Total: RX ${fmtBytes(sys.netRxBytes)} • TX ${fmtBytes(sys.netTxBytes)}`;

      $('dUptime').textContent = `Up ${fmtUptime(sys.uptimeSec)}`;
      $('dClients').innerHTML = `<span style="color:#34d399">${tot.onlineClients} online</span> <span style="font-size:14px;color:var(--text-muted)">/ ${tot.activeClients} enabled (${tot.activeInbounds} inbounds)</span>`;
      $('dTunnelTraffic').textContent = `Accounted: ↑ ${fmtBytes(tot.totalUp)} • ↓ ${fmtBytes(tot.totalDown)}`;
    } catch (_) {}
  }

  async function openXrayVersionModal() {
    openModal(`<h3>Xray-Core Version Manager</h3><p style="color:var(--text-muted)">Fetching official XTLS/Xray-core releases from GitHub...</p>`);
    let versions = ['latest'];
    try {
      const res = await api('api/xray/releases');
      if (res.versions && res.versions.length) versions = res.versions;
    } catch (_) {}

    openModal(`
      <h3 style="margin:0 0 8px">Install / Switch Xray-Core Version</h3>
      <p style="color:var(--text-muted);font-size:13px;margin:0 0 14px">Downloads Xray-core + <code>geoip.dat</code> + <code>geosite.dat</code> directly from official XTLS GitHub Releases and hot-restarts Xray.</p>
      <label class="label">Select Release Tag</label>
      <select id="xrVerSelect" class="input">
        <option value="latest">latest (Recommended)</option>
        ${versions.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join('')}
      </select>
      <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:18px">
        <button id="xrVerCancel" class="btn">Cancel</button>
        <button id="xrVerInstall" class="btn btn-primary">Download &amp; Install</button>
      </div>
    `);
    $('xrVerCancel').onclick = closeModal;
    $('xrVerInstall').onclick = async () => {
      const v = $('xrVerSelect').value;
      $('xrVerInstall').disabled = true;
      $('xrVerInstall').textContent = 'Downloading & Installing...';
      try {
        await api('api/xray/install', { method: 'POST', json: { version: v } });
        toast(`Installed Xray ${v}`);
        closeModal();
        refreshDashboardLive();
      } catch (e) {
        toast(e.message);
        $('xrVerInstall').disabled = false;
        $('xrVerInstall').textContent = 'Download & Install';
      }
    };
  }

  async function openXrayConfigPreview() {
    try {
      const res = await api('api/xray/config');
      openModal(`
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
          <h3 style="margin:0">Generated Xray config.json</h3>
          <div style="display:flex;gap:8px">
            <button id="copyCfgBtn" class="btn btn-primary btn-sm">Copy JSON</button>
            <button id="closeCfgBtn" class="btn btn-sm">&#10005;</button>
          </div>
        </div>
        <pre style="background:#070b14;border:1px solid var(--border);border-radius:10px;padding:14px;max-height:68vh;overflow:auto;font-size:12px;color:#93c5fd;margin:0">${esc(res.config)}</pre>
      `, true);
      $('closeCfgBtn').onclick = closeModal;
      $('copyCfgBtn').onclick = () => { navigator.clipboard.writeText(res.config); toast('Copied config.json'); };
    } catch (e) { toast(e.message); }
  }

  async function openXrayLogsModal(kind = 'error') {
    try {
      const res = await api(`api/xray/logs?type=${kind}`);
      openModal(`
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px">
          <div style="display:flex;gap:6px">
            <button id="logTabErr" class="btn btn-sm ${kind === 'error' ? 'btn-primary' : ''}">Error Log</button>
            <button id="logTabAcc" class="btn btn-sm ${kind === 'access' ? 'btn-primary' : ''}">Raw Access Log</button>
          </div>
          <button id="closeLogBtn" class="btn btn-sm">&#10005;</button>
        </div>
        <div style="font-size:11.5px;color:var(--text-dim);margin-bottom:8px">${esc(res.path)}</div>
        <pre style="background:#070b14;border:1px solid var(--border);border-radius:10px;padding:14px;max-height:66vh;overflow:auto;font-size:11.5px;color:#cbd5e1;margin:0">${esc((res.lines || []).join('\n') || '(Log is empty)')}</pre>
      `, true);
      $('closeLogBtn').onclick = closeModal;
      $('logTabErr').onclick = () => openXrayLogsModal('error');
      $('logTabAcc').onclick = () => openXrayLogsModal('access');
    } catch (e) { toast(e.message); }
  }

  // -----------------------
  // 2. INBOUNDS & CLIENTS TAB
  // -----------------------
  async function loadInboundsTab() {
    try {
      const res = await api('api/inbounds');
      state.inbounds = res.items || [];
      renderInboundsView();
    } catch (e) {
      $('pageBody').innerHTML = `<div class="card">${esc(e.message)}</div>`;
    }
  }

  function renderInboundsView() {
    const q = state.inboundSearch.toLowerCase();
    const list = state.inbounds.filter((ib) => {
      if (!q) return true;
      if ((ib.remark || '').toLowerCase().includes(q) || String(ib.port).includes(q) || ib.protocol.includes(q)) return true;
      return (ib.clientViews || []).some((c) => c.email.toLowerCase().includes(q) || (c.comment || '').toLowerCase().includes(q));
    });

    $('pageBody').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px;flex-wrap:wrap">
        <input id="ibSearchInput" class="input" style="max-width:320px" placeholder="Search inbound remark, port, or client email..." value="${esc(state.inboundSearch)}" />
        <div style="display:flex;gap:8px">
          <button id="addInboundMainBtn" class="btn btn-primary">+ Create Inbound</button>
        </div>
      </div>

      ${list.length === 0 ? `
        <div class="card" style="text-align:center;padding:50px 20px;color:var(--text-muted)">
          <div style="font-size:16px;font-weight:700;color:#fff;margin-bottom:6px">No Inbounds Configured Yet</div>
          <div style="margin-bottom:16px">Create a VLESS + XTLS-Reality, WS+TLS, Trojan, or Shadowsocks inbound in seconds, or import an existing <code>3x-ui</code> database from Settings.</div>
          <button id="emptyCreateIbBtn" class="btn btn-primary">+ Create First Inbound</button>
        </div>
      ` : list.map((ib) => renderInboundCard(ib)).join('')}
    `;

    $('ibSearchInput').oninput = (e) => {
      state.inboundSearch = e.target.value;
      const pos = e.target.selectionStart;
      renderInboundsView();
      const inp = $('ibSearchInput');
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    };
    $('addInboundMainBtn').onclick = () => openInboundModal(null);
    if ($('emptyCreateIbBtn')) $('emptyCreateIbBtn').onclick = () => openInboundModal(null);

    // Wire inbound buttons
    $('pageBody').querySelectorAll('[data-ib-add-client]').forEach((b) => {
      b.onclick = () => {
        const ib = state.inbounds.find((x) => x.id === Number(b.dataset.ibAddClient));
        if (ib) openClientModal(ib, null);
      };
    });
    $('pageBody').querySelectorAll('[data-ib-edit]').forEach((b) => {
      b.onclick = () => {
        const ib = state.inbounds.find((x) => x.id === Number(b.dataset.ibEdit));
        if (ib) openInboundModal(ib);
      };
    });
    $('pageBody').querySelectorAll('[data-ib-reset]').forEach((b) => {
      b.onclick = async () => {
        if (!confirm('Reset traffic counters for this inbound and all its clients?')) return;
        await api(`api/inbounds/${b.dataset.ibReset}/reset-traffic`, { method: 'POST' });
        toast('Traffic reset');
        loadInboundsTab();
      };
    });
    $('pageBody').querySelectorAll('[data-ib-del]').forEach((b) => {
      b.onclick = async () => {
        if (!confirm('Delete this inbound and all its clients?')) return;
        await api(`api/inbounds/${b.dataset.ibDel}`, { method: 'DELETE' });
        toast('Inbound deleted');
        loadInboundsTab();
      };
    });

    // Wire client buttons
    $('pageBody').querySelectorAll('[data-c-qr]').forEach((b) => {
      b.onclick = () => {
        const [ibId, cId] = b.dataset.cQr.split(':').map(Number);
        const ib = state.inbounds.find((x) => x.id === ibId);
        const cv = ib?.clientViews?.find((x) => x.id === cId);
        if (ib && cv) openClientQRModal(ib, cv);
      };
    });
    $('pageBody').querySelectorAll('[data-c-edit]').forEach((b) => {
      b.onclick = () => {
        const [ibId, cId] = b.dataset.cEdit.split(':').map(Number);
        const ib = state.inbounds.find((x) => x.id === ibId);
        const cv = ib?.clientViews?.find((x) => x.id === cId);
        if (ib && cv) openClientModal(ib, cv);
      };
    });
    $('pageBody').querySelectorAll('[data-c-reset]').forEach((b) => {
      b.onclick = async () => {
        await api(`api/clients/${b.dataset.cReset}/reset-traffic`, { method: 'POST' });
        toast('Client traffic reset');
        loadInboundsTab();
      };
    });
    $('pageBody').querySelectorAll('[data-c-del]').forEach((b) => {
      b.onclick = async () => {
        if (!confirm('Delete this client?')) return;
        await api(`api/clients/${b.dataset.cDel}`, { method: 'DELETE' });
        toast('Client deleted');
        loadInboundsTab();
      };
    });
  }

  function renderInboundCard(ib) {
    const cvs = ib.clientViews || [];
    const totalTraffic = cvs.reduce((acc, c) => acc + c.upBytes + c.downBytes, 0) || (ib.upBytes + ib.downBytes);
    const secClass = ib.stream.security === 'reality' ? 'green' : (ib.stream.security === 'tls' ? 'blue' : '');
    return `
      <div class="inbound-card">
        <div class="inbound-hdr">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
            <span class="pill ${ib.enable ? 'green' : 'red'}">${ib.enable ? 'Enabled' : 'Disabled'}</span>
            <strong style="font-size:15px">${esc(ib.remark || `Port ${ib.port}`)}</strong>
            <span class="pill purple">${esc(ib.protocol.toUpperCase())}</span>
            <span class="pill">:${ib.port}</span>
            <span class="pill">${esc((ib.stream.network || 'tcp').toUpperCase())}</span>
            ${ib.stream.security && ib.stream.security !== 'none' ? `<span class="pill ${secClass}">${esc(ib.stream.security.toUpperCase())}</span>` : ''}
            ${ib.sniffing?.enabled ? '<span class="pill blue">Sniffing</span>' : ''}
            <span style="color:var(--text-muted);font-size:12.5px">Traffic: <strong>${fmtBytes(totalTraffic)}</strong> &bull; ${cvs.length} client(s)</span>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            <button class="btn btn-primary btn-sm" data-ib-add-client="${ib.id}">+ Client</button>
            <button class="btn btn-sm" data-ib-edit="${ib.id}">Edit</button>
            <button class="btn btn-sm" data-ib-reset="${ib.id}">Reset Traffic</button>
            <button class="btn btn-danger btn-sm" data-ib-del="${ib.id}">Delete</button>
          </div>
        </div>
        ${cvs.length === 0 ? `<div style="padding:14px 18px;color:var(--text-dim);font-size:12.5px">No clients added to this inbound yet.</div>` : `
          <div class="table-wrap">
            <table class="tbl">
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Status</th>
                  <th>Traffic / Quota</th>
                  <th>Expiry</th>
                  <th style="text-align:right">Actions</th>
                </tr>
              </thead>
              <tbody>
                ${cvs.map((c) => {
                  const used = c.upBytes + c.downBytes;
                  const quotaStr = c.totalBytes > 0 ? `${fmtBytes(used)} / ${fmtBytes(c.totalBytes)}` : `${fmtBytes(used)} / ∞`;
                  let expStr = 'Unlimited';
                  if (c.expiryTime < 0) {
                    expStr = `${Math.round(Math.abs(c.expiryTime) / 86400000)}d after 1st use`;
                  } else if (c.expiryTime > 0) {
                    const remDays = Math.ceil((c.expiryTime - Date.now()) / 86400000);
                    expStr = remDays >= 0 ? `${remDays}d left` : 'Expired';
                  }
                  const online = c.onlineIps && c.onlineIps.length > 0;
                  return `
                    <tr>
                      <td>
                        <div style="font-weight:600">${esc(c.email)}</div>
                        ${c.comment ? `<div style="font-size:11.5px;color:var(--text-dim)">${esc(c.comment)}</div>` : ''}
                      </td>
                      <td>
                        ${!c.enable ? '<span class="pill red">Disabled</span>' : (online ? `<span class="pill green" title="${esc(c.onlineIps.join(', '))}">Online (${c.onlineIps.length} IP)</span>` : '<span class="pill">Idle</span>')}
                        ${c.limitIp > 0 ? `<span class="pill amber">Max ${c.limitIp} IP</span>` : ''}
                      </td>
                      <td style="font-size:12.5px">${esc(quotaStr)}</td>
                      <td style="font-size:12.5px;color:var(--text-muted)">${esc(expStr)}</td>
                      <td style="text-align:right;white-space:nowrap">
                        <button class="btn btn-emerald btn-sm" data-c-qr="${ib.id}:${c.id}">QR &amp; Links</button>
                        <button class="btn btn-sm" data-c-edit="${ib.id}:${c.id}">Edit</button>
                        <button class="btn btn-sm" data-c-reset="${c.id}" title="Reset traffic">&#8635;</button>
                        <button class="btn btn-danger btn-sm" data-c-del="${c.id}">&#10005;</button>
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        `}
      </div>
    `;
  }

  function openClientQRModal(ib, cv) {
    const shareQr = `api/qr?text=${encodeURIComponent(cv.shareUri)}`;
    const subQr = cv.subUrl ? `api/qr?text=${encodeURIComponent(cv.subUrl)}` : '';
    openModal(`
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
        <h3 style="margin:0">${esc(cv.email)} &mdash; Connection &amp; QR</h3>
        <button id="qrCloseBtn" class="btn btn-sm">&#10005;</button>
      </div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;text-align:center;margin-bottom:16px">
        <div style="background:#090f1d;border:1px solid var(--border);border-radius:12px;padding:14px">
          <div style="font-weight:700;font-size:12.5px;margin-bottom:10px">Direct Node QR (${esc(ib.protocol.toUpperCase())})</div>
          <img src="${shareQr}" alt="Node QR" style="width:185px;height:185px;border-radius:10px" />
        </div>
        ${subQr ? `
          <div style="background:#090f1d;border:1px solid var(--border);border-radius:12px;padding:14px">
            <div style="font-weight:700;font-size:12.5px;margin-bottom:10px">Unified Subscription QR</div>
            <img src="${subQr}" alt="Sub QR" style="width:185px;height:185px;border-radius:10px" />
          </div>
        ` : ''}
      </div>
      <label class="label">Direct Share URI</label>
      <div style="display:flex;gap:8px">
        <input class="input" value="${esc(cv.shareUri)}" readonly />
        <button id="copyShareUriBtn" class="btn btn-primary">Copy</button>
      </div>
      ${cv.subUrl ? `
        <label class="label">Multi-Client Subscription URLs (Auto-Detects App)</label>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px">
          <button id="copySubV2Btn" class="btn btn-emerald btn-sm">Copy V2Ray / Hiddify Sub</button>
          <button id="copySubClashBtn" class="btn btn-sm">Copy Clash Meta Sub</button>
          <button id="copySubSbBtn" class="btn btn-sm">Copy Sing-box Sub</button>
          <a href="${esc(cv.subUrl)}" target="_blank" rel="noopener" class="btn btn-sm" style="text-decoration:none">Open Portal Page</a>
        </div>
      ` : ''}
    `, true);
    $('qrCloseBtn').onclick = closeModal;
    $('copyShareUriBtn').onclick = () => { navigator.clipboard.writeText(cv.shareUri); toast('Direct URI copied'); };
    if (cv.subUrl) {
      $('copySubV2Btn').onclick = () => { navigator.clipboard.writeText(cv.subUrl); toast('Subscription URL copied'); };
      $('copySubClashBtn').onclick = () => { navigator.clipboard.writeText(cv.subUrl + '?format=clash'); toast('Clash Meta URL copied'); };
      $('copySubSbBtn').onclick = () => { navigator.clipboard.writeText(cv.subUrl + '?format=singbox'); toast('Sing-box URL copied'); };
    }
  }

  function openInboundModal(existing) {
    const isEdit = Boolean(existing);
    const ib = existing ? JSON.parse(JSON.stringify(existing)) : {
      remark: '',
      enable: true,
      listen: '',
      port: Math.floor(10000 + Math.random() * 45000),
      protocol: 'vless',
      totalBytes: 0,
      protocolSettings: { decryption: 'none', method: '2022-blake3-aes-256-gcm' },
      stream: {
        network: 'tcp',
        security: 'reality',
        realityDest: 'www.microsoft.com:443',
        realityServerNames: ['www.microsoft.com'],
        realityFingerprint: 'chrome',
        realityShortIds: ['1a2b3c4d'],
      },
      sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic', 'fakedns'] },
    };

    openModal(`
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <h3 style="margin:0">${isEdit ? 'Edit Inbound' : 'Create New Inbound'}</h3>
        <button id="ibModalClose" class="btn btn-sm">&#10005;</button>
      </div>
      ${!isEdit ? `
        <div class="preset-bar">
          <span style="font-size:11.5px;color:var(--text-dim);align-self:center;margin-right:4px">1-Click Presets:</span>
          <button type="button" class="btn btn-emerald btn-sm" data-preset="reality">VLESS + XTLS-Reality</button>
          <button type="button" class="btn btn-sm" data-preset="ws_tls">VLESS + WS + TLS (CDN)</button>
          <button type="button" class="btn btn-sm" data-preset="tcp_http">VLESS + TCP HTTP Host</button>
          <button type="button" class="btn btn-sm" data-preset="trojan">Trojan + TLS</button>
          <button type="button" class="btn btn-sm" data-preset="ss2022">Shadowsocks 2022</button>
        </div>
      ` : ''}
      <form id="ibForm">
        <div class="grid-2" style="grid-template-columns:1fr 120px 150px;gap:10px">
          <div>
            <label class="label" style="margin-top:0">Remark / Name</label>
            <input id="fIbRemark" class="input" placeholder="e.g. VIP Reality or D Zoom" value="${esc(ib.remark)}" />
          </div>
          <div>
            <label class="label" style="margin-top:0">Port</label>
            <input id="fIbPort" type="number" min="1" max="65535" class="input" value="${ib.port}" required />
          </div>
          <div>
            <label class="label" style="margin-top:0">Protocol</label>
            <select id="fIbProto" class="input">
              ${['vless', 'vmess', 'trojan', 'shadowsocks', 'mixed'].map((p) => `<option value="${p}" ${ib.protocol === p ? 'selected' : ''}>${p.toUpperCase()}</option>`).join('')}
            </select>
          </div>
        </div>

        <div id="ssSettingsBox" class="hidden" style="background:#090f1d;padding:12px;border-radius:10px;margin-top:12px;border:1px solid var(--border)">
          <div class="grid-2" style="gap:10px">
            <div>
              <label class="label" style="margin-top:0">Shadowsocks Cipher</label>
              <select id="fSsMethod" class="input">
                ${['2022-blake3-aes-256-gcm', '2022-blake3-aes-128-gcm', 'chacha20-ietf-poly1305', 'aes-256-gcm'].map((m) => `<option value="${m}" ${ib.protocolSettings?.method === m ? 'selected' : ''}>${m}</option>`).join('')}
              </select>
            </div>
            <div>
              <label class="label" style="margin-top:0">Server Key (for SS-2022)</label>
              <div style="display:flex;gap:6px">
                <input id="fSsPass" class="input" value="${esc(ib.protocolSettings?.password || '')}" />
                <button type="button" id="genSsKeyBtn" class="btn btn-sm">Gen</button>
              </div>
            </div>
          </div>
        </div>

        <div class="grid-2" style="grid-template-columns:1fr 1fr 1fr 110px;gap:10px;margin-top:6px">
          <div>
            <label class="label">Transport Network</label>
            <select id="fIbNet" class="input">
              ${['tcp', 'ws', 'grpc', 'httpupgrade', 'xhttp'].map((n) => `<option value="${n}" ${ib.stream.network === n ? 'selected' : ''}>${n.toUpperCase()}</option>`).join('')}
            </select>
          </div>
          <div>
            <label class="label">Security</label>
            <select id="fIbSec" class="input">
              ${['none', 'tls', 'reality'].map((s) => `<option value="${s}" ${ib.stream.security === s ? 'selected' : ''}>${s.toUpperCase()}</option>`).join('')}
            </select>
          </div>
          <div>
            <label class="label">External / Bug Host (Optional)</label>
            <input id="fIbExtHost" class="input" placeholder="cdn.domain.com" value="${esc(ib.stream.externalHost || '')}" />
          </div>
          <div>
            <label class="label">Public Port</label>
            <input id="fIbExtPort" type="number" class="input" placeholder="Auto" value="${ib.stream.externalPort || ''}" />
          </div>
        </div>

        <!-- Dynamic Transport Fields -->
        <div id="netFieldsBox" style="background:#090f1d;padding:12px;border-radius:10px;margin-top:12px;border:1px solid var(--border)"></div>

        <!-- Dynamic Security Fields -->
        <div id="secFieldsBox" style="background:#090f1d;padding:12px;border-radius:10px;margin-top:12px;border:1px solid var(--border)"></div>

        <div style="display:flex;gap:18px;align-items:center;margin-top:14px;flex-wrap:wrap">
          <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer">
            <input id="fIbEnable" type="checkbox" ${ib.enable ? 'checked' : ''} /> Inbound Enabled
          </label>
          <label style="display:inline-flex;align-items:center;gap:7px;cursor:pointer">
            <input id="fIbSniff" type="checkbox" ${ib.sniffing?.enabled !== false ? 'checked' : ''} /> Enable TLS/HTTP/QUIC Sniffing (Required for Website Tracker &amp; Domain Routing)
          </label>
        </div>

        ${!isEdit ? `
          <div style="background:rgba(59,130,246,0.08);border:1px solid rgba(59,130,246,0.25);padding:12px;border-radius:10px;margin-top:14px">
            <div style="font-weight:700;font-size:12.5px;margin-bottom:6px">Initial Client Account</div>
            <div class="grid-2" style="gap:10px">
              <div>
                <label class="label" style="margin-top:0">Client Email / Name</label>
                <input id="fFirstClientEmail" class="input" value="client-${Math.floor(100 + Math.random() * 900)}" required />
              </div>
              <div>
                <label class="label" style="margin-top:0">Data Quota (GB, 0 = Unlimited)</label>
                <input id="fFirstClientGB" type="number" min="0" step="0.5" class="input" value="0" />
              </div>
            </div>
          </div>
        ` : ''}

        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:18px">
          <button type="button" id="ibCancelBtn" class="btn">Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? 'Save &amp; Reload Xray' : 'Create Inbound'}</button>
        </div>
      </form>
    `, true);

    $('ibModalClose').onclick = closeModal;
    $('ibCancelBtn').onclick = closeModal;

    const refreshDynamicBoxes = () => {
      const proto = $('fIbProto').value;
      const net = $('fIbNet').value;
      const sec = $('fIbSec').value;

      $('ssSettingsBox').classList.toggle('hidden', proto !== 'shadowsocks');

      // Transport Box
      const nb = $('netFieldsBox');
      if (net === 'tcp') {
        nb.innerHTML = `
          <div class="grid-2" style="grid-template-columns:150px 1fr 140px;gap:10px">
            <div>
              <label class="label" style="margin-top:0">TCP Header Obfuscation</label>
              <select id="fTcpHdr" class="input">
                <option value="none" ${ib.stream.tcpHeaderType !== 'http' ? 'selected' : ''}>None (Raw TCP)</option>
                <option value="http" ${ib.stream.tcpHeaderType === 'http' ? 'selected' : ''}>HTTP Host Header</option>
              </select>
            </div>
            <div>
              <label class="label" style="margin-top:0">HTTP Host (e.g. zoom.us)</label>
              <input id="fTcpHost" class="input" value="${esc(ib.stream.tcpHost || '')}" placeholder="zoom.us" />
            </div>
            <div>
              <label class="label" style="margin-top:0">HTTP Path</label>
              <input id="fTcpPath" class="input" value="${esc(ib.stream.tcpPath || '/')}" />
            </div>
          </div>
        `;
      } else if (net === 'ws' || net === 'httpupgrade' || net === 'xhttp') {
        const pVal = ib.stream.wsPath || ib.stream.httpUpgradePath || ib.stream.xhttpPath || '/';
        const hVal = ib.stream.wsHost || ib.stream.httpUpgradeHost || ib.stream.xhttpHost || '';
        nb.innerHTML = `
          <div class="grid-2" style="gap:10px">
            <div>
              <label class="label" style="margin-top:0">${net.toUpperCase()} Path</label>
              <input id="fNetPath" class="input" value="${esc(pVal)}" placeholder="/" />
            </div>
            <div>
              <label class="label" style="margin-top:0">${net.toUpperCase()} Host Header</label>
              <input id="fNetHost" class="input" value="${esc(hVal)}" placeholder="zoom.us or yourdomain.com" />
            </div>
          </div>
        `;
      } else if (net === 'grpc') {
        nb.innerHTML = `
          <div class="grid-2" style="gap:10px;align-items:center">
            <div>
              <label class="label" style="margin-top:0">gRPC Service Name</label>
              <input id="fGrpcSvc" class="input" value="${esc(ib.stream.grpcServiceName || 'grpc')}" />
            </div>
            <label style="display:inline-flex;align-items:center;gap:7px;margin-top:16px">
              <input id="fGrpcMulti" type="checkbox" ${ib.stream.grpcMultiMode ? 'checked' : ''} /> gRPC MultiMode
            </label>
          </div>
        `;
      }

      // Security Box
      const sb = $('secFieldsBox');
      if (sec === 'none') {
        sb.classList.add('hidden');
        sb.innerHTML = '';
      } else if (sec === 'tls') {
        sb.classList.remove('hidden');
        sb.innerHTML = `
          <div class="grid-2" style="gap:10px">
            <div>
              <label class="label" style="margin-top:0">TLS ServerName (SNI)</label>
              <input id="fTlsSni" class="input" value="${esc(ib.stream.tlsServerName || '')}" placeholder="yourdomain.com" />
            </div>
            <div>
              <label class="label" style="margin-top:0">uTLS Client Fingerprint</label>
              <select id="fTlsFp" class="input">
                ${['chrome', 'firefox', 'safari', 'ios', 'edge', 'randomized'].map((fp) => `<option value="${fp}" ${(ib.stream.tlsFingerprint || 'chrome') === fp ? 'selected' : ''}>${fp}</option>`).join('')}
              </select>
            </div>
            <div>
              <label class="label">Certificate File Path (fullchain.pem)</label>
              <input id="fTlsCert" class="input" value="${esc(ib.stream.tlsCertFile || '')}" placeholder="/etc/spw-ui/certs/.../fullchain.pem" />
            </div>
            <div>
              <label class="label">Private Key Path (privkey.pem)</label>
              <input id="fTlsKey" class="input" value="${esc(ib.stream.tlsKeyFile || '')}" placeholder="/etc/spw-ui/certs/.../privkey.pem" />
            </div>
          </div>
        `;
      } else if (sec === 'reality') {
        sb.classList.remove('hidden');
        sb.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
            <strong style="font-size:12.5px;color:#34d399">XTLS-Reality Settings (Certificate-Free Camouflage)</strong>
            <button type="button" id="genRealityBtn" class="btn btn-emerald btn-sm">Generate X25519 Keys &amp; ShortID</button>
          </div>
          <div class="grid-2" style="gap:10px">
            <div>
              <label class="label" style="margin-top:0">Target Dest (Camouflage Site:Port)</label>
              <input id="fRlDest" class="input" value="${esc(ib.stream.realityDest || 'www.microsoft.com:443')}" />
            </div>
            <div>
              <label class="label" style="margin-top:0">ServerNames (comma-separated SNIs)</label>
              <input id="fRlSni" class="input" value="${esc((ib.stream.realityServerNames || ['www.microsoft.com']).join(','))}" />
            </div>
            <div>
              <label class="label">Private Key (X25519)</label>
              <input id="fRlPriv" class="input" value="${esc(ib.stream.realityPrivateKey || '')}" required />
            </div>
            <div>
              <label class="label">Public Key (X25519 for client links)</label>
              <input id="fRlPub" class="input" value="${esc(ib.stream.realityPublicKey || '')}" required />
            </div>
            <div>
              <label class="label">Short IDs (hex, comma-separated)</label>
              <input id="fRlSid" class="input" value="${esc((ib.stream.realityShortIds || ['1a2b3c4d']).join(','))}" />
            </div>
            <div>
              <label class="label">uTLS Fingerprint</label>
              <select id="fRlFp" class="input">
                ${['chrome', 'firefox', 'safari', 'ios', 'randomized'].map((fp) => `<option value="${fp}" ${(ib.stream.realityFingerprint || 'chrome') === fp ? 'selected' : ''}>${fp}</option>`).join('')}
              </select>
            </div>
          </div>
        `;
        $('genRealityBtn').onclick = async () => {
          const kp = await api('api/tools/reality-keys', { method: 'POST' });
          $('fRlPriv').value = kp.privateKey;
          $('fRlPub').value = kp.publicKey;
          $('fRlSid').value = kp.shortId;
          ib.stream.realityPrivateKey = kp.privateKey;
          ib.stream.realityPublicKey = kp.publicKey;
          ib.stream.realityShortIds = [kp.shortId];
        };
        if (!isEdit && !$('fRlPriv').value) {
          $('genRealityBtn').click();
        }
      }
    };

    $('fIbProto').onchange = refreshDynamicBoxes;
    $('fIbNet').onchange = refreshDynamicBoxes;
    $('fIbSec').onchange = refreshDynamicBoxes;
    $('genSsKeyBtn').onclick = async () => {
      const res = await api('api/tools/ss2022-key', { method: 'POST', json: { method: $('fSsMethod').value } });
      $('fSsPass').value = res.key;
    };

    document.querySelectorAll('[data-preset]').forEach((b) => {
      b.onclick = async () => {
        const p = b.dataset.preset;
        if (p === 'reality') {
          $('fIbProto').value = 'vless'; $('fIbNet').value = 'tcp'; $('fIbSec').value = 'reality';
        } else if (p === 'ws_tls') {
          $('fIbProto').value = 'vless'; $('fIbNet').value = 'ws'; $('fIbSec').value = 'tls';
        } else if (p === 'tcp_http') {
          $('fIbProto').value = 'vless'; $('fIbNet').value = 'tcp'; $('fIbSec').value = 'none';
          ib.stream.tcpHeaderType = 'http'; ib.stream.tcpHost = 'zoom.us';
        } else if (p === 'trojan') {
          $('fIbProto').value = 'trojan'; $('fIbNet').value = 'tcp'; $('fIbSec').value = 'tls';
        } else if (p === 'ss2022') {
          $('fIbProto').value = 'shadowsocks'; $('fIbNet').value = 'tcp'; $('fIbSec').value = 'none';
          const res = await api('api/tools/ss2022-key', { method: 'POST', json: { method: '2022-blake3-aes-256-gcm' } });
          ib.protocolSettings.password = res.key;
          $('fSsPass').value = res.key;
        }
        refreshDynamicBoxes();
      };
    });

    refreshDynamicBoxes();

    $('ibForm').onsubmit = async (e) => {
      e.preventDefault();
      const net = $('fIbNet').value;
      const sec = $('fIbSec').value;
      const proto = $('fIbProto').value;

      const payload = {
        remark: $('fIbRemark').value.trim(),
        enable: $('fIbEnable').checked,
        port: Number($('fIbPort').value),
        protocol: proto,
        protocolSettings: {
          decryption: 'none',
          method: $('fSsMethod').value,
          password: $('fSsPass').value.trim(),
        },
        stream: {
          network: net,
          security: sec,
          externalHost: $('fIbExtHost').value.trim(),
          externalPort: Number($('fIbExtPort').value || 0),
        },
        sniffing: {
          enabled: $('fIbSniff').checked,
          destOverride: ['http', 'tls', 'quic', 'fakedns'],
        },
      };

      if (net === 'tcp') {
        payload.stream.tcpHeaderType = $('fTcpHdr').value;
        payload.stream.tcpHost = $('fTcpHost').value.trim();
        payload.stream.tcpPath = $('fTcpPath').value.trim() || '/';
      } else if (net === 'ws') {
        payload.stream.wsPath = $('fNetPath').value.trim() || '/';
        payload.stream.wsHost = $('fNetHost').value.trim();
      } else if (net === 'httpupgrade') {
        payload.stream.httpUpgradePath = $('fNetPath').value.trim() || '/';
        payload.stream.httpUpgradeHost = $('fNetHost').value.trim();
      } else if (net === 'xhttp') {
        payload.stream.xhttpPath = $('fNetPath').value.trim() || '/';
        payload.stream.xhttpHost = $('fNetHost').value.trim();
      } else if (net === 'grpc') {
        payload.stream.grpcServiceName = $('fGrpcSvc').value.trim();
        payload.stream.grpcMultiMode = $('fGrpcMulti').checked;
      }

      if (sec === 'tls') {
        payload.stream.tlsServerName = $('fTlsSni').value.trim();
        payload.stream.tlsFingerprint = $('fTlsFp').value;
        payload.stream.tlsCertFile = $('fTlsCert').value.trim();
        payload.stream.tlsKeyFile = $('fTlsKey').value.trim();
      } else if (sec === 'reality') {
        payload.stream.realityDest = $('fRlDest').value.trim();
        payload.stream.realityServerNames = $('fRlSni').value.split(',').map((x) => x.trim()).filter(Boolean);
        payload.stream.realityPrivateKey = $('fRlPriv').value.trim();
        payload.stream.realityPublicKey = $('fRlPub').value.trim();
        payload.stream.realityShortIds = $('fRlSid').value.split(',').map((x) => x.trim());
        payload.stream.realityFingerprint = $('fRlFp').value;
      }

      if (!isEdit) {
        const gb = Number($('fFirstClientGB').value || 0);
        const ids = await api('api/tools/uuid', { method: 'POST' });
        let firstPass = ids.password;
        if (proto === 'shadowsocks' && payload.protocolSettings.method.startsWith('2022-')) {
          const sk = await api('api/tools/ss2022-key', { method: 'POST', json: { method: payload.protocolSettings.method } });
          firstPass = sk.key;
        }
        payload.clients = [{
          email: $('fFirstClientEmail').value.trim(),
          uuid: ids.uuid,
          password: firstPass,
          flow: (proto === 'vless' && net === 'tcp' && sec === 'reality') ? 'xtls-rprx-vision' : '',
          enable: true,
          totalBytes: Math.round(gb * 1024 * 1024 * 1024),
          subId: ids.subId,
        }];
      }

      try {
        if (isEdit) {
          await api(`api/inbounds/${ib.id}`, { method: 'PUT', json: payload });
          toast('Inbound updated & Xray reloaded');
        } else {
          await api('api/inbounds', { method: 'POST', json: payload });
          toast('Inbound created & Xray reloaded');
        }
        closeModal();
        loadInboundsTab();
      } catch (err) { toast(err.message); }
    };
  }

  async function openClientModal(ib, existing) {
    const isEdit = Boolean(existing);
    let defaults = existing ? JSON.parse(JSON.stringify(existing)) : null;
    if (!defaults) {
      const gen = await api('api/tools/uuid', { method: 'POST' });
      let pw = gen.password;
      if (ib.protocol === 'shadowsocks' && (ib.protocolSettings?.method || '').startsWith('2022-')) {
        const sk = await api('api/tools/ss2022-key', { method: 'POST', json: { method: ib.protocolSettings.method } });
        pw = sk.key;
      }
      defaults = {
        inboundId: ib.id,
        email: '',
        uuid: gen.uuid,
        password: pw,
        flow: (ib.protocol === 'vless' && ib.stream.network === 'tcp' && ib.stream.security === 'reality') ? 'xtls-rprx-vision' : '',
        enable: true,
        limitIp: 0,
        totalBytes: 0,
        expiryTime: 0,
        resetDays: 0,
        subId: gen.subId,
        tgId: '',
        comment: '',
      };
    }

    const quotaGB = defaults.totalBytes > 0 ? (defaults.totalBytes / (1024 ** 3)).toFixed(2).replace(/\.00$/, '') : '0';
    let expMode = 'none';
    let expDays = 30;
    let expDateVal = '';
    if (defaults.expiryTime < 0) {
      expMode = 'first_use';
      expDays = Math.max(1, Math.round(Math.abs(defaults.expiryTime) / 86400000));
    } else if (defaults.expiryTime > 0) {
      expMode = 'date';
      expDateVal = new Date(defaults.expiryTime).toISOString().slice(0, 16);
    }

    openModal(`
      <h3 style="margin:0 0 12px">${isEdit ? `Edit Client (${esc(defaults.email)})` : `Add Client to ${esc(ib.remark || ':' + ib.port)}`}</h3>
      <form id="clientForm">
        <div class="grid-2" style="gap:10px">
          <div>
            <label class="label" style="margin-top:0">Client Email / Identifier</label>
            <input id="cEmail" class="input" value="${esc(defaults.email)}" placeholder="e.g. Dasun or VIP-01" required autofocus />
          </div>
          <div>
            <label class="label" style="margin-top:0">Subscription ID (Share across inbounds to group)</label>
            <input id="cSubId" class="input" value="${esc(defaults.subId)}" />
          </div>
          <div>
            <label class="label">UUID / Username</label>
            <input id="cUuid" class="input" value="${esc(defaults.uuid)}" required />
          </div>
          <div>
            <label class="label">Password / Key (Trojan / SS / SOCKS)</label>
            <input id="cPass" class="input" value="${esc(defaults.password)}" />
          </div>
          <div>
            <label class="label">Data Quota (GB, 0 = Unlimited)</label>
            <input id="cQuotaGB" type="number" min="0" step="0.5" class="input" value="${esc(quotaGB)}" />
          </div>
          <div>
            <label class="label">Max Concurrent IPs (0 = Unlimited)</label>
            <input id="cLimitIp" type="number" min="0" class="input" value="${defaults.limitIp || 0}" />
          </div>
          <div>
            <label class="label">Expiry Mode</label>
            <select id="cExpMode" class="input">
              <option value="none" ${expMode === 'none' ? 'selected' : ''}>Never Expires</option>
              <option value="first_use" ${expMode === 'first_use' ? 'selected' : ''}>Days After First Connection</option>
              <option value="date" ${expMode === 'date' ? 'selected' : ''}>Fixed Calendar Date</option>
            </select>
          </div>
          <div id="cExpValueBox"></div>
          ${ib.protocol === 'vless' ? `
            <div>
              <label class="label">XTLS Flow</label>
              <select id="cFlow" class="input">
                <option value="" ${!defaults.flow ? 'selected' : ''}>None</option>
                <option value="xtls-rprx-vision" ${defaults.flow === 'xtls-rprx-vision' ? 'selected' : ''}>xtls-rprx-vision</option>
              </select>
            </div>
          ` : ''}
          <div>
            <label class="label">Auto-Reset Traffic Every N Days (0 = Off)</label>
            <input id="cResetDays" type="number" min="0" class="input" value="${defaults.resetDays || 0}" />
          </div>
        </div>
        <label class="label">Comment / Notes</label>
        <input id="cComment" class="input" value="${esc(defaults.comment)}" placeholder="Optional note" />
        <label style="display:inline-flex;align-items:center;gap:7px;margin-top:12px;cursor:pointer">
          <input id="cEnable" type="checkbox" ${defaults.enable ? 'checked' : ''} /> Account Enabled
        </label>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:18px">
          <button type="button" id="cCancel" class="btn">Cancel</button>
          <button type="submit" class="btn btn-primary">${isEdit ? 'Save Client' : 'Add Client'}</button>
        </div>
      </form>
    `, true);

    $('cCancel').onclick = closeModal;
    const renderExpInput = () => {
      const m = $('cExpMode').value;
      const box = $('cExpValueBox');
      if (m === 'none') {
        box.innerHTML = `<label class="label">Validity</label><input class="input" value="Unlimited" disabled />`;
      } else if (m === 'first_use') {
        box.innerHTML = `<label class="label">Duration (Days after 1st byte)</label><input id="cExpDays" type="number" min="1" class="input" value="${expDays}" />`;
      } else {
        box.innerHTML = `<label class="label">Expiration Date &amp; Time</label><input id="cExpDate" type="datetime-local" class="input" value="${esc(expDateVal)}" required />`;
      }
    };
    $('cExpMode').onchange = renderExpInput;
    renderExpInput();

    $('clientForm').onsubmit = async (e) => {
      e.preventDefault();
      let expiryTime = 0;
      const m = $('cExpMode').value;
      if (m === 'first_use') {
        expiryTime = -Math.max(1, Number($('cExpDays').value || 30)) * 86400000;
      } else if (m === 'date') {
        expiryTime = new Date($('cExpDate').value).getTime() || 0;
      }

      const payload = {
        inboundId: ib.id,
        email: $('cEmail').value.trim(),
        uuid: $('cUuid').value.trim(),
        password: $('cPass').value.trim(),
        flow: $('cFlow') ? $('cFlow').value : '',
        enable: $('cEnable').checked,
        limitIp: Number($('cLimitIp').value || 0),
        totalBytes: Math.round(Number($('cQuotaGB').value || 0) * (1024 ** 3)),
        expiryTime,
        resetDays: Number($('cResetDays').value || 0),
        subId: $('cSubId').value.trim(),
        comment: $('cComment').value.trim(),
      };

      try {
        if (isEdit) {
          await api(`api/clients/${defaults.id}`, { method: 'PUT', json: payload });
          toast('Client updated');
        } else {
          await api('api/clients', { method: 'POST', json: payload });
          toast('Client created');
        }
        closeModal();
        loadInboundsTab();
      } catch (err) { toast(err.message); }
    };
  }

  // -----------------------
  // 3. WEBSITE / SNI ACTIVITY ANALYTICS TAB
  // -----------------------
  async function loadActivityTab() {
    const a = state.act;
    const qs = new URLSearchParams({
      hours: String(a.hours),
      client: a.client,
      search: a.search,
      action: a.action,
      hide_noise: a.hideNoise ? '1' : '0',
    });
    try {
      a.data = await api(`api/activity/overview?${qs.toString()}`);
      renderActivityTab();
    } catch (e) {
      $('pageBody').innerHTML = `<div class="card">${esc(e.message)}</div>`;
    }
  }

  async function refreshActivityLive() {
    try {
      const qs = new URLSearchParams({
        client: state.act.client,
        hide_noise: state.act.hideNoise ? '1' : '0',
      });
      const res = await api(`api/activity/live?${qs.toString()}`);
      if (state.act.data) {
        state.act.data.liveFeed = res.items || [];
        renderActivityTableOnly();
      }
    } catch (_) {}
  }

  function renderActivityTab() {
    const a = state.act;
    const d = a.data;
    if (!d) return;
    const clients = d.clients || [];

    $('pageBody').innerHTML = `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:14px">
          <div>
            <strong style="font-size:16px">Native Client Website &amp; SNI Activity Tracker</strong>
            <div style="font-size:12.5px;color:var(--text-muted);margin-top:2px">
              ${d.storedHits.toLocaleString()} connections indexed (${d.retentionDays}-day retention) &bull; Active log: ${fmtBytes(d.accessLogBytes)}
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button id="actRefreshBtn" class="btn btn-sm">Refresh</button>
            <button id="actCsvBtn" class="btn btn-emerald btn-sm">Export CSV</button>
            <button id="actClearBtn" class="btn btn-danger btn-sm">Clear History</button>
          </div>
        </div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:10px;align-items:end">
          <div>
            <label class="label" style="margin-top:0">Client</label>
            <select id="actClientSel" class="input">
              <option value="">All Clients (${clients.length})</option>
              ${clients.map((c) => `<option value="${esc(c.client)}" ${a.client === c.client ? 'selected' : ''}>${esc(c.client)} (${c.uniqueSites} sites)</option>`).join('')}
            </select>
          </div>
          <div>
            <label class="label" style="margin-top:0">Time Window</label>
            <select id="actHoursSel" class="input">
              ${[[1, 'Last 1 Hour'], [6, 'Last 6 Hours'], [24, 'Last 24 Hours'], [168, 'Last 7 Days'], [720, 'Last 30 Days']].map(([h, lbl]) => `<option value="${h}" ${a.hours === h ? 'selected' : ''}>${lbl}</option>`).join('')}
            </select>
          </div>
          <div>
            <label class="label" style="margin-top:0">Status</label>
            <select id="actActionSel" class="input">
              <option value="" ${a.action === '' ? 'selected' : ''}>All Traffic</option>
              <option value="accepted" ${a.action === 'accepted' ? 'selected' : ''}>Allowed Only</option>
              <option value="blocked" ${a.action === 'blocked' ? 'selected' : ''}>Blocked Only</option>
            </select>
          </div>
          <div>
            <label class="label" style="margin-top:0">Search Website / IP</label>
            <input id="actSearchInp" class="input" placeholder="youtube, tiktok, facebook..." value="${esc(a.search)}" />
          </div>
          <label style="display:inline-flex;align-items:center;gap:7px;height:38px;cursor:pointer">
            <input id="actNoiseChk" type="checkbox" ${a.hideNoise ? 'checked' : ''} /> Hide DNS &amp; Pings
          </label>
        </div>
      </div>

      ${clients.length > 0 ? `
        <div class="clients-strip">
          ${clients.map((c) => `
            <div class="client-chip ${a.client === c.client ? 'active' : ''}" data-chip-client="${esc(c.client)}">
              <div style="display:flex;justify-content:space-between;align-items:center">
                <strong>${esc(c.client)}</strong>
                ${c.onlineIps.length ? `<span class="pill green">Online</span>` : `<span style="font-size:11px;color:var(--text-dim)">${esc(c.lastIp)}</span>`}
              </div>
              <div style="display:flex;justify-content:space-between;font-size:12px;color:var(--text-muted);margin-top:6px">
                <span style="color:#60a5fa;font-weight:600">${c.uniqueSites} sites</span>
                <span>${c.totalHits.toLocaleString()} hits</span>
              </div>
            </div>
          `).join('')}
        </div>
      ` : ''}

      <div class="activity-split">
        <div class="card" style="margin:0">
          <strong style="font-size:14.5px">Top Websites Ranking</strong>
          <div style="font-size:11.5px;color:var(--text-dim);margin:2px 0 12px">Click any domain to filter</div>
          ${(d.topDomains || []).length === 0 ? '<div style="color:var(--text-muted);padding:12px 0">No visits recorded yet.</div>' : d.topDomains.map((dom) => {
            const pct = Math.max(4, Math.round((dom.totalHits / Math.max(1, d.topDomains[0].totalHits)) * 100));
            return `
              <div style="padding:7px 8px;border-radius:8px;cursor:pointer;margin-bottom:4px" data-dom-pick="${esc(dom.rootDomain)}">
                <div style="display:flex;justify-content:space-between;font-size:12.5px">
                  <strong style="word-break:break-all">${esc(dom.rootDomain)}</strong>
                  <span style="color:var(--text-muted)">${dom.totalHits.toLocaleString()} &bull; ${dom.uniqueClients}c</span>
                </div>
                <div class="bar-track" style="height:5px;margin-top:5px"><div class="bar-fill" style="width:${pct}%"></div></div>
              </div>
            `;
          }).join('')}
        </div>

        <div class="card" style="margin:0">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;flex-wrap:wrap;gap:8px">
            <div style="display:flex;gap:6px">
              <button id="actSubHist" class="btn btn-sm ${a.subView === 'history' ? 'btn-primary' : ''}">Indexed History</button>
              <button id="actSubLive" class="btn btn-sm ${a.subView === 'live' ? 'btn-primary' : ''}">Live Real-Time Stream</button>
            </div>
            <span style="font-size:11.5px;color:var(--text-dim)">SNI/DNS domain visibility (HTTPS URL paths stay TLS-encrypted)</span>
          </div>
          <div id="actTableContainer" class="table-wrap"></div>
        </div>
      </div>
    `;

    renderActivityTableOnly();

    $('actRefreshBtn').onclick = loadActivityTab;
    $('actClientSel').onchange = (e) => { a.client = e.target.value; loadActivityTab(); };
    $('actHoursSel').onchange = (e) => { a.hours = Number(e.target.value); loadActivityTab(); };
    $('actActionSel').onchange = (e) => { a.action = e.target.value; loadActivityTab(); };
    $('actNoiseChk').onchange = (e) => { a.hideNoise = e.target.checked; loadActivityTab(); };
    $('actSubHist').onclick = () => { a.subView = 'history'; renderActivityTab(); };
    $('actSubLive').onclick = () => { a.subView = 'live'; renderActivityTab(); refreshActivityLive(); };

    let stmr = null;
    $('actSearchInp').oninput = (e) => {
      clearTimeout(stmr);
      stmr = setTimeout(() => { a.search = e.target.value.trim(); loadActivityTab(); }, 300);
    };

    $('pageBody').querySelectorAll('[data-chip-client]').forEach((el) => {
      el.onclick = () => { a.client = (a.client === el.dataset.chipClient) ? '' : el.dataset.chipClient; loadActivityTab(); };
    });
    $('pageBody').querySelectorAll('[data-dom-pick]').forEach((el) => {
      el.onclick = () => { a.search = (a.search === el.dataset.domPick) ? '' : el.dataset.domPick; loadActivityTab(); };
    });

    $('actCsvBtn').onclick = () => {
      const qs = new URLSearchParams({
        hours: String(a.hours),
        client: a.client,
        search: a.search,
        hide_noise: a.hideNoise ? '1' : '0',
      });
      window.location.href = `api/activity/export-csv?${qs.toString()}`;
    };

    $('actClearBtn').onclick = async () => {
      if (!confirm('Clear all stored website visit history from SQLite?')) return;
      await api('api/activity/clear', { method: 'POST' });
      toast('Activity history cleared');
      loadActivityTab();
    };
  }

  function renderActivityTableOnly() {
    const box = $('actTableContainer');
    if (!box || !state.act.data) return;
    const isLive = state.act.subView === 'live';
    const rows = isLive ? (state.act.data.liveFeed || []) : (state.act.data.history || []);
    if (rows.length === 0) {
      box.innerHTML = `<div style="padding:32px;text-align:center;color:var(--text-muted)">No matching traffic records yet.</div>`;
      return;
    }
    box.innerHTML = `
      <table class="tbl">
        <thead>
          <tr>
            <th>Time</th>
            <th>Client</th>
            <th>Website / Host</th>
            <th>${isLive ? 'Proto' : 'Hits'}</th>
            <th>Status</th>
            <th>Client IP</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map((r) => {
            const ts = isLive ? r.ts : r.lastTs;
            const port = isLive ? r.port : r.destPort;
            return `
              <tr>
                <td style="white-space:nowrap;font-size:12px;color:var(--text-muted)">${esc(fmtDateTime(ts))}</td>
                <td><span class="pill blue">${esc(r.client)}</span></td>
                <td style="word-break:break-all">
                  <strong>${esc(r.rootDomain)}</strong>
                  ${r.host !== r.rootDomain ? `<div style="font-size:11.5px;color:var(--text-dim)">${esc(r.host)}:${port}</div>` : `<span style="font-size:11.5px;color:var(--text-dim)">:${port}</span>`}
                </td>
                <td>${isLive ? esc(r.protocol.toUpperCase()) : r.hits}</td>
                <td>${r.action === 'blocked' ? '<span class="pill red">Blocked</span>' : '<span class="pill green">Allowed</span>'}</td>
                <td style="font-size:12px;color:var(--text-dim)">${esc(r.clientIp)}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    `;
  }

  // -----------------------
  // 4. ROUTING, DNS, ADBLOCK & WARP TAB
  // -----------------------
  async function loadRoutingTab() {
    try {
      const cfg = await api('api/settings/routing');
      $('pageBody').innerHTML = `
        <form id="routingForm">
          <div class="grid-2">
            <div class="card" style="margin:0">
              <h3 style="margin:0 0 12px">Traffic Protection &amp; DNS</h3>
              <div style="display:flex;flex-direction:column;gap:10px;margin-bottom:14px">
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                  <input id="rtAccessLog" type="checkbox" ${cfg.enableAccessLog ? 'checked' : ''} /> Enable Xray Access Log (Required for Website Tracker &amp; Online IPs)
                </label>
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                  <input id="rtDnsLog" type="checkbox" ${cfg.enableDnsLog ? 'checked' : ''} /> Enable Sniffer DNS Correlation Log
                </label>
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                  <input id="rtBlockBt" type="checkbox" ${cfg.blockBitTorrent ? 'checked' : ''} /> Block BitTorrent / P2P Traffic (Prevents VPS DMCA complaints)
                </label>
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                  <input id="rtBlockPriv" type="checkbox" ${cfg.blockPrivateIps ? 'checked' : ''} /> Block Private LAN IPs (<code>geoip:private</code> SSRF protection)
                </label>
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                  <input id="rtBlockAds" type="checkbox" ${cfg.blockAds ? 'checked' : ''} /> Block Ads &amp; Trackers (<code>geosite:category-ads-all</code>)
                </label>
              </div>
              <label class="label">DNS Servers (comma-separated)</label>
              <input id="rtDns" class="input" value="${esc((cfg.dnsServers || []).join(', '))}" placeholder="1.1.1.1, 8.8.8.8" />
              <label class="label">Custom Blocked Domains (comma-separated, e.g. geosite:category-porn, example.com)</label>
              <input id="rtBlockedDom" class="input" value="${esc((cfg.blockedDomains || []).join(', '))}" />
              <label class="label">Direct Outbound Domains (comma-separated)</label>
              <input id="rtDirectDom" class="input" value="${esc((cfg.directDomains || []).join(', '))}" />
            </div>

            <div class="card" style="margin:0">
              <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
                <h3 style="margin:0">Cloudflare WARP WireGuard Outbound</h3>
                <button type="button" id="genWgBtn" class="btn btn-sm">Gen WG Keypair</button>
              </div>
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin-bottom:10px">
                <input id="wpEnable" type="checkbox" ${cfg.warp?.enabled ? 'checked' : ''} /> Route Selected Domains Through Cloudflare WARP
              </label>
              <label class="label">WARP WireGuard Private Key</label>
              <input id="wpPriv" class="input" value="${esc(cfg.warp?.privateKey || '')}" placeholder="Base64 WireGuard secretKey" />
              <div class="grid-2" style="gap:10px">
                <div>
                  <label class="label">Peer Public Key</label>
                  <input id="wpPub" class="input" value="${esc(cfg.warp?.peerPublicKey || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=')}" />
                </div>
                <div>
                  <label class="label">Endpoint</label>
                  <input id="wpEnd" class="input" value="${esc(cfg.warp?.endpoint || 'engage.cloudflareclient.com:2408')}" />
                </div>
              </div>
              <label class="label">WARP Tunnel Address (IPv4 CIDR)</label>
              <input id="wpIpv4" class="input" value="${esc(cfg.warp?.ipv4 || '172.16.0.2/32')}" />
              <label class="label">Domains Routed via WARP (comma-separated)</label>
              <input id="wpDomains" class="input" value="${esc((cfg.warp?.domains || []).join(', '))}" placeholder="geosite:openai, geosite:netflix" />
              <label class="label">Advanced Custom Xray Rules (JSON Array, Optional)</label>
              <textarea id="rtCustomJson" class="input" rows="3" placeholder='[{"type":"field","domain":["example.org"],"outboundTag":"blocked"}]'>${esc(cfg.customRulesJson || '')}</textarea>
            </div>
          </div>
          <div style="margin-top:16px;display:flex;justify-content:flex-end">
            <button type="submit" class="btn btn-primary">Save Routing &amp; Restart Xray</button>
          </div>
        </form>
      `;

      $('genWgBtn').onclick = async () => {
        const kp = await api('api/tools/wireguard-keys', { method: 'POST' });
        $('wpPriv').value = kp.privateKey;
        toast('Generated WireGuard keypair');
      };

      const splitCSV = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
      $('routingForm').onsubmit = async (e) => {
        e.preventDefault();
        const payload = {
          logLevel: cfg.logLevel || 'warning',
          enableAccessLog: $('rtAccessLog').checked,
          enableDnsLog: $('rtDnsLog').checked,
          dnsServers: splitCSV($('rtDns').value),
          blockBitTorrent: $('rtBlockBt').checked,
          blockPrivateIps: $('rtBlockPriv').checked,
          blockAds: $('rtBlockAds').checked,
          blockedDomains: splitCSV($('rtBlockedDom').value),
          directDomains: splitCSV($('rtDirectDom').value),
          customRulesJson: $('rtCustomJson').value.trim(),
          warp: {
            enabled: $('wpEnable').checked,
            privateKey: $('wpPriv').value.trim(),
            peerPublicKey: $('wpPub').value.trim(),
            endpoint: $('wpEnd').value.trim(),
            ipv4: $('wpIpv4').value.trim(),
            domains: splitCSV($('wpDomains').value),
          },
        };
        try {
          await api('api/settings/routing', { method: 'POST', json: payload });
          toast('Routing saved & Xray restarted');
        } catch (err) { toast(err.message); }
      };
    } catch (e) {
      $('pageBody').innerHTML = `<div class="card">${esc(e.message)}</div>`;
    }
  }

  // -----------------------
  // 5. SETTINGS, SSL, 2FA, TELEGRAM & 3X-UI MIGRATION TAB
  // -----------------------
  async function loadSettingsTab() {
    try {
      const [panelCfg, tgCfg, sslInfo, authSt] = await Promise.all([
        api('api/settings/panel'),
        api('api/settings/telegram'),
        api('api/ssl/status'),
        api('api/auth/status'),
      ]);
      state.totpEnabled = authSt.totpEnabled;

      $('pageBody').innerHTML = `
        <div class="grid-2">
          <!-- Panel HTTP/TLS Config -->
          <form id="panelCfgForm" class="card" style="margin:0">
            <h3 style="margin:0 0 10px">Panel Network &amp; Subscription URLs</h3>
            <div class="grid-2" style="gap:10px">
              <div>
                <label class="label" style="margin-top:0">Listen IP</label>
                <input id="pListenIp" class="input" value="${esc(panelCfg.listenIp)}" />
              </div>
              <div>
                <label class="label" style="margin-top:0">Listen Port</label>
                <input id="pListenPort" type="number" class="input" value="${panelCfg.listenPort}" required />
              </div>
              <div>
                <label class="label">Secret Web BasePath</label>
                <input id="pBasePath" class="input" value="${esc(panelCfg.basePath)}" placeholder="/ or /spwsecret/" />
              </div>
              <div>
                <label class="label">Activity Retention (Days)</label>
                <input id="pRetain" type="number" min="1" max="365" class="input" value="${panelCfg.activityRetainDays || 30}" />
              </div>
            </div>
            <label class="label">Public Subscription Base URL Override (Optional, e.g. https://sub.yourdomain.com:2053)</label>
            <input id="pSubBase" class="input" value="${esc(panelCfg.publicSubBaseUrl || '')}" />
            <div class="grid-2" style="gap:10px">
              <div>
                <label class="label">Panel TLS Certificate Path</label>
                <input id="pCert" class="input" value="${esc(panelCfg.certFile || '')}" />
              </div>
              <div>
                <label class="label">Panel TLS Key Path</label>
                <input id="pKey" class="input" value="${esc(panelCfg.keyFile || '')}" />
              </div>
            </div>
            <button type="submit" class="btn btn-primary" style="margin-top:14px">Save Panel Settings</button>
          </form>

          <!-- SSL Certificate Manager -->
          <div class="card" style="margin:0">
            <h3 style="margin:0 0 8px">Automated SSL Certificate Manager</h3>
            <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:12px">
              ${sslInfo.exists
                ? `Active Cert: <strong>${esc(sslInfo.subject)}</strong> (${esc(sslInfo.issuer)}) &bull; <span style="color:#34d399">${sslInfo.daysRemaining} days left</span>`
                : 'No panel TLS certificate configured yet (running HTTP).'}
            </div>
            <label class="label" style="margin-top:0">Domain Name (or Server IP for Self-Signed)</label>
            <input id="sslDomain" class="input" placeholder="panel.yourdomain.com" />
            <div class="grid-2" style="gap:10px">
              <div>
                <label class="label">ACME Email (Let's Encrypt)</label>
                <input id="sslEmail" class="input" placeholder="admin@yourdomain.com" />
              </div>
              <div>
                <label class="label">Cloudflare DNS Token (Optional, bypasses port 80)</label>
                <input id="sslCfToken" type="password" class="input" placeholder="Leave blank for HTTP-80 standalone" />
              </div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:14px">
              <button id="issueLeBtn" class="btn btn-primary">Issue Let's Encrypt SSL</button>
              <button id="issueSelfBtn" class="btn">Generate 10-Year Self-Signed SSL</button>
            </div>
          </div>

          <!-- Admin Credentials & 2FA -->
          <div class="card" style="margin:0">
            <h3 style="margin:0 0 10px">Admin Account &amp; 2FA Authenticator</h3>
            <form id="pwForm">
              <div class="grid-2" style="gap:10px">
                <div>
                  <label class="label" style="margin-top:0">New Username</label>
                  <input id="pwUser" class="input" value="${esc(state.username)}" required />
                </div>
                <div>
                  <label class="label" style="margin-top:0">Current Password</label>
                  <input id="pwCur" type="password" class="input" required />
                </div>
              </div>
              <label class="label">New Password</label>
              <input id="pwNew" type="password" class="input" minlength="6" required />
              <div style="display:flex;justify-content:space-between;align-items:center;margin-top:14px;flex-wrap:wrap;gap:8px">
                <button type="submit" class="btn btn-primary">Update Credentials</button>
                <button type="button" id="totpManageBtn" class="btn ${state.totpEnabled ? 'btn-danger' : 'btn-emerald'}">
                  ${state.totpEnabled ? 'Disable 2FA Authenticator' : 'Enable 2FA Authenticator'}
                </button>
              </div>
            </form>
          </div>

          <!-- Telegram Bot & 3x-ui Migration -->
          <div class="card" style="margin:0">
            <h3 style="margin:0 0 10px">Telegram Bot &amp; 3x-ui Database Migration</h3>
            <form id="tgForm">
              <div class="grid-2" style="gap:10px">
                <div>
                  <label class="label" style="margin-top:0">Telegram Bot Token</label>
                  <input id="tgToken" type="password" class="input" value="${esc(tgCfg.botToken || '')}" placeholder="123456:ABC-DEF..." />
                </div>
                <div>
                  <label class="label" style="margin-top:0">Admin Chat ID</label>
                  <input id="tgChat" class="input" value="${esc(tgCfg.adminChatId || '')}" placeholder="123456789" />
                </div>
              </div>
              <div style="display:flex;gap:14px;flex-wrap:wrap;margin:10px 0">
                <label style="display:inline-flex;align-items:center;gap:6px"><input id="tgEn" type="checkbox" ${tgCfg.enabled ? 'checked' : ''} /> Enabled</label>
                <label style="display:inline-flex;align-items:center;gap:6px"><input id="tgLogin" type="checkbox" ${tgCfg.notifyLogin ? 'checked' : ''} /> Login Alerts</label>
                <label style="display:inline-flex;align-items:center;gap:6px"><input id="tgQuota" type="checkbox" ${tgCfg.notifyQuotaExpiry ? 'checked' : ''} /> Quota Alerts</label>
              </div>
              <label class="label">Auto-Backup DB to Telegram Every N Hours (0 = Off)</label>
              <input id="tgHours" type="number" min="0" class="input" value="${tgCfg.dailyBackupHours || 0}" />
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
                <button type="submit" class="btn btn-primary btn-sm">Save Telegram</button>
                <button type="button" id="tgTestBtn" class="btn btn-sm">Send Test</button>
                <button type="button" id="tgBackupNowBtn" class="btn btn-sm">Send DB to Telegram</button>
              </div>
            </form>

            <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);display:flex;gap:8px;flex-wrap:wrap;align-items:center">
              <a href="api/backup/download" class="btn btn-sm" style="text-decoration:none">Download .db Backup</a>
              <input id="import3xuiInput" type="file" accept=".db,.sqlite" class="hidden" />
              <button type="button" id="import3xuiBtn" class="btn btn-emerald btn-sm">1-Click Import 3x-ui (x-ui.db)</button>
            </div>
          </div>
        </div>
      `;

      $('panelCfgForm').onsubmit = async (e) => {
        e.preventDefault();
        const oldBase = panelCfg.basePath;
        const res = await api('api/settings/panel', {
          method: 'POST',
          json: {
            listenIp: $('pListenIp').value.trim(),
            listenPort: Number($('pListenPort').value),
            basePath: $('pBasePath').value.trim(),
            publicSubBaseUrl: $('pSubBase').value.trim(),
            certFile: $('pCert').value.trim(),
            keyFile: $('pKey').value.trim(),
            activityRetainDays: Number($('pRetain').value || 30),
            subPath: panelCfg.subPath || '/sub/',
            sessionTtlHours: panelCfg.sessionTtlHours || 168,
          },
        });
        toast(res.note || 'Panel settings saved');
        if (res.basePath && res.basePath !== oldBase) {
          setTimeout(() => { window.location.href = res.basePath; }, 900);
        }
      };

      $('issueSelfBtn').onclick = async () => {
        try {
          const res = await api('api/ssl/self-signed', {
            method: 'POST',
            json: { domain: $('sslDomain').value.trim() || window.location.hostname, applyToPanel: true },
          });
          toast(`Self-signed SSL created: ${res.certFile}`);
          loadSettingsTab();
        } catch (err) { toast(err.message); }
      };

      $('issueLeBtn').onclick = async () => {
        const dom = $('sslDomain').value.trim();
        if (!dom) return toast('Enter a domain name first');
        $('issueLeBtn').disabled = true;
        $('issueLeBtn').textContent = 'Issuing via Let\'s Encrypt...';
        try {
          const res = await api('api/ssl/letsencrypt', {
            method: 'POST',
            json: { domain: dom, email: $('sslEmail').value.trim(), cfToken: $('sslCfToken').value.trim(), applyToPanel: true },
          });
          toast(`Let's Encrypt cert installed: ${res.certFile}`);
          loadSettingsTab();
        } catch (err) {
          toast(err.message);
          $('issueLeBtn').disabled = false;
          $('issueLeBtn').textContent = 'Issue Let\'s Encrypt SSL';
        }
      };

      $('pwForm').onsubmit = async (e) => {
        e.preventDefault();
        try {
          const res = await api('api/auth/password', {
            method: 'POST',
            json: {
              newUsername: $('pwUser').value.trim(),
              currentPassword: $('pwCur').value,
              newPassword: $('pwNew').value,
            },
          });
          state.username = res.username;
          $('adminNameBadge').textContent = res.username;
          $('pwCur').value = '';
          $('pwNew').value = '';
          toast('Admin credentials updated');
        } catch (err) { toast(err.message); }
      };

      $('totpManageBtn').onclick = async () => {
        if (state.totpEnabled) {
          const pw = prompt('Enter your admin password to disable 2FA:');
          if (!pw) return;
          try {
            await api('api/auth/totp/disable', { method: 'POST', json: { password: pw } });
            toast('2FA disabled');
            loadSettingsTab();
          } catch (err) { toast(err.message); }
        } else {
          const setup = await api('api/auth/totp/setup', { method: 'POST' });
          openModal(`
            <h3 style="margin:0 0 8px">Set Up 2FA Authenticator</h3>
            <p style="color:var(--text-muted);font-size:13px;margin:0 0 12px">Scan with Google Authenticator, Authy, 1Password, or Bitwarden:</p>
            <div style="text-align:center;margin-bottom:12px">
              <img src="api/qr?text=${encodeURIComponent(setup.uri)}" alt="2FA QR" style="width:180px;height:180px;border-radius:10px" />
              <div style="font-size:12px;color:var(--text-muted);margin-top:6px">Manual Secret: <code>${esc(setup.secret)}</code></div>
            </div>
            <label class="label">Enter 6-Digit Code from App</label>
            <input id="totpVerifyCode" class="input" maxlength="6" placeholder="123456" />
            <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px">
              <button id="totpCancel" class="btn">Cancel</button>
              <button id="totpConfirm" class="btn btn-primary">Verify &amp; Enable 2FA</button>
            </div>
          `);
          $('totpCancel').onclick = closeModal;
          $('totpConfirm').onclick = async () => {
            try {
              await api('api/auth/totp/enable', { method: 'POST', json: { code: $('totpVerifyCode').value.trim() } });
              toast('2FA Authenticator enabled!');
              closeModal();
              loadSettingsTab();
            } catch (err) { toast(err.message); }
          };
        }
      };

      $('tgForm').onsubmit = async (e) => {
        e.preventDefault();
        await api('api/settings/telegram', {
          method: 'POST',
          json: {
            enabled: $('tgEn').checked,
            botToken: $('tgToken').value.trim(),
            adminChatId: $('tgChat').value.trim(),
            notifyLogin: $('tgLogin').checked,
            notifyQuotaExpiry: $('tgQuota').checked,
            dailyBackupHours: Number($('tgHours').value || 0),
          },
        });
        toast('Telegram settings saved');
      };

      $('tgTestBtn').onclick = async () => {
        try { await api('api/telegram/test', { method: 'POST' }); toast('Telegram test message sent!'); }
        catch (err) { toast(err.message); }
      };

      $('tgBackupNowBtn').onclick = async () => {
        try { await api('api/telegram/backup', { method: 'POST' }); toast('Database backup sent to Telegram!'); }
        catch (err) { toast(err.message); }
      };

      $('import3xuiBtn').onclick = () => $('import3xuiInput').click();
      $('import3xuiInput').onchange = async (e) => {
        const f = e.target.files?.[0];
        if (!f) return;
        const fd = new FormData();
        fd.append('db', f);
        toast('Importing 3x-ui database...');
        try {
          const res = await api('api/backup/import-3xui', { method: 'POST', body: fd });
          const s = res.summary;
          toast(`Imported ${s.inboundsImported} inbound(s) & ${s.clientsImported} client(s)!`);
          switchTab('inbounds');
        } catch (err) { toast(err.message); }
      };
    } catch (e) {
      $('pageBody').innerHTML = `<div class="card">${esc(e.message)}</div>`;
    }
  }

  // Boot
  (async () => {
    try {
      const st = await api('api/auth/status');
      $('panelVersionText').textContent = `v${st.version || '1.0.0'}`;
      if (st.authenticated) {
        state.username = st.username;
        state.totpEnabled = st.totpEnabled;
        showApp();
      } else {
        showLogin();
      }
    } catch (_) {
      showLogin();
    }
  })();
})();
