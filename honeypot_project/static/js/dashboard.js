
function updateClock() {
  const el = document.getElementById('clock');
  if (el) el.textContent = new Date().toLocaleTimeString('en-GB');
}
updateClock();
setInterval(updateClock, 1000);



function attackTag(type) {
  const label = (type || 'unknown').replace(/_/g, ' ');
  return `<span class="tag tag-${type}">${label}</span>`;
}


function scorePill(threat) {
  if (!threat) return '';
  return `<span class="score-pill score-${threat.level}">${threat.score}</span>`;
}


function formatTime(ts) {
  if (!ts) return '';
  return ts.slice(0, 19).replace('T', ' ');
}



function renderAttackList(attacks) {
  const el = document.getElementById('attack-list');
  if (!el) return;

  if (!attacks || attacks.length === 0) {
    el.innerHTML = '<div class="empty-state">Waiting for connections…</div>';
    return;
  }

  // Reverse so newest is at top
  const rows = attacks.slice().reverse().map(a => {
    const firstCred = a.login_attempts && a.login_attempts[0]
      ? `${a.login_attempts[0].username} / ${a.login_attempts[0].password}`
      : 'no credentials';

    const location = a.geo && a.geo.city
      ? `${a.geo.city}, ${a.geo.country}`
      : (a.geo && a.geo.country) || '?';

    const ts = formatTime(a.timestamp);

    return `
      <div class="log-row">
        <div class="log-ip">${a.ip || '?'}</div>
        <div class="log-detail">
          ${location}
          <small>${firstCred} &nbsp;·&nbsp; ${ts}</small>
        </div>
        ${attackTag(a.attack_type)}
        ${scorePill(a.threat)}
      </div>
    `;
  });

  el.innerHTML = rows.join('');
}



function renderTopIPs(topIPs) {
  const el = document.getElementById('top-ips');
  if (!el) return;

  if (!topIPs || topIPs.length === 0) {
    el.innerHTML = '<div class="empty-state">No data yet…</div>';
    return;
  }

  const maxCount = topIPs[0][1] || 1;

  const rows = topIPs.map(([ip, count], index) => {
    const barWidth = Math.round((count / maxCount) * 100);
    return `
      <div class="top-ip-row">
        <div class="top-ip-rank">${index + 1}</div>
        <div class="top-ip-addr">${ip}</div>
        <div class="bar-wrap">
          <div class="bar-fill" style="width: ${barWidth}%"></div>
        </div>
        <div class="top-ip-count">${count}</div>
      </div>
    `;
  });

  el.innerHTML = rows.join('');
}



function renderStats(stats) {
  const set = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val ?? 0;
  };

  set('s-total',    stats.total_attacks);
  set('s-brute',    stats.by_type?.brute_force);
  set('s-recon',    stats.by_type?.recon);
  set('s-malware',  stats.by_type?.malware_download);
  set('s-cmdexec',  stats.by_type?.command_execution);
  set('s-ips',      stats.unique_ips);
  set('s-critical', stats.critical_threats);
  set('s-bots',     stats.bots_detected);
}



async function refresh() {
  try {
    const [statsRes, attacksRes] = await Promise.all([
      fetch('/stats').then(r => r.json()),
      fetch('/attacks').then(r => r.json())
    ]);

    renderStats(statsRes);
    renderAttackList(attacksRes.attacks || []);
    renderTopIPs(statsRes.top_ips || []);

    // Update last-refresh timestamp in footer
    const lastUpdate = document.getElementById('last-update');
    if (lastUpdate) {
      lastUpdate.textContent = `Last update: ${new Date().toLocaleTimeString()}`;
    }

  } catch (err) {
    console.error('[Honeypot Dashboard] Refresh failed:', err);
  }
}

// Initial load + auto-refresh every 10 seconds
refresh();
setInterval(refresh, 10000);
