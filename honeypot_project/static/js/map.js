
const ATTACK_COLORS = {
  brute_force:       '#ff3b30',
  recon:             '#ffcc00',
  malware_download:  '#ff6b35',
  command_execution: '#00d9ff',
  unknown:           '#8b949e'
};


const map = L.map('map', {
  center: [20, 0],
  zoom: 2,
  zoomControl: true,
  attributionControl: true
});

L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
  attribution: '&copy; <a href="https://carto.com">CARTO</a> &copy; <a href="https://openstreetmap.org">OSM</a>',
  subdomains: 'abcd',
  maxZoom: 19
}).addTo(map);


// ── Custom Glowing Marker Icon ───────────────────────────────


function makeMarkerIcon(color) {
  return L.divIcon({
    className: '',   // No default leaflet styles
    html: `
      <div style="
        width: 12px;
        height: 12px;
        border-radius: 50%;
        background: ${color};
        box-shadow: 0 0 10px ${color}, 0 0 4px ${color};
        border: 1px solid rgba(255,255,255,0.25);
      "></div>
    `,
    iconSize: [12, 12],
    iconAnchor: [6, 6],
    popupAnchor: [0, -10]
  });
}



function buildPopupHTML(point) {
  const color    = ATTACK_COLORS[point.type] || '#8b949e';
  const typeLabel = (point.type || 'unknown').replace(/_/g, ' ').toUpperCase();
  const location = point.city ? `${point.city}, ${point.country}` : point.country || 'Unknown';
  const score    = point.score != null ? `${point.score}/100` : 'N/A';

  return `
    <div style="
      font-family: 'Share Tech Mono', monospace;
      font-size: 12px;
      background: #0d1117;
      color: #c9d1d9;
      padding: 10px 12px;
      min-width: 200px;
      line-height: 1.8;
    ">
      <div style="color: #00d9ff; font-size: 13px; margin-bottom: 4px;">
        ${point.ip}
      </div>
      <div>📍 ${location}</div>
      <div style="color: #586069;">ISP: ${point.isp || 'unknown'}</div>
      <div style="margin-top:6px;">
        Type: <span style="color:${color}; font-weight:bold;">${typeLabel}</span>
      </div>
      <div>Risk Score: <span style="color:${color};">${score}</span></div>
    </div>
  `;
}



let markerGroup = L.layerGroup().addTo(map);


async function loadAttackPoints() {
  const counterEl = document.getElementById('counter');

  try {
    const response = await fetch('/map');
    const data     = await response.json();
    const points   = data.points || [];

    // Clear existing markers
    markerGroup.clearLayers();

    if (points.length === 0) {
      if (counterEl) counterEl.textContent = 'No attack origins yet';
      return;
    }

    // Plot each unique attacker location
    points.forEach(point => {
      const color  = ATTACK_COLORS[point.type] || '#8b949e';
      const icon   = makeMarkerIcon(color);
      const marker = L.marker([point.lat, point.lon], { icon });

      marker.bindPopup(buildPopupHTML(point), {
        maxWidth: 240,
        className: 'honeypot-popup'
      });

      markerGroup.addLayer(marker);
    });

    // Update counter overlay
    if (counterEl) {
      counterEl.textContent = `${points.length} unique attack origin${points.length !== 1 ? 's' : ''} plotted`;
    }

    console.log(`[Map] Plotted ${points.length} attack origins`);

  } catch (err) {
    console.error('[Map] Failed to load attack points:', err);
    if (counterEl) counterEl.textContent = 'Error loading data — is honeypot running?';
  }
}

// Load on page start
loadAttackPoints();

// Auto-refresh every 30 seconds (pulls new data without full page reload)
setInterval(loadAttackPoints, 30000);
