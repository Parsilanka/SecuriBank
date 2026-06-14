function severityClass(value) {
  return `severity-${String(value || "info").toLowerCase()}`;
}

function formatPayload(payload) {
  const text = String(payload || "");
  return text.length > 120 ? `${text.slice(0, 117)}...` : text;
}

function renderFeed(events) {
  const tbody = document.getElementById("event-feed");
  if (!tbody) return;
  tbody.innerHTML = "";
  events.forEach((event) => {
    const row = document.createElement("tr");
    row.dataset.eventId = event.id;
    row.className = severityClass(event.severity);
    row.innerHTML = `
      <td><span class="severity-badge ${severityClass(event.severity)}">${event.severity || "INFO"}</span></td>
      <td>${event.timestamp || ""}</td>
      <td>${event.type || ""}</td>
      <td>${event.source_ip || ""}</td>
      <td>${event.username || "anonymous"}</td>
      <td>${formatPayload(event.payload)}</td>
    `;
    row.addEventListener("click", () => {
      window.location.href = `/alert/${event.id}`;
    });
    tbody.appendChild(row);
  });
}

function renderStats(stats) {
  const mappings = {
    "total-events": stats.total_events,
    "critical-alerts": stats.critical_alerts,
    "blocked-ips": stats.blocked_ips,
    "active-incidents": stats.active_incidents,
  };
  Object.entries(mappings).forEach(([id, value]) => {
    const element = document.getElementById(id);
    if (element) element.textContent = String(value ?? 0);
  });

  const wafState = document.getElementById("waf-state");
  const honeypotState = document.getElementById("honeypot-state");
  if (wafState) wafState.textContent = stats.config && stats.config.waf_enabled ? "ON" : "OFF";
  if (honeypotState) honeypotState.textContent = stats.config && stats.config.honeypot_enabled ? "ON" : "OFF";

  const topIps = document.getElementById("top-ips");
  if (topIps) {
    topIps.innerHTML = (stats.top_attacking_ips || [])
      .map(([ip, count]) => `<li><span>${ip}</span><strong>${count}</strong></li>`)
      .join("");
  }

  const topUsers = document.getElementById("top-users");
  if (topUsers) {
    topUsers.innerHTML = (stats.top_targeted_usernames || [])
      .map(([username, count]) => `<li><span>${username}</span><strong>${count}</strong></li>`)
      .join("");
  }

  const severityGrid = document.getElementById("severity-grid");
  if (severityGrid && stats.severity_counts) {
    severityGrid.innerHTML = Object.entries(stats.severity_counts)
      .map(([key, value]) => `<div class="severity-card severity-${String(key).toLowerCase()}"><span>${key}</span><strong>${value}</strong></div>`)
      .join("");
  }
}

function severityColor(key) {
  const palette = {
    CRITICAL: "#ff4d4f",
    HIGH: "#ff9f43",
    MEDIUM: "#ffd84d",
    LOW: "#4da3ff",
    INFO: "#8b949e",
  };
  return palette[key] || palette.INFO;
}

function renderTimeline(stats) {
  const svg = document.getElementById("timeline-chart");
  if (!svg) return;
  const width = 960;
  const height = 260;
  const padding = 28;
  const chartHeight = 160;
  const data = stats.events_per_hour || [];
  const maxTotal = Math.max(1, ...data.map((item) => item.total || 0));
  const barWidth = (width - padding * 2) / data.length;

  const hours = data
    .map((item, index) => {
      const x = padding + index * barWidth + 4;
      const yBase = height - padding;
      const total = item.total || 0;
      const critical = item.CRITICAL || 0;
      const high = item.HIGH || 0;
      const medium = item.MEDIUM || 0;
      const low = item.LOW || 0;
      const info = item.INFO || 0;
      const segments = [
        [critical, "CRITICAL"],
        [high, "HIGH"],
        [medium, "MEDIUM"],
        [low, "LOW"],
        [info, "INFO"],
      ];
      let stackedHeight = 0;
      const bars = segments
        .filter(([count]) => count > 0)
        .map(([count, severity]) => {
          const segmentHeight = (count / maxTotal) * chartHeight;
          const rect = `<rect x="${x}" y="${yBase - stackedHeight - segmentHeight}" width="${Math.max(8, barWidth - 8)}" height="${segmentHeight}" rx="6" fill="${severityColor(severity)}"></rect>`;
          stackedHeight += segmentHeight;
          return rect;
        })
        .join("");
      return `
        <g>
          ${bars}
          <text x="${x}" y="${height - 6}" fill="#9ca3af" font-size="10">${item.hour}</text>
        </g>
      `;
    })
    .join("");

  svg.innerHTML = `
    <defs>
      <linearGradient id="timelineGlow" x1="0" x2="0" y1="0" y2="1">
        <stop offset="0%" stop-color="#00ff41" stop-opacity="0.55"></stop>
        <stop offset="100%" stop-color="#00ff41" stop-opacity="0.05"></stop>
      </linearGradient>
    </defs>
    <rect x="0" y="0" width="${width}" height="${height}" rx="20" fill="#0f172a" stroke="rgba(0,255,65,0.18)"></rect>
    <line x1="28" y1="20" x2="28" y2="${height - 28}" stroke="rgba(255,255,255,0.1)"></line>
    <line x1="28" y1="${height - 28}" x2="${width - 28}" y2="${height - 28}" stroke="rgba(255,255,255,0.1)"></line>
    ${hours}
  `;
}

async function postAction(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return response.json();
}

function wireContainment() {
  const statusBox = document.getElementById("containment-status");
  document.querySelectorAll("[data-action]").forEach((button) => {
    button.addEventListener("click", async () => {
      const action = button.dataset.action;
      try {
        let result;
        if (action === "block-ip") {
          const ip = document.getElementById("block-ip-input").value.trim();
          result = await postAction("/contain/block_ip", { ip });
        } else if (action === "lock-user") {
          const username = document.getElementById("lock-user-input").value.trim();
          result = await postAction("/contain/lock_user", { username });
        } else if (action === "clear-sessions") {
          result = await postAction("/contain/clear_sessions", {});
        } else if (action === "toggle-waf") {
          result = await postAction("/contain/toggle_waf", {});
        } else if (action === "toggle-honeypot") {
          result = await postAction("/contain/toggle_honeypot", {});
        }
        if (statusBox && result) {
          statusBox.textContent = result.message || `Action ${action} completed.`;
          if (typeof result.enabled === "boolean") {
            statusBox.textContent = `${action} -> ${result.enabled ? "ON" : "OFF"}`;
          }
        }
      } catch (error) {
        if (statusBox) statusBox.textContent = `Action failed: ${error.message}`;
      }
    });
  });
}

async function refreshDashboard() {
  try {
    const [eventsResponse, statsResponse] = await Promise.all([
      fetch("/api/events?limit=50"),
      fetch("/api/stats"),
    ]);
    const events = await eventsResponse.json();
    const stats = await statsResponse.json();
    renderFeed(events);
    renderStats(stats);
    renderTimeline(stats);
  } catch (error) {
    console.error("Unable to refresh SOC dashboard", error);
  }
}

wireContainment();
refreshDashboard();
setInterval(refreshDashboard, 3000);
