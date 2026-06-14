function renderBranchActivity(summary) {
  const feed = document.getElementById("branch-activity-feed");
  const notices = document.getElementById("branch-notices");
  const alerts = document.getElementById("customer-alerts");
  const updated = document.getElementById("branch-updated");
  const pendingTransfers = document.getElementById("pending-transfers");
  const branchQueue = document.getElementById("branch-queue");
  const cardSwipes = document.getElementById("card-swipes");

  if (updated) updated.textContent = `Updated ${summary.timestamp || "now"}`;
  if (pendingTransfers) pendingTransfers.textContent = String(summary.pending_transfers ?? 0);
  if (branchQueue) branchQueue.textContent = String(summary.branch_queue ?? 0);
  if (cardSwipes) cardSwipes.textContent = String(summary.card_swipes ?? 0);

  if (notices && Array.isArray(summary.notices)) {
    notices.innerHTML = summary.notices.map((notice) => `<div class="notice-pill">${notice}</div>`).join("");
  }

  if (feed && Array.isArray(summary.activities)) {
    feed.innerHTML = summary.activities
      .map(
        (item) => `
          <li class="activity-item severity-${String(item.severity || "low").toLowerCase()}">
            <span class="activity-time">${item.time || ""}</span>
            <div>
              <strong>${item.headline || "Activity"}</strong>
              <p>${item.details || ""}</p>
            </div>
          </li>
        `,
      )
      .join("");
  }

  if (alerts && Array.isArray(summary.alerts)) {
    alerts.innerHTML = summary.alerts.map((alert) => `<div class="alert-chip">${alert}</div>`).join("");
  }
}

async function refreshBranchActivity() {
  try {
    const response = await fetch("/api/bank/activity", { cache: "no-store" });
    const summary = await response.json();
    renderBranchActivity(summary);
  } catch (error) {
    console.error("Unable to refresh bank activity", error);
  }
}

refreshBranchActivity();
setInterval(refreshBranchActivity, 5000);
