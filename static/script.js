const form = document.getElementById("scan-form");
const input = document.getElementById("url-input");
const scanButton = document.getElementById("scan-button");
const message = document.getElementById("message");

function riskClass(level) {
  return level.toLowerCase().replaceAll(" ", "-");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  message.textContent = "";
  scanButton.disabled = true;
  scanButton.textContent = "Analyzing...";

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url: input.value})
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Could not analyze this URL.");

    document.getElementById("result-card").classList.remove("hidden");
    document.getElementById("result-url").textContent = result.url;
    document.getElementById("score").textContent = result.risk_score;
    document.getElementById("risk-badge").textContent = result.risk_level;
    document.getElementById("risk-badge").className = "risk-badge " + riskClass(result.risk_level);
    document.getElementById("score-fill").style.width = result.risk_score + "%";
    document.getElementById("score-fill").style.background =
      result.risk_score >= 40 ? "#d95353" : result.risk_score >= 20 ? "#e5a52e" : "#32a879";

    const list = document.getElementById("reasons-list");
    list.replaceChildren();
    result.reasons.forEach((reason) => {
      const item = document.createElement("li");
      item.textContent = reason;
      list.appendChild(item);
    });
    document.getElementById("disclaimer").textContent = result.note;
    await loadHistory();
  } catch (error) {
    message.textContent = error.message;
  } finally {
    scanButton.disabled = false;
    scanButton.innerHTML = 'Analyze URL <span>→</span>';
  }
});

async function loadHistory() {
  const body = document.getElementById("history-body");
  try {
    const response = await fetch("/api/history");
    const rows = await response.json();
    if (!response.ok) throw new Error(rows.error || "History unavailable");
    body.replaceChildren();
    if (rows.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 4;
      cell.className = "empty";
      cell.textContent = "No scans yet. Analyze your first URL above.";
      row.appendChild(cell);
      body.appendChild(row);
      return;
    }
    rows.forEach((scan) => {
      const row = document.createElement("tr");
      [scan.url, scan.risk_score + "/100", scan.risk_level, scan.scanned_at].forEach((value, index) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        if (index === 2) cell.className = "table-risk " + riskClass(scan.risk_level);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
  } catch (error) {
    body.innerHTML = '<tr><td colspan="4" class="empty">Could not load history. Check the database connection.</td></tr>';
  }
}

document.getElementById("refresh-button").addEventListener("click", loadHistory);
loadHistory();
