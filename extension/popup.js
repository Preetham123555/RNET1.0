// RakshaNet Shield - popup.js

chrome.storage.local.get(["lastScan"], (data) => {
    const content = document.getElementById("content");
    const scan = data.lastScan;

    if (!scan || !scan.risk) {
        content.innerHTML = `
            <div class="empty">
                <div class="empty-icon">🔍</div>
                <div>Visit any website to see analysis</div>
            </div>`;
        return;
    }

    content.innerHTML = `
        <div class="card">
            <div class="url">${scan.url || ""}</div>
            <div class="risk-badge ${scan.risk}">${riskIcon(scan.risk)} ${scan.risk}</div>
            <div class="score">Risk Score: ${scan.score || 0}/100</div>
            <div class="reason">${scan.reason || ""}</div>
            <div class="action">👉 ${scan.action || ""}</div>
        </div>`;
});

function riskIcon(risk) {
    return { DANGEROUS:"🚨", SUSPICIOUS:"⚠️", SAFE:"✅", UNKNOWN:"❓" }[risk] || "❓";
}