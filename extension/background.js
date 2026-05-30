const SERVER = "http://127.0.0.1:8000/scan";

async function scanURL(url, platform) {
    try {
        const res = await fetch(SERVER, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url, platform })
        });

        if (!res.ok) {
            return { risk: "UNKNOWN", score: 0, reason: "Backend error " + res.status, action: "Proceed with caution" };
        }

        return await res.json();

    } catch (err) {
        console.error("RAKSHANET fetch failed:", err.message);
        return { risk: "UNKNOWN", score: 0, reason: "Backend offline", action: "Check if FastAPI is running" };
    }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    // Keep-alive ping — content.js sends this to wake the service worker
    if (message.type === "PING") {
        sendResponse({ status: "ALIVE" });
        return true;
    }

    if (message.type === "SCAN_URL") {
        console.log("RAKSHANET scanning:", message.url);
        scanURL(message.url, message.platform)
            .then(result => sendResponse(result))
            .catch(err => sendResponse({
                risk: "UNKNOWN", score: 0,
                reason: err.message, action: "Error"
            }));
        return true; // keep message channel open for async response
    }
});

console.log("RakshaNet background loaded");