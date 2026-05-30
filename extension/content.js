const scannedURLs = new Map();
let extensionValid = true;
let rescanInterval = null;

function getPlatform() {
    const host = window.location.hostname;
    if (host.includes("whatsapp")) return "WhatsApp";
    if (host.includes("gmail") || host.includes("mail.google")) return "Gmail";
    if (host.includes("telegram")) return "Telegram";
    return "Web";
}

function extractURLs(text) {
    const regex = /(https?:\/\/[^\s"'<>]+)/g;
    return text.match(regex) || [];
}

// Stops everything cleanly when extension is reloaded
function killExtension() {
    extensionValid = false;
    observer.disconnect();
    if (rescanInterval) clearInterval(rescanInterval);
    console.warn("RAKSHANET: Extension was reloaded. Please refresh this tab.");
}

async function sendMessageWithRetry(message, retries = 3) {
    if (!extensionValid) return null;

    for (let i = 0; i < retries; i++) {
        // Step 1: wake up the service worker
        try {
            await chrome.runtime.sendMessage({ type: "PING" });
        } catch (e) {
            if (e.message?.includes("Extension context invalidated")) {
                killExtension();
                return null;
            }
        }

        // Step 2: send the real message
        try {
            const result = await chrome.runtime.sendMessage(message);
            if (result) return result;
        } catch (e) {
            if (e.message?.includes("Extension context invalidated")) {
                killExtension();
                return null;
            }
            // Wait 300ms before retrying
            await new Promise(r => setTimeout(r, 300));
        }
    }

    return {
        risk: "UNKNOWN",
        score: 0,
        reason: "Service worker unavailable",
        action: "Reload extension"
    };
}

async function scanURL(url, element) {
    if (!extensionValid) return;

    // Clean trailing punctuation
    url = url.replace(/[.,;:!?)]+$/, '');

    if (scannedURLs.has(url)) {
        applyWarning(element, scannedURLs.get(url));
        return;
    }

    // Mark immediately to prevent duplicate scans
    scannedURLs.set(url, null);
    element._rnScanned = true;

    applyScanning(element);

    try {
        console.log("RAKSHANET scanning:", url);
        const result = await sendMessageWithRetry({
            type: "SCAN_URL",
            url: url,
            platform: getPlatform()
        });

        if (!result) return;

        scannedURLs.set(url, result);
        applyWarning(element, result);
    } catch (e) {
        console.error("RAKSHANET error:", e);
        scannedURLs.delete(url);
        if (element._rnBadge) element._rnBadge.remove();
    }
}

function applyScanning(element) {
    if (element._rnBadge) element._rnBadge.remove();
    const badge = document.createElement("span");
    badge.style.cssText = `
        background:#374151;color:white;font-size:10px;
        padding:2px 6px;border-radius:4px;margin-left:4px;
        display:inline-block;vertical-align:middle;
    `;
    badge.textContent = "⏳ Scanning...";
    element.parentNode?.insertBefore(badge, element.nextSibling);
    element._rnBadge = badge;
}

function applyWarning(element, result) {
    if (element._rnBadge) element._rnBadge.remove();
    if (!element.isConnected) return;

    const colors = {
        DANGEROUS: { bg: "#dc2626", text: "🚨 DANGEROUS" },
        SUSPICIOUS: { bg: "#d97706", text: "⚠️ SUSPICIOUS" },
        SAFE:       { bg: "#16a34a", text: "✅ SAFE" },
        UNKNOWN:    { bg: "#6b7280", text: "❓ UNKNOWN" }
    };
    const style = colors[result?.risk] || colors.UNKNOWN;
    const badge = document.createElement("span");
    badge.style.cssText = `
        background:${style.bg};color:white;font-size:10px;
        padding:2px 6px;border-radius:4px;margin-left:4px;
        cursor:pointer;display:inline-block;vertical-align:middle;
    `;
    badge.textContent = style.text;
    badge.onclick = () => alert(
        `RakshaNet Shield\n\nURL: ${element.href}\nRisk: ${result.risk}\nScore: ${result.score}/100\nReason: ${result.reason}\nAction: ${result.action}`
    );
    element.parentNode?.insertBefore(badge, element.nextSibling);
    element._rnBadge = badge;
}

function scanLinks(container, delay = 0) {
    if (!container || !container.querySelectorAll) return;
    if (!extensionValid) return;

    let i = 0;
    container.querySelectorAll("a[href]").forEach(link => {
        const url = link.href;
        if (!url || url.startsWith("javascript") || url.startsWith("mailto")) return;
        if (link._rnScanned) return;
        link._rnScanned = true;
        setTimeout(() => scanURL(url, link), delay + i++ * 100);
    });
}

// AFTER
function scanWhatsApp() {
    // Priority 1: scan currently open chat immediately
    const openChat = document.querySelector("#main");
    if (openChat) scanLinks(openChat, 0);

    // Priority 2: scan chat list previews after 2 seconds
    // only top 5 chats — not all of them
    const chats = [...document.querySelectorAll('[data-testid="cell-frame-container"]')].slice(0, 5);
    chats.forEach((chat, i) => setTimeout(() => scanLinks(chat), 2000 + i * 200));
}

// Gmail-specific filtered scanner
// Only scans real external links, ignores Gmail UI links
function scanLinksFiltered(container, delay = 0) {
    if (!container || !extensionValid) return;

    const IGNORE_DOMAINS = [
        "mail.google.com",
        "accounts.google.com", 
        "google.com/intl",
        "policies.google.com",
        "support.google.com",
        "reddit.com/r/",        // subreddit nav links
        "reddit.com/u/",        // user profile links
        "reddit.com/message",   // reddit UI
    ];

    const IGNORE_PATTERNS = [
        /^mailto:/,
        /^javascript:/,
        /\/(unsubscribe|optout|opt-out)/i,  // unsubscribe links are fine
        /^#/,                                // anchor links
    ];

    let i = 0;
    container.querySelectorAll("a[href]").forEach(link => {
        const url = link.href;
        if (!url) return;
        if (link._rnScanned) return;

        // Skip Gmail UI and known safe navigation links
        const shouldIgnore = 
            IGNORE_DOMAINS.some(d => url.includes(d)) ||
            IGNORE_PATTERNS.some(p => p.test(url));

        if (shouldIgnore) return;

        // Only scan if it looks like a real external link
        if (!url.startsWith("http")) return;

        link._rnScanned = true;
        setTimeout(() => scanURL(url, link), delay + i++ * 150);
    });
}

// AFTER
function scanGmail() {
    // Only scan the open email body — nothing else
    const openEmail = document.querySelector(".a3s");
    if (openEmail) scanLinksFiltered(openEmail, 0);
}

function scanTelegram() {
    // Priority 1: currently visible messages — instant
    const chat = document.querySelector(".messages-container");
    if (chat) scanLinks(chat, 0);

    // Priority 2: pinned messages at top
    const pinned = document.querySelector(".pinned-message");
    if (pinned) scanLinks(pinned, 0);

    // Priority 3: channel/group description links
    const bio = document.querySelector(".chat-info .info");
    if (bio) scanLinks(bio, 500);
}

// Scan a chat only when user clicks and opens it
function initChatClickScanning() {
    document.addEventListener('click', (e) => {
        if (!extensionValid) return;
        
        // Check if user clicked a chat in the sidebar
        const chatRow = e.target.closest('[data-testid="cell-frame-container"]');
        if (chatRow) {
            // Wait 800ms for chat to load then scan
            setTimeout(() => {
                const openChat = document.querySelector("#main");
                if (openChat) scanLinks(openChat, 0);
            }, 800);
        }
    });
}

function runScanner() {
    if (!extensionValid) return;
    const p = getPlatform();
    if (p === "WhatsApp") scanWhatsApp();
    else if (p === "Gmail") scanGmail();
    else if (p === "Telegram") scanTelegram();
    else scanLinks(document.body, 0);
}

// Watch for new messages
const observer = new MutationObserver(mutations => {
    if (!extensionValid) return;
    mutations.forEach(m => {
        m.addedNodes.forEach(node => {
            if (node.nodeType !== 1) return;

            // New message arriving — scan instantly, delay 0
            const isNewMessage = node.closest?.('[data-testid="msg-container"]') 
                || node.querySelector?.('[data-testid="msg-container"]')
                || node.closest?.('.message')  // ADD — Telegram message class
                || node.querySelector?.('.message');  // ADD
            
            if (isNewMessage) {
                scanLinks(node, 0); // instant
            } else {
                scanLinks(node, 500); // everything else waits
            }
        });
    });
});

observer.observe(document.body, { childList: true, subtree: true });

// Wait for WhatsApp to load then scan
function waitForElement(selector, callback, maxWait = 15000) {
    const start = Date.now();
    const interval = setInterval(() => {
        if (document.querySelector(selector)) {
            clearInterval(interval);
            callback();
        } else if (Date.now() - start > maxWait) {
            clearInterval(interval);
        }
    }, 500);
}

// CHANGE TO THIS
waitForElement("#main", () => {
    console.log("RAKSHANET: #main ready, starting scan");
    initChatClickScanning(); // ADD ONLY THIS LINE
    runScanner();
});

setTimeout(runScanner, 3000);
rescanInterval = setInterval(runScanner, 10000);



console.log("RAKSHANET CONTENT LOADED");