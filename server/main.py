from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from agent import run_agent
import joblib

import time
url_cache = {}
CACHE_DURATION = 3600

def get_cache(url):
    if url in url_cache:
        result, timestamp = url_cache[url]
        if time.time() - timestamp < CACHE_DURATION:
            return result
    return None

def set_cache(url, result):
    url_cache[url] = (result, time.time())




TRUSTED_DOMAINS = [
    "youtube.com", "youtu.be",
    "google.com", "gmail.com",
    "linkedin.com",
    "github.com",
    "reddit.com",
    "twitter.com", "x.com",
    "instagram.com",
    "facebook.com",
    "forms.gle",
    "docs.google.com",
    "drive.google.com",
    "whatsapp.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "flipkart.com",
    "paytm.com",
    "upi.com",
]

def is_trusted_domain(url):
    from urllib.parse import urlparse
    domain = urlparse(url).netloc.lower()
    # Remove www.
    domain = domain.replace("www.", "")
    return any(domain.endswith(t) for t in TRUSTED_DOMAINS)

model = joblib.load("rakshanet_model.pkl")
vectorizer = joblib.load("rakshanet_vectorizer.pkl")

print("ML Model Loaded")


def ml_url_scan(url: str):
    print("ML SCAN CALLED:", url)
    X = vectorizer.transform([url])

    probs = model.predict_proba(X)[0]

    return {
        "safe_probability": float(probs[0]),
        "malicious_probability": float(probs[1])
    }


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

class ScanRequest(BaseModel):
    url: str
    platform: str = "unknown"

@app.post("/scan")
async def scan(req: ScanRequest):
    cached = get_cache(req.url)
    if cached:
        return cached

    if is_trusted_domain(req.url):
        result = {
            "risk": "SAFE",
            "score": 5,
            "reason": "Trusted domain — no scan needed",
            "action": "Allow access",
            "url": req.url,
            "platform": req.platform
        }
        set_cache(req.url, result)
        return result

    # 3. Unknown domain — run full scan
    # ... your existing VirusTotal + ML code here  ← MISSING
    # 3. Unknown domain — run full scan
    # 3. Unknown domain — run full scan
    result = await run_agent(req.url, req.platform)
    set_cache(req.url, result)
    return result

@app.get("/health")
def health():
    return {"status": "RakshaNet Shield running"}