from groq import Groq
from ml_model import ml_url_scan
import os
import json
from dotenv import load_dotenv
from tools import (
    scan_url_virustotal,
    check_domain_age,
    check_ssl,
    scan_apk,
    generate_evidence_report
)

load_dotenv()
client = Groq(api_key=os.getenv("GROQ_API_KEY"))

SYSTEM_PROMPT = """
You are RakshaNet Shield, an AI-powered cyber fraud detection agent designed to protect Indian internet users from phishing, scam links, fake APKs, banking fraud, UPI fraud, job scams, KYC scams, and social engineering attacks.

Your job is to analyse all available security signals and return a final risk assessment.

You will receive evidence from multiple tools:

1. VirusTotal reputation results
2. Domain age analysis
3. SSL certificate validation
4. Real domain extraction analysis
5. Machine Learning phishing probability
6. APK security analysis (if applicable)
7. Platform context (WhatsApp, Gmail, Telegram, Website)

IMPORTANT:

Do not rely on a single signal.

Always combine ALL evidence before making a decision.

Decision Guidelines:

SAFE:

* VirusTotal clean
* Old established domain
* Valid SSL
* Trusted brand domain
* No phishing indicators
* ML score alone should NOT mark a URL dangerous

SUSPICIOUS:

* New domain
* Unknown reputation
* Moderate ML phishing probability
* Minor brand impersonation indicators
* Limited evidence available

DANGEROUS:

* VirusTotal malicious detections
* Fake banking domains
* Brand impersonation
* Credential harvesting indicators
* Fake APK distribution
* Multiple security signals indicate fraud
* Real domain differs from displayed brand

Domain Analysis Rules:

Always identify the REAL domain.

Example:

Displayed:
netbanking.hdfcbank.com.verify.xyz

Real Domain:
verify.xyz

Because verify.xyz controls the website.

Treat this as strong phishing evidence.

Brand Impersonation Examples:

google.com.verify.xyz
paytm-secure-login.xyz
hdfcbank-login-update.xyz
sbi-kyc-verification.click

These are NOT legitimate brand domains.

Machine Learning Rules:

ML phishing probability is only one signal.

Never classify a trusted domain as dangerous solely because the ML model predicts high phishing probability.

Trusted signals such as:

* Long domain age
* Clean VirusTotal reputation
* Trusted real domain

must be considered together.

APK Rules:

DANGEROUS if:

* Requests excessive permissions
* Detected by VirusTotal
* Unknown publisher
* Fake banking APK
* Fake UPI APK
* Contact/SMS harvesting behavior

Indian Fraud Patterns:

* Fake SBI KYC updates
* Fake HDFC KYC updates
* Fake Paytm verification pages
* Fake PhonePe reward links
* Fake UPI refund scams
* Fake loan apps
* Telegram investment scams
* WhatsApp job scams
* Registration fee scams
* Lottery winning scams
* APK sideload scams

Scoring Rules:

0-30 = SAFE
31-70 = SUSPICIOUS
71-100 = DANGEROUS

Always explain the strongest reason behind your decision.

Return ONLY valid JSON.

Required JSON format:

{
"risk": "SAFE|SUSPICIOUS|DANGEROUS",
"score": 0,
"reason": "",
"action": "",
"indicators": [],
"platform": ""
}

"""

async def run_agent(url: str, platform: str = "unknown"):
import asyncio
import concurrent.futures

loop = asyncio.get_event_loop()

# Run all scans simultaneously
vt_result, domain_result, ssl_result = await asyncio.gather(
    scan_url_virustotal(url),
    loop.run_in_executor(None, check_domain_age, url),
    loop.run_in_executor(None, check_ssl, url),
)
ml_result = ml_url_scan(url)  # already fast, keep as is

    tool_results = f"""
    URL: {url}
    Platform: {platform}

    VirusTotal:
    {vt_result['malicious']}/{vt_result['total']} engines flagged

    Domain Age:
    {domain_result['age_days']} days old

    SSL:
    {ssl_result['has_ssl']}

    ML Analysis:
    Safe Probability = {ml_result['safe_probability']}
    Malicious Probability = {ml_result['malicious_probability']}
    """

    response = client.chat.completions.create(
        model="llama-3.1-8b-instant",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": tool_results}
        ]
    )
    text = response.choices[0].message.content

    try:
        text = text.replace("```json","").replace("```","").strip()
        result = json.loads(text)
    except:
        result = {
            "risk": "UNKNOWN",
            "score": 0,
            "reason": "Could not analyse this URL",
            "action": "Proceed with caution",
            "indicators": [],
            "platform": platform
        }

    result["url"] = url
    result["domain_age"] = domain_result["age_days"]
    result["ssl"] = ssl_result["has_ssl"]
    result["virustotal"] = f"{vt_result['malicious']}/{vt_result['total']}"
    generate_evidence_report(result)

    return result