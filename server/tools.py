import tldextract
import httpx
import whois
import ssl
import socket
import os
import time
from dotenv import load_dotenv
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

def extract_real_domain(url):
    ext = tldextract.extract(url)
    return f"{ext.domain}.{ext.suffix}"

load_dotenv()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
print("VT KEY:", VIRUSTOTAL_API_KEY)

async def scan_url_virustotal(url: str):
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url}
            )
            if "error" in r.json():
                raise Exception("VT Error")
            analysis_id = r.json()["data"]["id"]
            result = await client.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers=headers
            )
            stats = result.json()["data"]["attributes"]["stats"]
            return {
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "harmless": stats["harmless"],
                "total": sum(stats.values())
            }
    except:
        return {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "total": 0
        }

def check_domain_age(url: str):
    try:
        domain = extract_real_domain(url)

        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        creation_date = creation_date.replace(tzinfo=None)

        age_days = (datetime.now() - creation_date).days

        return {
            "domain": domain,
            "created": str(creation_date),
            "age_days": age_days,
            "suspicious": age_days < 30
        }

    except Exception as e:
        print("ERROR:", e)

    return {
        "domain": url,
        "created": "unknown",
        "age_days": -1,
        "suspicious": True
    }

def check_ssl(url: str):
    try:
        domain = extract_real_domain(url)
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                return {
                    "has_ssl": True,
                    "issuer": str(cert.get("issuer")),
                    "expires": str(cert.get("notAfter")),
                    "suspicious": False
                }
    except:
        return {
            "has_ssl": False,
            "issuer": "none",
            "expires": "none",
            "suspicious": True
        }


async def scan_apk(apk_url: str):
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": apk_url}
            )
            analysis_id = r.json()["data"]["id"]
            result = await client.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers=headers
            )
            stats = result.json()["data"]["attributes"]["stats"]
            return {
                "malicious": stats["malicious"],
                "suspicious": stats["suspicious"],
                "harmless": stats["harmless"],
                "is_apk": True,
                "dangerous": stats["malicious"] > 3
            }
    except:
        return {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "is_apk": True,
            "dangerous": False
        }

def generate_evidence_report(data: dict):
    filename = f"evidence_{int(time.time())}.pdf"
    filepath = f"reports/{filename}"
    os.makedirs("reports", exist_ok=True)
    c = canvas.Canvas(filepath, pagesize=A4)
    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, 800, "RakshaNet Shield - Evidence Report")
    c.setFont("Helvetica", 12)
    c.drawString(50, 770, f"URL: {data.get('url', 'N/A')}")
    c.drawString(50, 750, f"Risk: {data.get('risk', 'N/A')}")
    c.drawString(50, 730, f"Score: {data.get('score', 'N/A')}/100")
    c.drawString(50, 710, f"Reason: {data.get('reason', 'N/A')}")
    c.drawString(50, 690, f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    c.drawString(50, 670, f"Domain Age: {data.get('domain_age', 'N/A')} days")
    c.drawString(50, 650, f"SSL: {data.get('ssl', 'N/A')}")
    c.drawString(50, 630, f"VirusTotal: {data.get('virustotal', 'N/A')}")
    c.drawString(50, 580, "This report can be submitted to cybercell.gov.in")
    c.save()
    return {"report_path": filepath, "filename": filename}


