from fastapi import FastAPI, Request
import requests, base64, re, os, time
from slowapi import Limiter
from slowapi.util import get_remote_address

app = FastAPI()
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

API_KEY = os.getenv("VT_API_KEY")
HEADERS = {"x-apikey": API_KEY}

VT = {
    "hash": "https://www.virustotal.com/api/v3/files/{}",
    "ip": "https://www.virustotal.com/api/v3/ip_addresses/{}",
    "domain": "https://www.virustotal.com/api/v3/domains/{}",
    "url": "https://www.virustotal.com/api/v3/urls/{}"
}

def refang(ioc):
    ioc = ioc.strip()
    ioc = ioc.replace("[.]", ".").replace("(.)", ".")
    ioc = re.sub(r"^hxxps", "https", ioc, flags=re.I)
    ioc = re.sub(r"^hxxp", "http", ioc, flags=re.I)
    return ioc

def detect(ioc):
    if re.fullmatch(r"[a-fA-F0-9]{32,64}", ioc):
        return "hash"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ioc):
        return "ip"
    if ioc.startswith("http"):
        return "url"
    if re.fullmatch(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", ioc):
        return "domain"
    return "unknown"

def encode_url(u):
    return base64.urlsafe_b64encode(u.encode()).decode().strip("=")

@app.post("/check")
@limiter.limit("5/minute")
async def check(request: Request):
    body = await request.json()
    iocs = body.get("iocs", [])
    results = []

    for ioc in iocs:
        cleaned = refang(ioc)
        t = detect(cleaned)
        if t == "unknown":
            continue
        key = encode_url(cleaned) if t == "url" else cleaned

        try:
            r = requests.get(VT[t].format(key), headers=HEADERS)
        except:
            continue
        if r.status_code != 200:
            continue

        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        results.append({
            "original": ioc,
            "refanged": cleaned,
            "type": t,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0)
        })

        time.sleep(15)  # respect VT free API

    return {"results": results}
