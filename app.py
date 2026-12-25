import os, re, socket, ipaddress
from urllib.parse import urlparse
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
import httpx

app = FastAPI(title="TRUSTLENS AI", version="1.0.0")

class ScanRequest(BaseModel):
    url: str = ""
    description: str = Field(default="", max_length=12000)
    scan_type: str = "opportunity"

SUSPICIOUS_TERMS = [
    "guaranteed job", "pay registration fee", "processing fee", "limited seats",
    "earn money instantly", "no interview guaranteed", "100% selection",
    "send otp", "share your password", "pay to get certificate",
    "urgent payment", "crypto payment"
]

def url_checks(raw):
    findings, positives = [], []
    if not raw.strip():
        return findings, positives, None
    candidate = raw.strip()
    if not re.match(r"^https?://", candidate, re.I):
        candidate = "https://" + candidate
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname
        if not host or "." not in host:
            findings.append(("High", "The address does not look like a valid public domain."))
            return findings, positives, candidate
        if parsed.scheme != "https":
            findings.append(("Medium", "The link does not use HTTPS encryption."))
        else:
            positives.append("The URL uses HTTPS (this does not prove the site is legitimate).")
        if host.startswith("xn--") or ".xn--" in host:
            findings.append(("High", "The domain uses internationalized/punycode characters; verify the spelling carefully."))
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            findings.append(("High", "The link uses a raw IP address instead of a recognizable domain."))
        if len(host) > 45:
            findings.append(("Low", "The domain name is unusually long."))
        if host.count("-") >= 3:
            findings.append(("Low", "The domain contains several hyphens."))
        if any(x in host.lower() for x in ["verify", "secure", "login", "gift", "claim", "reward"]):
            findings.append(("Low", "The domain contains words commonly used in imitation or reward-themed links."))
        if parsed.username or parsed.password:
            findings.append(("High", "The URL contains embedded username/password information."))
        if parsed.scheme not in ("http", "https"):
            findings.append(("High", "Unsupported URL scheme."))
    except Exception:
        findings.append(("High", "The URL could not be parsed."))
    return findings, positives, candidate

def analyze(req):
    findings, positives, normalized = url_checks(req.url)
    text = req.description.lower()
    for term in SUSPICIOUS_TERMS:
        if term in text:
            findings.append(("High" if term in ["send otp", "share your password", "pay registration fee", "processing fee"] else "Medium",
                             f'Text contains a potential warning phrase: "{term}".'))
    if any(x in text for x in ["official website", "government", "university", "company domain"]):
        positives.append("The description claims an official source; independently verify the claim.")
    if not req.url.strip() and not req.description.strip():
        raise HTTPException(400, "Enter a URL or opportunity description.")
    score = 0
    for severity, _ in findings:
        score += {"High": 24, "Medium": 12, "Low": 5}[severity]
    score = min(score, 100)
    if score >= 55:
        label, level = "High caution", "High"
    elif score >= 25:
        label, level = "Needs verification", "Medium"
    else:
        label, level = "No major warning signals found", "Low"
    if not findings:
        positives.append("No warning phrases from the basic rule set were detected.")
    return {
        "id": datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f"),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "score": score, "label": label, "risk_level": level,
        "findings": [{"severity": s, "message": m} for s,m in findings],
        "positive_signals": positives,
        "url": normalized or "",
        "disclaimer": "This is an automated preliminary screening, not a verification or guarantee. A low score does not mean an offer is safe."
    }

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "TRUSTLENS AI"}

@app.post("/api/scan")
def scan(req: ScanRequest):
    return analyze(req)

@app.get("/")
def home():
    return FileResponse("static/index.html")

app.mount("/static", StaticFiles(directory="static"), name="static")
