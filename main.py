from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from typing import List, Optional, Literal, Dict, Any
import time, re, os

app = FastAPI(
    title="Agentic Honeypot API",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

SECRET_API_KEY = os.getenv("SECRET_API_KEY", "sk_test_123456789")

@app.get("/")
def home():
    return {"ok": True, "service": "agentic-honeypot"}

@app.get("/health")
def health():
    return {"status": "healthy"}

Sender = Literal["scammer", "user"]

class Msg(BaseModel):
    sender: Sender
    text: str
    timestamp: str

class Event(BaseModel):
    sessionId: str
    message: Msg
    conversationHistory: Optional[List[Msg]] = []

SESSIONS: Dict[str, Dict[str, Any]] = {}

SCAM_KEYWORDS = ["otp","kyc","verify","blocked","urgent","click","refund","reward","link","upi","bank","password","pin"]

def detect_scam(text: str):
    t = text.lower()
    score = 0.0
    if any(k in t for k in SCAM_KEYWORDS): score += 0.6
    if "http" in t or "www." in t: score += 0.3
    if "otp" in t or "pin" in t or "password" in t: score += 0.4
    score = min(score, 1.0)
    return (score >= 0.7, score)

UPI_RE = re.compile(r"\b[\w.\-]{2,}@[a-zA-Z]{2,}\b")
URL_RE = re.compile(r"\bhttps?://[^\s]+\b|\bwww\.[^\s]+\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
ACC_RE = re.compile(r"\b\d{9,18}\b")

def extract_intel(text: str):
    return {
        "upiIds": sorted(set(UPI_RE.findall(text))),
        "phishingLinks": sorted(set(URL_RE.findall(text))),
        "ifscCodes": sorted(set(IFSC_RE.findall(text))),
        "bankAccounts": sorted(set(ACC_RE.findall(text))),
    }

def agent_reply(session: dict) -> str:
    if not session.get("asked_upi"):
        session["asked_upi"] = True
        return "Okay okay… can you send your UPI ID again? My phone didn’t copy it properly."
    if not session.get("asked_bank"):
        session["asked_bank"] = True
        return "UPI is failing from my side. Share account number + IFSC, I’ll transfer directly."
    if not session.get("asked_link"):
        session["asked_link"] = True
        return "The link is not opening for me. Send the full link again please."
    return "I’m trying now… tell me the exact steps once more."

@app.post("/api/honeypot")
def honeypot(event: Event, x_api_key: str = Header(None)):
    if x_api_key != SECRET_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    sid = event.sessionId
    if sid not in SESSIONS:
        SESSIONS[sid] = {
            "created_at": time.time(),
            "totalMessages": 0,
            "scamDetected": False,
            "intel": {"bankAccounts": [], "upiIds": [], "phishingLinks": []},
            "agentNotes": ""
        }

    session = SESSIONS[sid]
    session["totalMessages"] += 1

    scam, confidence = detect_scam(event.message.text)
    if scam:
        session["scamDetected"] = True

    found = extract_intel(event.message.text)
    session["intel"]["bankAccounts"] = sorted(set(session["intel"]["bankAccounts"] + found["bankAccounts"]))
    session["intel"]["upiIds"] = sorted(set(session["intel"]["upiIds"] + found["upiIds"]))
    session["intel"]["phishingLinks"] = sorted(set(session["intel"]["phishingLinks"] + found["phishingLinks"]))

    reply = agent_reply(session) if session["scamDetected"] else "Hi, who is this? What is this message about?"
    duration = int(time.time() - session["created_at"])

    return {
        "status": "success",
        "scamDetected": session["scamDetected"],
        "engagementMetrics": {
            "engagementDurationSeconds": duration,
            "totalMessagesExchanged": session["totalMessages"]
        },
        "extractedIntelligence": session["intel"],
        "agentNotes": f"Scam suspected with confidence {confidence:.2f}. Agent is extracting details." if session["scamDetected"] else "",
        "reply": reply
    }
