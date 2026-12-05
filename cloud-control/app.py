"""Lightning Security cloud control API foundation.

Run behind HTTPS (Caddy/nginx/cloud platform). Never expose the development server
directly to the public internet. Configure LS_ADMIN_PASSWORD and LS_TOKEN_SECRET.
"""
from __future__ import annotations
import hashlib, hmac, json, os, secrets, sqlite3, time
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
DB = Path(os.getenv("LS_DB_PATH", str(ROOT / "lightning_cloud.db")))
ADMIN_PASSWORD = os.getenv("LS_ADMIN_PASSWORD", "")
TOKEN_SECRET = os.getenv("LS_TOKEN_SECRET", "")
if len(TOKEN_SECRET) < 32:
    # Development-only fallback. Production startup should set a persistent secret.
    TOKEN_SECRET = secrets.token_urlsafe(48)

app = FastAPI(title="Lightning Security Cloud API", version="0.1.0")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS devices(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, os TEXT NOT NULL,
          token_hash TEXT NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL DEFAULT 'offline', details TEXT NOT NULL DEFAULT '{}')""")
        c.execute("""CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, kind TEXT NOT NULL,
          message TEXT NOT NULL, created_at INTEGER NOT NULL)""")
init_db()

def sign(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    import base64
    body = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    sig = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig

def verify(token: str) -> dict:
    import base64
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError()
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload["exp"] < int(time.time()):
            raise ValueError()
        return payload
    except Exception:
        raise HTTPException(401, "Invalid or expired session")

def admin_auth(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in required")
    claims = verify(authorization[7:])
    if claims.get("role") != "admin":
        raise HTTPException(403, "Administrator access required")
    return claims

def device_auth(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Device token required")
    token = authorization[7:]
    digest = hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        row = c.execute("SELECT id FROM devices WHERE token_hash=?", (digest,)).fetchone()
    if not row:
        raise HTTPException(401, "Unknown device token")
    return row["id"]

class Login(BaseModel):
    password: str = Field(min_length=1, max_length=256)
class NewDevice(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    os: str = Field(default="Windows", max_length=80)
class Heartbeat(BaseModel):
    hostname: str = Field(min_length=1, max_length=120)
    os: str = Field(default="Windows", max_length=80)
    agent_version: str = Field(default="0.1.0", max_length=32)
    defender_enabled: Optional[bool] = None
    firewall_enabled: Optional[bool] = None
    cpu_percent: Optional[float] = Field(default=None, ge=0, le=100)
    memory_percent: Optional[float] = Field(default=None, ge=0, le=100)

@app.get("/")
def dashboard():
    return FileResponse(ROOT / "static" / "index.html")

@app.get("/api/health")
def health():
    return {"ok": True, "service": "Lightning Security Cloud API"}

@app.post("/api/login")
def login(body: Login):
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "Set LS_ADMIN_PASSWORD on the server before enabling login")
    # scrypt protects stored password comparison from fast offline guessing.
    candidate = hashlib.scrypt(body.password.encode(), salt=b"lightning-admin-v1", n=2**14, r=8, p=1)
    expected = hashlib.scrypt(ADMIN_PASSWORD.encode(), salt=b"lightning-admin-v1", n=2**14, r=8, p=1)
    if not hmac.compare_digest(candidate, expected):
        raise HTTPException(401, "Incorrect password")
    return {"access_token": sign({"role":"admin","exp":int(time.time())+3600}), "token_type":"bearer", "expires_in":3600}

@app.get("/api/devices")
def list_devices(_=Depends(admin_auth)):
    with db() as c:
        rows = c.execute("SELECT id,name,os,last_seen,status,details FROM devices ORDER BY name").fetchall()
    now = int(time.time())
    result=[]
    for r in rows:
        d=dict(r); d["status"]="online" if now-d["last_seen"] < 90 else "offline"
        d["details"]=json.loads(d["details"]); result.append(d)
    return {"devices":result}

@app.post("/api/devices")
def add_device(body: NewDevice, _=Depends(admin_auth)):
    device_id=secrets.token_hex(8); token=secrets.token_urlsafe(36)
    digest=hashlib.sha256(token.encode()).hexdigest()
    with db() as c:
        c.execute("INSERT INTO devices(id,name,os,token_hash) VALUES(?,?,?,?)",
                  (device_id,body.name,body.os,digest))
    return {"id":device_id,"device_token":token,
            "warning":"Copy this token now. It is shown only once; store it securely on the Windows device."}

@app.post("/api/agent/heartbeat")
def heartbeat(body: Heartbeat, device_id=Depends(device_auth)):
    details=body.model_dump()
    with db() as c:
        c.execute("UPDATE devices SET name=?,os=?,last_seen=?,status='online',details=? WHERE id=?",
                  (body.hostname,body.os,int(time.time()),json.dumps(details),device_id))
    return {"accepted":True,"server_time":int(time.time())}

@app.get("/api/events")
def events(_=Depends(admin_auth)):
    with db() as c:
        rows=c.execute("SELECT id,device_id,kind,message,created_at FROM events ORDER BY id DESC LIMIT 100").fetchall()
    return {"events":[dict(r) for r in rows]}

@app.post("/api/agent/event")
def agent_event(kind: str = "status", message: str = "Agent connected", device_id=Depends(device_auth)):
    if kind not in {"status","warning","threat"}:
        raise HTTPException(400,"Unsupported event type")
    with db() as c:
        c.execute("INSERT INTO events(device_id,kind,message,created_at) VALUES(?,?,?,?)",
                  (device_id,kind,message[:500],int(time.time())))
    return {"accepted":True}
