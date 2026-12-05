"""Lightning Security Cloud Control API.

Use behind a trusted HTTPS reverse proxy. Device tokens are shown once and stored hashed.
This service reports endpoint telemetry; it is not itself an antivirus engine.
"""
from __future__ import annotations
import hashlib, hmac, json, os, secrets, sqlite3, time, base64
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Header, Depends, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
DB = Path(os.getenv("LS_DB_PATH", str(ROOT / "lightning_cloud.db")))
ADMIN_PASSWORD = os.getenv("LS_ADMIN_PASSWORD", "")
TOKEN_SECRET = os.getenv("LS_TOKEN_SECRET", "")
TOKEN_SECRET_CONFIGURED = len(TOKEN_SECRET) >= 32
if not TOKEN_SECRET_CONFIGURED:
    TOKEN_SECRET = secrets.token_urlsafe(48)  # local preview only; login stays disabled until configured
app = FastAPI(title="Lightning Security Cloud API", version="0.2.0")
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

from contextlib import contextmanager

@contextmanager
def connect():
    """Open a SQLite connection for one unit of work and always close it.

    sqlite3.Connection's built-in context manager handles commit/rollback,
    but does not close the connection. Explicitly close it so Windows can
    release database files after requests and tests finish.
    """
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()

def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS devices(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, os TEXT NOT NULL,
          token_hash TEXT NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0,
          active INTEGER NOT NULL DEFAULT 1, details TEXT NOT NULL DEFAULT '{}')""")
        c.execute("""CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, kind TEXT NOT NULL,
          message TEXT NOT NULL, created_at INTEGER NOT NULL)""")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(devices)")}
        if "active" not in cols:
            c.execute("ALTER TABLE devices ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
init_db()

@app.middleware("http")
async def require_https(request: Request, call_next):
    # Reverse proxies must set X-Forwarded-Proto; local loopback is allowed for development.
    host = request.url.hostname or ""
    local = host in {"127.0.0.1", "localhost", "::1"}
    proto = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip()
    if os.getenv("LS_REQUIRE_HTTPS", "true").lower() == "true" and not local and proto != "https":
        return __import__("fastapi").responses.JSONResponse({"detail":"HTTPS is required"}, status_code=400)
    return await call_next(request)

def sign(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    body = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    sig = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig

def verify(token: str) -> dict:
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(TOKEN_SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError()
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if int(claims["exp"]) < int(time.time()):
            raise ValueError()
        return claims
    except Exception:
        raise HTTPException(401, "Invalid or expired session")

def bearer(authorization: Optional[str]) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    return authorization[7:]

def admin_auth(authorization: Optional[str] = Header(default=None)):
    claims = verify(bearer(authorization))
    if claims.get("role") != "admin":
        raise HTTPException(403, "Administrator access required")
    return claims

def device_auth(authorization: Optional[str] = Header(default=None)):
    digest = hashlib.sha256(bearer(authorization).encode()).hexdigest()
    with connect() as c:
        row = c.execute("SELECT id FROM devices WHERE token_hash=? AND active=1", (digest,)).fetchone()
    if not row:
        raise HTTPException(401, "Unknown, revoked, or inactive device token")
    return row["id"]

class Login(BaseModel):
    password: str = Field(min_length=1, max_length=256)
class NewDevice(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    os: str = Field(default="Windows", max_length=80)
class RenameDevice(BaseModel):
    name: str = Field(min_length=1, max_length=80)
class Heartbeat(BaseModel):
    hostname: str = Field(min_length=1, max_length=120)
    os: str = Field(default="Windows", max_length=80)
    agent_version: str = Field(default="0.2.0", max_length=32)
    firewall_enabled: Optional[bool] = None
    cpu_percent: Optional[float] = Field(default=None, ge=0, le=100)
    memory_percent: Optional[float] = Field(default=None, ge=0, le=100)

@app.get("/")
def dashboard():
    return FileResponse(ROOT / "static" / "index.html")

@app.get("/api/health")
def health():
    return {"ok": True, "service": "Lightning Security Cloud API", "version": "0.2.0"}

@app.post("/api/login")
def login(body: Login):
    if not ADMIN_PASSWORD or not TOKEN_SECRET_CONFIGURED:
        raise HTTPException(503, "Server administrator password and persistent token secret must be configured")
    if not hmac.compare_digest(body.password.encode(), ADMIN_PASSWORD.encode()):
        raise HTTPException(401, "Incorrect password")
    return {"access_token": sign({"role":"admin","exp":int(time.time())+3600}),
            "token_type":"bearer", "expires_in":3600}

@app.get("/api/devices")
def list_devices(_=Depends(admin_auth)):
    with connect() as c:
        rows = c.execute("SELECT id,name,os,last_seen,active,details FROM devices ORDER BY name").fetchall()
    now = int(time.time()); result=[]
    for r in rows:
        d=dict(r); d["status"]="offline" if not d["active"] or now-d["last_seen"] >= 90 else "online"
        d["details"]=json.loads(d["details"]); result.append(d)
    return {"devices":result}

@app.post("/api/devices")
def add_device(body: NewDevice, _=Depends(admin_auth)):
    device_id=secrets.token_hex(8); token=secrets.token_urlsafe(40)
    digest=hashlib.sha256(token.encode()).hexdigest()
    with connect() as c:
        c.execute("INSERT INTO devices(id,name,os,token_hash) VALUES(?,?,?,?)",
                  (device_id,body.name,body.os,digest))
    return {"id":device_id,"device_token":token,
            "warning":"Copy this token now. It is shown once. Store it securely on the enrolled Windows PC."}

@app.patch("/api/devices/{device_id}")
def rename_device(device_id: str, body: RenameDevice, _=Depends(admin_auth)):
    with connect() as c:
        cur=c.execute("UPDATE devices SET name=? WHERE id=? AND active=1",(body.name,device_id))
        if not cur.rowcount: raise HTTPException(404,"Active device not found")
    return {"updated":True}

@app.delete("/api/devices/{device_id}")
def revoke_device(device_id: str, _=Depends(admin_auth)):
    with connect() as c:
        cur=c.execute("UPDATE devices SET active=0 WHERE id=? AND active=1",(device_id,))
        if not cur.rowcount: raise HTTPException(404,"Active device not found")
        c.execute("INSERT INTO events(device_id,kind,message,created_at) VALUES(?,?,?,?)",
                  (device_id,"warning","Device access revoked by administrator",int(time.time())))
    return {"revoked":True}

@app.post("/api/agent/heartbeat")
def heartbeat(body: Heartbeat, device_id=Depends(device_auth)):
    details=body.model_dump()
    with connect() as c:
        c.execute("UPDATE devices SET name=?,os=?,last_seen=?,details=? WHERE id=? AND active=1",
                  (body.hostname,body.os,int(time.time()),json.dumps(details),device_id))
    return {"accepted":True,"server_time":int(time.time())}

@app.get("/api/events")
def events(_=Depends(admin_auth)):
    with connect() as c:
        rows=c.execute("""SELECT events.id,events.device_id,devices.name AS device_name,
          events.kind,events.message,events.created_at FROM events
          LEFT JOIN devices ON devices.id=events.device_id
          ORDER BY events.id DESC LIMIT 100""").fetchall()
    return {"events":[dict(r) for r in rows]}

@app.post("/api/agent/event")
def agent_event(kind: str = "status", message: str = "Agent connected", device_id=Depends(device_auth)):
    if kind not in {"status","warning","threat"}: raise HTTPException(400,"Unsupported event type")
    with connect() as c:
        c.execute("INSERT INTO events(device_id,kind,message,created_at) VALUES(?,?,?,?)",
                  (device_id,kind,message[:500],int(time.time())))
    return {"accepted":True}
