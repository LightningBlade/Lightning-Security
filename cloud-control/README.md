# Lightning Security Cloud Control — Preview

This branch adds a cloud dashboard and a Windows telemetry agent.

## Features in this preview

1. **Web security dashboard:** administrator login, device list, connection status, CPU/RAM telemetry and firewall status.
2. **Windows device connection:** an opt-in Python agent sends heartbeats to the API.
3. **Live device health:** dashboard refreshes every 10 seconds; a device is marked offline after 90 seconds without a heartbeat.
4. **Remote alerts:** agent events appear in the activity feed; browser notifications can be enabled by the administrator.
5. **Secure communication:** bearer tokens, hashed device tokens at rest, expiring signed admin sessions, HTTPS enforcement for non-local hosts, and standard TLS certificate verification in the agent.

Device management includes enrollment, rename, and token revocation.

## Run the cloud API locally (Python 3.11+)

```powershell
cd cloud-control
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:LS_ADMIN_PASSWORD = "use-a-long-unique-password"
$env:LS_TOKEN_SECRET = "generate-a-random-secret-at-least-32-characters-long"
$env:LS_REQUIRE_HTTPS = "true"
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 on the same PC. Localhost is allowed for development. For a remote deployment, put the API behind a trusted HTTPS reverse proxy, set the proxy's `X-Forwarded-Proto: https` header, and use a valid TLS certificate. Set the same persistent `LS_TOKEN_SECRET` on every API instance. Never commit secrets or expose the development server directly to the public internet.

## Enroll a Windows PC

1. Sign in to the dashboard and choose **Enroll Windows PC**.
2. Copy the one-time device token. It is not shown again.
3. On the target Windows PC, download/install Python 3.11+ and run:

```powershell
cd cloud-control\windows-agent
py -m pip install -r requirements.txt
$env:LS_CLOUD_URL = "https://YOUR-HTTPS-HOST"
$env:LS_DEVICE_TOKEN = "PASTE-THE-ONE-TIME-TOKEN"
py agent.py
```

For local testing on the same PC, set `LS_CLOUD_URL=http://127.0.0.1:8000`; use HTTPS for any remote connection. Keep the token private. The preview agent runs in the foreground; it is not yet installed as a Windows service and does not automatically start at boot.

## Security boundaries and unfinished work

- This is a device-monitoring foundation, **not a completed antivirus, EDR, firewall manager, or remote-control system**.
- The agent reports CPU, memory, OS and Windows Firewall profile status. It does not inspect files, detect malware, quarantine threats, change firewall rules, or execute remote commands.
- Browser alerts are shown while the dashboard is open; email, SMS, push delivery and offline alert routing are not implemented.
- Use a unique strong admin password, a persistent random token secret, HTTPS, host-level rate limiting, backups and restricted network access.
- Before production use, add MFA, per-admin accounts/roles, CSRF protections where cookie auth is introduced, token rotation, audit logs, secure agent installation/service management, signed updates, automated security tests and a deployment review.
- Revoking a device disables its token immediately; reenrollment creates a new device record and token.
