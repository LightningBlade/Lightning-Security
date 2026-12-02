"""Read-only Windows security posture checks."""
import json, platform, shutil, subprocess
def _run(args, timeout=12):
    try:
        return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    except (OSError,subprocess.TimeoutExpired): return None
def windows_supported():
    if platform.system()!="Windows": return False,"Windows only"
    try: build=int(platform.version().split(".")[-1])
    except (ValueError,IndexError): build=0
    if build<10240: return False,"Windows 10 or newer is required."
    return True,f"Supported Windows build {build}"
def defender_status():
    if platform.system()!="Windows": return "Unavailable (Windows only)"
    ps=shutil.which("powershell") or shutil.which("pwsh")
    if not ps: return "PowerShell unavailable"
    cmd="$s=Get-MpComputerStatus; [pscustomobject]@{AV=$s.AntivirusEnabled;RT=$s.RealTimeProtectionEnabled}|ConvertTo-Json -Compress"
    r=_run([ps,"-NoProfile","-NonInteractive","-Command",cmd])
    if not r or r.returncode: return "Status unavailable; check Windows Security"
    try:
        d=json.loads(r.stdout); return "Enabled" if d.get("AV") and d.get("RT") else "Check settings"
    except (ValueError,TypeError): return "Status unavailable"
def firewall_status():
    if platform.system()!="Windows": return "Unavailable (Windows only)"
    ps=shutil.which("powershell") or shutil.which("pwsh")
    if not ps: return "PowerShell unavailable"
    cmd="(Get-NetFirewallProfile|%{$_.Name+': '+$_.Enabled}) -join ' | '"
    r=_run([ps,"-NoProfile","-NonInteractive","-Command",cmd])
    return r.stdout.strip() if r and r.returncode==0 and r.stdout.strip() else "Status unavailable"
