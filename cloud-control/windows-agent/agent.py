"""Lightning Security Windows telemetry agent (preview)."""
import argparse, os, platform, subprocess, sys, time
import psutil, requests

def firewall_enabled():
    if platform.system() != "Windows": return None
    try:
        p=subprocess.run(["powershell","-NoProfile","-NonInteractive","-Command",
          "(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count"],
          capture_output=True,text=True,timeout=8,check=True)
        return p.stdout.strip()=="0"
    except Exception: return None

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--server",default=os.getenv("LS_CLOUD_URL","").rstrip("/"))
    parser.add_argument("--interval",type=int,default=20)
    args=parser.parse_args()
    token=os.getenv("LS_DEVICE_TOKEN","")
    if not args.server.startswith("https://") and args.server not in {"http://127.0.0.1:8000","http://localhost:8000"}:
        print("Set LS_CLOUD_URL to an HTTPS cloud API URL (localhost HTTP is for development only).",file=sys.stderr);return 2
    if not token:
        print("Set LS_DEVICE_TOKEN to the one-time enrollment token.",file=sys.stderr);return 2
    session=requests.Session()
    session.headers.update({"Authorization":"Bearer "+token,"User-Agent":"LightningSecurityAgent/0.2"})
    previous_firewall=None
    while True:
        try:
            vm=psutil.virtual_memory()
            firewall=firewall_enabled()
            payload={"hostname":platform.node(),"os":platform.platform(),"agent_version":"0.2.0",
              "cpu_percent":psutil.cpu_percent(interval=1),"memory_percent":vm.percent,
              "firewall_enabled":firewall}
            response=session.post(args.server+"/api/agent/heartbeat",json=payload,timeout=12)
            if response.status_code==401:
                print("Device token was revoked or is invalid; stopping.");return 3
            response.raise_for_status()
            if firewall is False and previous_firewall is not False:
                session.post(args.server+"/api/agent/event",params={"kind":"warning","message":"Windows Firewall reports one or more profiles disabled"},timeout=10).raise_for_status()
            if firewall is True and previous_firewall is False:
                session.post(args.server+"/api/agent/event",params={"kind":"status","message":"Windows Firewall profiles are enabled again"},timeout=10).raise_for_status()
            previous_firewall=firewall
            print("Heartbeat sent:",time.strftime("%Y-%m-%d %H:%M:%S"))
        except requests.exceptions.SSLError:
            print("TLS certificate verification failed. Check the HTTPS certificate; do not disable verification.",file=sys.stderr)
        except requests.RequestException as exc:
            print("Cloud connection error:",exc,file=sys.stderr)
        time.sleep(max(10,args.interval))
if __name__=="__main__": raise SystemExit(main())
