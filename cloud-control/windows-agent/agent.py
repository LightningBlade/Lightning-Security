"""Lightning Security Windows telemetry agent (preview).

Sends CPU, memory, hostname, OS and Windows Firewall profile status over HTTPS.
It does not scan files, block malware, change firewall rules, or control the PC.
"""
import argparse, os, platform, subprocess, sys, time
import psutil, requests

def firewall_enabled():
    if platform.system() != "Windows": return None
    try:
        p=subprocess.run(["powershell","-NoProfile","-NonInteractive","-Command",
          "(Get-NetFirewallProfile | Where-Object {$_.Enabled -contains $false}).Count"],
          capture_output=True,text=True,timeout=8,check=True)
        return p.stdout.strip()=="0"
    except Exception: return None

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--server",default=os.getenv("LS_CLOUD_URL","").rstrip("/"))
    parser.add_argument("--interval",type=int,default=20)
    args=parser.parse_args()
    token=os.getenv("LS_DEVICE_TOKEN","")
    if not args.server.startswith("https://"):
        print("Set LS_CLOUD_URL to your HTTPS cloud API URL.",file=sys.stderr);return 2
    if not token:
        print("Set LS_DEVICE_TOKEN to the one-time enrollment token.",file=sys.stderr);return 2
    session=requests.Session()
    session.headers.update({"Authorization":"Bearer "+token,"User-Agent":"LightningSecurityAgent/0.2"})
    while True:
        try:
            vm=psutil.virtual_memory()
            payload={"hostname":platform.node(),"os":platform.platform(),"agent_version":"0.2.0",
              "cpu_percent":psutil.cpu_percent(interval=1),"memory_percent":vm.percent,
              "firewall_enabled":firewall_enabled()}
            response=session.post(args.server+"/api/agent/heartbeat",json=payload,timeout=12)
            if response.status_code==401:
                print("Device token was revoked or is invalid; stopping.");return 3
            response.raise_for_status()
            if payload["firewall_enabled"] is False:
                session.post(args.server+"/api/agent/event",params={"kind":"warning","message":"Windows Firewall reports one or more profiles disabled"},timeout=10).raise_for_status()
            print("Heartbeat sent:",time.strftime("%Y-%m-%d %H:%M:%S"))
        except requests.exceptions.SSLError:
            print("TLS certificate verification failed. Check the HTTPS certificate; do not disable verification.",file=sys.stderr)
        except requests.RequestException as exc:
            print("Cloud connection error:",exc,file=sys.stderr)
        time.sleep(max(10,args.interval))
if __name__=="__main__": raise SystemExit(main())
