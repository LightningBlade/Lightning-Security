"""Fail-closed Ed25519 manifest verifier; does not install updates."""
import base64,json,os,requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
RELEASE_API="https://api.github.com/repos/LightningBlade/Lightning-Security/releases/latest"
def verify_signed_manifest(manifest,signature_b64):
    key_b64=os.environ.get("LIGHTNING_UPDATE_PUBLIC_KEY_B64","")
    if not key_b64: return False
    try:
        key=Ed25519PublicKey.from_public_bytes(base64.b64decode(key_b64,validate=True))
        key.verify(base64.b64decode(signature_b64,validate=True),manifest); data=json.loads(manifest)
        return isinstance(data,dict) and isinstance(data.get("version"),str) and isinstance(data.get("sha256"),str) and len(data["sha256"])==64
    except Exception: return False
def get_latest_verified_manifest():
    r=requests.get(RELEASE_API,timeout=15,headers={"Accept":"application/vnd.github+json"}); r.raise_for_status()
    assets={a["name"]:a["browser_download_url"] for a in r.json().get("assets",[])}
    if not {"update-manifest.json","update-manifest.sig"}.issubset(assets): raise RuntimeError("Signed manifest missing.")
    m=requests.get(assets["update-manifest.json"],timeout=15); m.raise_for_status()
    s=requests.get(assets["update-manifest.sig"],timeout=15); s.raise_for_status()
    if not verify_signed_manifest(m.content,s.text.strip()): raise RuntimeError("Signature invalid; update rejected.")
    return json.loads(m.content)
