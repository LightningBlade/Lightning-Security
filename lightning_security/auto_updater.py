"""Signed-release updater for Lightning Security.

The app only accepts releases with an Ed25519-signed manifest. The signing
private key belongs in the GitHub Actions secret LIGHTNING_UPDATE_PRIVATE_KEY_B64.
"""
from __future__ import annotations
import base64, hashlib, json, os, subprocess, tempfile
from pathlib import Path
from packaging.version import Version, InvalidVersion
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RELEASE_API = "https://api.github.com/repos/LightningBlade/Lightning-Security/releases/latest"
PUBLIC_KEY_B64 = "UbWJIWZe59uf12fcPrIvrS+902Vk+N8++zy9qziUeLc="
TIMEOUT = (10, 60)

class UpdateError(RuntimeError):
    pass

def _verify(manifest: bytes, signature_b64: str) -> dict:
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(PUBLIC_KEY_B64, validate=True))
        key.verify(base64.b64decode(signature_b64, validate=True), manifest)
        data = json.loads(manifest)
        if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("version", "installer", "sha256")):
            raise ValueError("Invalid manifest fields")
        if len(data["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in data["sha256"].lower()):
            raise ValueError("Invalid SHA-256")
        Version(data["version"])
        return data
    except Exception as exc:
        raise UpdateError("The update manifest signature or contents are invalid. Update rejected.") from exc

def check_for_update(current_version: str) -> dict | None:
    try:
        response = requests.get(RELEASE_API, headers={"Accept":"application/vnd.github+json"}, timeout=TIMEOUT)
        response.raise_for_status()
        release = response.json()
        assets = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
        if not {"update-manifest.json", "update-manifest.sig"}.issubset(assets):
            raise UpdateError("This release does not contain a signed update manifest.")
        m = requests.get(assets["update-manifest.json"], timeout=TIMEOUT); m.raise_for_status()
        s = requests.get(assets["update-manifest.sig"], timeout=TIMEOUT); s.raise_for_status()
        data = _verify(m.content, s.text.strip())
        if data["installer"] not in assets:
            raise UpdateError("The signed installer is missing from the release.")
        if Version(data["version"]) <= Version(current_version):
            return None
        data["download_url"] = assets[data["installer"]]
        return data
    except UpdateError:
        raise
    except (requests.RequestException, InvalidVersion, ValueError) as exc:
        raise UpdateError(f"Could not check for updates: {exc}") from exc

def download_verified_update(update: dict) -> Path:
    response = requests.get(update["download_url"], stream=True, timeout=TIMEOUT)
    response.raise_for_status()
    fd, name = tempfile.mkstemp(prefix="LightningSecurity-update-", suffix=".exe")
    digest = hashlib.sha256()
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in response.iter_content(1024 * 1024):
                if chunk:
                    digest.update(chunk); out.write(chunk)
        if digest.hexdigest().lower() != update["sha256"].lower():
            Path(name).unlink(missing_ok=True)
            raise UpdateError("Downloaded installer SHA-256 does not match the signed manifest.")
        return Path(name)
    except Exception:
        Path(name).unlink(missing_ok=True)
        raise
