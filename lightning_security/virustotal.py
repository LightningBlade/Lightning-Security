"""VirusTotal v3 integration.

Hash lookups do not upload file contents. Uploads are only performed after an
explicit user confirmation in the desktop UI. VirusTotal submissions may be
shared with its security partners/community; never upload confidential files.
"""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

import requests

API_ROOT = "https://www.virustotal.com/api/v3"
MAX_UPLOAD_BYTES = 32 * 1024 * 1024
TIMEOUT = (10, 30)


class VirusTotalError(RuntimeError):
    pass


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _headers(api_key: str) -> dict[str, str]:
    if not api_key or not api_key.strip():
        raise VirusTotalError(
            "VirusTotal API key is missing. Set the VT_API_KEY environment variable."
        )
    return {"x-apikey": api_key.strip()}


def _summary(report: dict, sha256: str) -> dict:
    attributes = report.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or {}
    results = attributes.get("last_analysis_results") or {}
    detections = []
    for engine, item in results.items():
        category = item.get("category")
        if category in {"malicious", "suspicious"}:
            detections.append({
                "engine": engine,
                "category": category,
                "result": item.get("result") or "Detection",
            })
    return {
        "sha256": sha256,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "total": sum(int(v or 0) for v in stats.values()),
        "detections": detections,
        "permalink": "https://www.virustotal.com/gui/file/" + sha256,
    }


def lookup_hash(path: str | Path, api_key: str | None = None) -> dict | None:
    """Return the existing VirusTotal report, or None when the hash is unknown."""
    key = api_key or os.environ.get("VT_API_KEY", "")
    digest = sha256_file(path)
    response = requests.get(
        f"{API_ROOT}/files/{digest}", headers=_headers(key), timeout=TIMEOUT
    )
    if response.status_code == 404:
        return None
    if response.status_code == 401:
        raise VirusTotalError("VirusTotal rejected the API key (401 Unauthorized).")
    if response.status_code == 429:
        raise VirusTotalError("VirusTotal API rate limit reached. Try again later.")
    response.raise_for_status()
    return _summary(response.json(), digest)


def upload_and_wait(path: str | Path, api_key: str | None = None,
                    wait_seconds: int = 90) -> dict:
    """Upload a user-approved file (max 32 MiB) and wait for its analysis report."""
    key = api_key or os.environ.get("VT_API_KEY", "")
    item = Path(path)
    size = item.stat().st_size
    if size > MAX_UPLOAD_BYTES:
        raise VirusTotalError("This file exceeds the 32 MiB upload limit.")
    headers = _headers(key)
    with item.open("rb") as stream:
        response = requests.post(
            f"{API_ROOT}/files",
            headers=headers,
            files={"file": (item.name, stream)},
            timeout=(15, 120),
        )
    if response.status_code == 401:
        raise VirusTotalError("VirusTotal rejected the API key (401 Unauthorized).")
    if response.status_code == 429:
        raise VirusTotalError("VirusTotal API rate limit reached. Try again later.")
    response.raise_for_status()
    analysis_id = response.json()["data"]["id"]
    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        check = requests.get(
            f"{API_ROOT}/analyses/{analysis_id}", headers=headers, timeout=TIMEOUT
        )
        if check.status_code == 429:
            raise VirusTotalError("VirusTotal API rate limit reached while checking analysis.")
        check.raise_for_status()
        data = check.json().get("data", {}).get("attributes", {})
        if data.get("status") == "completed":
            digest = sha256_file(item)
            # Retrieve the canonical file report so engine results are consistent.
            report = requests.get(
                f"{API_ROOT}/files/{digest}", headers=headers, timeout=TIMEOUT
            )
            report.raise_for_status()
            return _summary(report.json(), digest)
        time.sleep(3)
    raise VirusTotalError(
        "VirusTotal accepted the upload, but analysis is still pending. "
        "Try scanning the same file again in a few minutes."
    )
