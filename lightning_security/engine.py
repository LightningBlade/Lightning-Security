"""Independent local file-scanning foundation.

This engine does not call Microsoft Defender. Its built-in detection is deliberately
limited to the EICAR antivirus test string and exact SHA-256 matches in a local
signature database. It is NOT a complete antivirus and must not be marketed as one.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Iterable

# Standard EICAR test string. It is harmless test data, not live malware.
_EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
DEFAULT_MAX_FILE_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    path: str
    verdict: str
    reason: str
    sha256: str


@dataclass(frozen=True)
class ScanSummary:
    scanned: int
    skipped: int
    findings: tuple[Finding, ...]


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_hash_signatures(database: Path | None = None) -> dict[str, str]:
    """Load exact SHA-256 signatures from JSON: {hex_digest: threat_name}."""
    if database is None:
        database = Path(os.environ.get(
            "LIGHTNING_SECURITY_SIGNATURES",
            Path.home() / "AppData/Local/LightningSecurity/signatures.json",
        ))
    if not database.is_file():
        return {}
    data = json.loads(database.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Signature database must be a JSON object.")
    result: dict[str, str] = {}
    for digest, name in data.items():
        digest = str(digest).lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("Invalid SHA-256 entry in signature database.")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Each signature needs a non-empty threat name.")
        result[digest] = name.strip()
    return result


def scan_file(path: str | Path, signatures: dict[str, str] | None = None,
              max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> Finding | None:
    item = Path(path)
    if not item.is_file() or item.is_symlink():
        return None
    try:
        if item.stat().st_size > max_file_bytes:
            return None
        digest = sha256_file(item)
        with item.open("rb") as stream:
            prefix = stream.read(4096)
        if _EICAR in prefix:
            return Finding(str(item), "TEST-DETECTION", "EICAR antivirus test file", digest)
        threat = (signatures or {}).get(digest)
        if threat:
            return Finding(str(item), "DETECTED", threat, digest)
    except (OSError, PermissionError):
        return None
    return None


def scan_path(target: str | Path, signatures: dict[str, str] | None = None,
              max_files: int = 20000,
              max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> ScanSummary:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(str(root))
    if root.is_file():
        candidates: Iterable[Path] = [root]
    else:
        candidates = root.rglob("*")
    scanned = skipped = 0
    findings: list[Finding] = []
    for item in candidates:
        if scanned + skipped >= max_files:
            break
        if item.is_symlink() or not item.is_file():
            continue
        try:
            if item.stat().st_size > max_file_bytes:
                skipped += 1
                continue
        except OSError:
            skipped += 1
            continue
        scanned += 1
        match = scan_file(item, signatures, max_file_bytes)
        if match:
            findings.append(match)
    return ScanSummary(scanned, skipped, tuple(findings))


def quarantine_file(path: str | Path, quarantine_dir: str | Path) -> Path:
    """Move a user-selected finding into a private app folder; never called automatically."""
    import uuid
    source = Path(path).resolve(strict=True)
    if not source.is_file() or source.is_symlink():
        raise ValueError("Only a regular file can be quarantined.")
    destination_dir = Path(quarantine_dir).resolve()
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / (uuid.uuid4().hex + ".quarantined")
    # os.replace is atomic on the same volume. Cross-volume moves are rejected.
    if source.drive.lower() != destination_dir.drive.lower():
        raise OSError("Quarantine must be on the same drive as the source file.")
    os.replace(source, destination)
    return destination


class RealtimeMonitor:
    """Opt-in file event watcher. Detection events are advisory; no files are changed."""
    def __init__(self, callback: Callable[[Finding], None], signatures=None):
        self.callback = callback
        self.signatures = signatures if signatures is not None else load_hash_signatures()
        self._observer = None

    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    def start(self, folders: list[str | Path]) -> None:
        if self.running:
            return
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        callback = self.callback
        signatures = self.signatures

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                if not event.is_directory:
                    finding = scan_file(event.src_path, signatures)
                    if finding:
                        callback(finding)

            def on_modified(self, event):
                if not event.is_directory:
                    finding = scan_file(event.src_path, signatures)
                    if finding:
                        callback(finding)

        observer = Observer()
        handler = Handler()
        for folder in folders:
            path = Path(folder).expanduser().resolve(strict=True)
            if not path.is_dir():
                raise NotADirectoryError(str(path))
            observer.schedule(handler, str(path), recursive=True)
        observer.start()
        self._observer = observer

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
