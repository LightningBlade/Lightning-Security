import hashlib
import json
from pathlib import Path

from lightning_security.engine import load_hash_signatures, scan_file, scan_path

EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def test_eicar_test_file_is_detected(tmp_path):
    sample = tmp_path / "eicar.com"
    sample.write_bytes(EICAR)
    finding = scan_file(sample)
    assert finding is not None
    assert finding.verdict == "TEST-DETECTION"
    assert finding.reason == "EICAR antivirus test file"


def test_exact_sha256_signature_is_detected(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"known test bytes")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    finding = scan_file(sample, {digest: "Test.Signature"})
    assert finding is not None
    assert finding.verdict == "DETECTED"
    assert finding.reason == "Test.Signature"


def test_clean_file_has_no_match(tmp_path):
    sample = tmp_path / "notes.txt"
    sample.write_text("ordinary personal notes", encoding="utf-8")
    assert scan_file(sample) is None


def test_load_hash_database_validates_entries(tmp_path):
    database = tmp_path / "signatures.json"
    digest = "a" * 64
    database.write_text(json.dumps({digest: "Example.Test"}), encoding="utf-8")
    assert load_hash_signatures(database) == {digest: "Example.Test"}


def test_scan_path_reports_findings(tmp_path):
    (tmp_path / "test.com").write_bytes(EICAR)
    (tmp_path / "clean.txt").write_text("hello", encoding="utf-8")
    result = scan_path(tmp_path)
    assert result.scanned == 2
    assert len(result.findings) == 1
