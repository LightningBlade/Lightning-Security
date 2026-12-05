import hashlib

from lightning_security import virustotal


class Response:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def test_sha256_file(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"lightning")
    assert virustotal.sha256_file(sample) == hashlib.sha256(b"lightning").hexdigest()


def test_hash_lookup_returns_none_without_upload(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"sample")
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return Response(status_code=404)

    monkeypatch.setenv("VT_API_KEY", "test-key")
    monkeypatch.setattr(virustotal.requests, "get", fake_get)
    assert virustotal.lookup_hash(sample) is None
    assert len(calls) == 1
    assert "/files/" in calls[0][0]
    assert calls[0][1]["headers"]["x-apikey"] == "test-key"


def test_summary_counts_and_engine_detections():
    report = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 2, "suspicious": 1, "undetected": 60, "harmless": 3
                },
                "last_analysis_results": {
                    "Engine A": {"category": "malicious", "result": "Trojan.Test"},
                    "Engine B": {"category": "suspicious", "result": "Riskware.Test"},
                    "Engine C": {"category": "undetected", "result": None},
                },
            }
        }
    }
    result = virustotal._summary(report, "a" * 64)
    assert result["malicious"] == 2
    assert result["suspicious"] == 1
    assert result["total"] == 66
    assert len(result["detections"]) == 2
