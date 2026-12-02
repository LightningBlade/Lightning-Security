import platform
from lightning_security.security import windows_supported
def test_non_windows_rejected(monkeypatch):
    monkeypatch.setattr(platform,"system",lambda:"Linux")
    assert windows_supported()[0] is False
def test_windows_7_rejected(monkeypatch):
    monkeypatch.setattr(platform,"system",lambda:"Windows"); monkeypatch.setattr(platform,"version",lambda:"6.1.7601")
    assert windows_supported()[0] is False
def test_windows_10_supported(monkeypatch):
    monkeypatch.setattr(platform,"system",lambda:"Windows"); monkeypatch.setattr(platform,"version",lambda:"10.0.19045")
    assert windows_supported()[0] is True
