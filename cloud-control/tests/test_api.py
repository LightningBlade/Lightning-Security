import os
import sys
import tempfile
import unittest
from pathlib import Path

# Make the cloud-control directory importable when pytest runs from the
# repository root (as it does in GitHub Actions).
CLOUD_CONTROL_DIR = Path(__file__).resolve().parents[1]
if str(CLOUD_CONTROL_DIR) not in sys.path:
    sys.path.insert(0, str(CLOUD_CONTROL_DIR))

from fastapi.testclient import TestClient
import app as cloud


class CloudApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cloud.DB = os.path.join(self.tmp.name, "test.db")
        cloud.TOKEN_SECRET = "test-secret-that-is-long-enough-for-signing"
        cloud.TOKEN_SECRET_CONFIGURED = True
        cloud.ADMIN_PASSWORD = "test-admin-password"
        cloud.init_db()
        self.client = TestClient(cloud.app, base_url="http://127.0.0.1")
        login = self.client.post("/api/login", json={"password": cloud.ADMIN_PASSWORD})
        self.assertEqual(login.status_code, 200)
        self.headers = {"Authorization": "Bearer " + login.json()["access_token"]}

    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()

    def test_login_and_enroll_device(self):
        response = self.client.post("/api/devices", headers=self.headers,
                                    json={"name": "Test PC", "os": "Windows"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["device_token"])
        self.assertEqual(self.client.get("/api/devices", headers=self.headers).json()["devices"][0]["name"], "Test PC")

    def test_agent_heartbeat_and_revoke(self):
        enrolled = self.client.post("/api/devices", headers=self.headers,
                                    json={"name": "Agent PC", "os": "Windows"}).json()
        device_headers = {"Authorization": "Bearer " + enrolled["device_token"]}
        beat = self.client.post("/api/agent/heartbeat", headers=device_headers,
            json={"hostname": "Agent PC", "os": "Windows", "cpu_percent": 12.0,
                  "memory_percent": 35.0, "firewall_enabled": True})
        self.assertEqual(beat.status_code, 200)
        device_id = enrolled["id"]
        self.assertEqual(self.client.delete("/api/devices/" + device_id, headers=self.headers).status_code, 200)
        self.assertEqual(self.client.post("/api/agent/heartbeat", headers=device_headers,
            json={"hostname": "Agent PC", "os": "Windows"}).status_code, 401)

    def test_admin_required(self):
        self.assertEqual(self.client.get("/api/devices").status_code, 401)


if __name__ == "__main__":
    unittest.main()
