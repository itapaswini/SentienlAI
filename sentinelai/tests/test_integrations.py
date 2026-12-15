import json
import os
import tempfile
import unittest
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unittest.mock import patch


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {
            "SENTINEL_APPS_FILE": os.path.join(self.tmp.name, "apps.json"),
            "SENTINEL_EVENTS_FILE": os.path.join(self.tmp.name, "events.jsonl"),
        })
        self.env.start()
        import integrations
        self.mod = integrations
        self.mod.APPS_FILE = os.environ["SENTINEL_APPS_FILE"]
        self.mod.EVENTS_FILE = os.environ["SENTINEL_EVENTS_FILE"]

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_register_and_ingest_authenticated_event(self):
        app, token = self.mod.create_app("Demo", "https://example.com")
        ok, count = self.mod.ingest_events(app["id"], token, [{
            "eventName": "ViewFees",
            "userIdentity": {"user": "alice", "role": "student"},
            "requestParameters": {"target": "bob"},
            "outcome": "Success",
        }])
        self.assertTrue(ok)
        self.assertEqual(count, 1)
        event = json.loads(self.mod.read_integration_events().strip())
        self.assertEqual(event["userIdentity"]["user"], "Demo/alice")
        self.assertEqual(event["requestParameters"]["target"], "Demo/bob")
        self.assertEqual(event["applicationId"], app["id"])

    def test_reject_invalid_token(self):
        app, _ = self.mod.create_app("Demo", "https://example.com")
        ok, message = self.mod.ingest_events(app["id"], "wrong-token", [{
            "eventName": "ConsoleLogin"
        }])
        self.assertFalse(ok)
        self.assertEqual(message, "Invalid integration token.")

    def test_reject_localhost_and_bad_schemes(self):
        for url in ("http://localhost:5000", "file:///etc/passwd", "https://user:pass@example.com"):
            with self.assertRaises(ValueError):
                self.mod.validate_app_url(url)

    def test_duplicate_url_rejected(self):
        self.mod.create_app("One", "https://example.com/")
        with self.assertRaises(ValueError):
            self.mod.create_app("Two", "https://example.com/")

    def test_event_batch_limits(self):
        with self.assertRaises(ValueError):
            self.mod.ingest_events("missing", "token", [])

if __name__ == "__main__":
    unittest.main()
