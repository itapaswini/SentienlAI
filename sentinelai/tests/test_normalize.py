import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agent import detect
from normalize import normalize


def titles(text):
    events, skipped = normalize(text)
    incidents, _ = detect("\n".join(json.dumps(e) for e in events))
    return [c["rule"] for i in incidents for c in i["chain"]], events, skipped


class NormalizeTests(unittest.TestCase):
    def test_ssh_brute_force(self):
        log = "\n".join(f"Dec 20 10:00:0{i} host sshd[99]: Failed password for invalid user admin from 203.0.113.5 port 4{i} ssh2" for i in range(6))
        self.assertIn("Brute-force attack", titles(log)[0])

    def test_nginx_traversal_and_static_assets(self):
        log = ('203.0.113.9 - - [20/Dec/2026:10:00:00 +0530] "GET /a?f=../../etc/passwd HTTP/1.1" 403 12 "-" "curl"\n'
               '203.0.113.9 - - [20/Dec/2026:10:00:01 +0530] "GET /site.css HTTP/1.1" 200 12 "-" "curl"')
        rules, events, skipped = titles(log)
        self.assertIn("Path traversal attempt", rules)
        self.assertEqual({e["eventName"] for e in events}, {"AccessDenied", "PathTraversal"})
        self.assertEqual(skipped, 0)

    def test_csv(self):
        log = "timestamp,username,ip,action,status\n" + "".join(f"2026-12-20T10:00:0{i}Z,bob,1.2.3.4,login,failed\n" for i in range(5))
        self.assertIn("Brute-force attack", titles(log)[0])

    def test_json_array_with_other_field_names(self):
        log = json.dumps([{"time": 1797760000 + i, "user": "eve", "src_ip": "1.1.1.1", "event": "login_failed"} for i in range(3)]
                         + [{"time": 1797760010, "user": "eve", "src_ip": "1.1.1.1", "event": "login", "success": True}], indent=2)
        self.assertIn("Possible credential guessing", titles(log)[0])

    def test_windows_and_cloudtrail(self):
        win = "\n".join(json.dumps({"EventID": 4625, "TargetUserName": "admin", "IpAddress": "10.0.0.1", "TimeCreated": f"2026-12-20T10:00:0{i}Z"}) for i in range(5))
        self.assertIn("Brute-force attack", titles(win)[0])
        trail = json.dumps({"Records": [{"eventTime": "2026-12-20T10:00:00Z", "eventName": "DeleteBucket", "errorCode": "AccessDenied",
                                         "userIdentity": {"userName": "mallory"}, "sourceIPAddress": "2.2.2.2"}]})
        self.assertIn("Probing restricted pages", titles(trail)[0])

    def test_native_events_unchanged(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "sample_logs.jsonl"), encoding="utf-8") as f:
            raw = f.read()
        self.assertEqual(normalize(raw), ([json.loads(x) for x in raw.splitlines() if x.strip()], 0))

    def test_unreadable_text_is_counted(self):
        self.assertEqual(normalize("hello world\nnot a log"), ([], 2))


if __name__ == "__main__":
    unittest.main()