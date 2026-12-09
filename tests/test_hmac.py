import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import unittest

SECRET = "whsec_ci_test_key"


class SigHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        sig = self.headers.get("X-Signature-256", "")
        expected = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(sig, expected)
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        return


class TestWebhookReplayCI(unittest.TestCase):
    def test_record_and_hmac_replay(self):
        srv = HTTPServer(("127.0.0.1", 0), SigHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            with tempfile.TemporaryDirectory() as d:
                log = Path(d) / "events.jsonl"
                rec = subprocess.Popen(
                    [sys.executable, "webhookreplay.py", "record", "--port", "18788", "--out", str(log), "--max", "1"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                time.sleep(0.3)
                req = urllib.request.Request(
                    "http://127.0.0.1:18788/hook",
                    data=b'{"event":"ping"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                rec.wait(timeout=5)
                self.assertEqual(rec.returncode, 0)

                ok_res = subprocess.run(
                    [sys.executable, "webhookreplay.py", "replay", str(log), "--target", f"http://127.0.0.1:{port}/hook", "--sign-secret", SECRET],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(ok_res.returncode, 0)

                bad_res = subprocess.run(
                    [sys.executable, "webhookreplay.py", "replay", str(log), "--target", f"http://127.0.0.1:{port}/hook", "--sign-secret", SECRET, "--tamper-sig"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(bad_res.returncode, 1)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
