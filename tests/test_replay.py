import hashlib, hmac, json, subprocess, sys, tempfile, threading, time, unittest, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SECRET = "whsec_ci_key"

class SigSrv(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        sig = self.headers.get("X-Signature-256", "")
        exp = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        self.send_response(200 if hmac.compare_digest(sig, exp) else 401)
        self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass

class TestWebhookReplay(unittest.TestCase):
    def test_hmac_pass_and_tamper_fail(self):
        srv = HTTPServer(("127.0.0.1", 0), SigSrv); port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                log = Path(d) / "e.jsonl"
                log.write_text(json.dumps({"path": "/h", "method": "POST", "headers": {}, "body": "{}"}) + "\n")
                ok = subprocess.run([sys.executable, "webhookreplay.py", "replay", str(log), "--target", f"http://127.0.0.1:{port}/h", "--sign-secret", SECRET], capture_output=True, text=True)
                bad = subprocess.run([sys.executable, "webhookreplay.py", "replay", str(log), "--target", f"http://127.0.0.1:{port}/h", "--sign-secret", SECRET, "--tamper-sig"], capture_output=True, text=True)
                self.assertEqual(ok.returncode, 0); self.assertEqual(bad.returncode, 1)
        finally:
            srv.shutdown(); srv.server_close()

if __name__ == "__main__":
    unittest.main()
