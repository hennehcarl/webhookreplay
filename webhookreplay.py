#!/usr/bin/env python3
"""webhookreplay - Zero-dependency local webhook recorder & deterministic replayer."""

import argparse
import datetime
import hashlib
import hmac
import http.server
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "0.2.0"


def sign_payload(secret: str, body_bytes: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def record_webhooks(port: int, out_path: Path, max_events: int | None) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    server_holder: list[http.server.ThreadingHTTPServer] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal count
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            record = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers.items()),
                "body": raw_body,
            }
            with out_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
            count += 1
            print(f"[recorded #{count}] {self.command} {self.path} ({length} bytes)")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "recorded", "id": count}).encode("utf-8"))
            if max_events is not None and count >= max_events and server_holder:
                threading.Thread(target=server_holder[0].shutdown, daemon=True).start()

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server_holder.append(server)
    print(f"Listening on http://127.0.0.1:{port} (Ctrl+C to stop)...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print(f"Saved {count} event(s) to {out_path}")
    return 0


def replay_webhooks(
    log_path: Path,
    target: str,
    repeat: int,
    sign_secret: str | None,
    sig_header: str,
    tamper_sig: bool,
    as_json: bool,
) -> int:
    if not log_path.is_file():
        msg = f"Fixture log not found: {log_path}"
        print(json.dumps({"error": msg}, indent=2) if as_json else f"Error: {msg}", file=sys.stderr)
        return 2

    lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    events = [json.loads(ln) for ln in lines]
    results: list[dict] = []
    failures = 0

    for attempt in range(1, repeat + 1):
        for idx, ev in enumerate(events, start=1):
            body_bytes = (ev.get("body") or "").encode("utf-8")
            req = urllib.request.Request(target, data=body_bytes, method=ev.get("method") or "POST")
            for k, v in (ev.get("headers") or {}).items():
                if k.lower() in {"host", "content-length", sig_header.lower()}:
                    continue
                req.add_header(k, v)

            if sign_secret:
                sig = sign_payload(sign_secret, body_bytes)
                if tamper_sig:
                    sig = sig[:-4] + ("0000" if not sig.endswith("0000") else "ffff")
                req.add_header(sig_header, sig)

            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    status_code = resp.status
                    ok = 200 <= status_code < 300
            except urllib.error.HTTPError as exc:
                status_code = exc.code
                ok = False
            except Exception as exc:
                failures += 1
                results.append({
                    "attempt": attempt, "event": idx, "path": ev.get("path", "/"),
                    "status": 0, "ok": False, "error": str(exc),
                })
                continue

            if not ok:
                failures += 1
            results.append({
                "attempt": attempt, "event": idx, "path": ev.get("path", "/"),
                "status": status_code, "ok": ok,
            })

    if as_json:
        print(json.dumps({
            "version": VERSION, "target": target, "repeat": repeat,
            "summary": {"total_requests": len(results), "failures": failures},
            "results": results,
        }, indent=2))
        return 1 if failures > 0 else 0

    print(f"\n=== webhookreplay -> {target} (repeat={repeat}) ===")
    for r in results:
        state = "PASS" if r["ok"] else "FAIL"
        err = f" ({r['error']})" if r.get("error") else ""
        print(f"  [{state}] attempt={r['attempt']} event=#{r['event']} {r['path']} -> HTTP {r['status']}{err}")
    print(f"\nSummary: {len(results) - failures} passed, {failures} failed\n")
    return 1 if failures > 0 else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency local webhook recorder & replayer.")
    parser.add_argument("--version", action="version", version=f"webhookreplay {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    rec = sub.add_parser("record", help="Listen locally and save incoming webhook payloads")
    rec.add_argument("--port", type=int, default=8787)
    rec.add_argument("--out", type=Path, default=Path("webhooks.jsonl"))
    rec.add_argument("--max", type=int, default=None)

    rep = sub.add_parser("replay", help="Replay captured webhook events against a target URL")
    rep.add_argument("log", type=Path)
    rep.add_argument("--target", required=True)
    rep.add_argument("--repeat", type=int, default=1)
    rep.add_argument("--sign-secret", default=None, help="HMAC-SHA256 secret to sign replayed payloads")
    rep.add_argument("--sig-header", default="X-Signature-256", help="Signature header name (default: X-Signature-256)")
    rep.add_argument("--tamper-sig", action="store_true", help="Corrupt HMAC signature to test rejection")
    rep.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args()
    if args.command == "record":
        return record_webhooks(args.port, args.out, args.max)
    if args.command == "replay":
        return replay_webhooks(args.log, args.target, args.repeat, args.sign_secret, args.sig_header, args.tamper_sig, args.as_json)
    return 2


if __name__ == "__main__":
    sys.exit(main())
