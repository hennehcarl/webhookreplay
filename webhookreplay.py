#!/usr/bin/env python3
"""webhookreplay - Zero-dependency local webhook recorder & deterministic replayer."""

import argparse
import datetime
import http.server
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

VERSION = "0.1.0"


def record_webhooks(port: int, out_path: Path, max_events: int | None) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal count
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            headers = {k: v for k, v in self.headers.items()}
            record = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "method": self.command,
                "path": self.path,
                "headers": headers,
                "body": raw_body,
            }
            with out_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

            count += 1
            print(f"[recorded #{count}] {self.command} {self.path} ({length} bytes) -> {out_path}")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "recorded", "id": count}).encode("utf-8"))

            if max_events is not None and count >= max_events:
                raise KeyboardInterrupt

        def log_message(self, format, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Listening on http://127.0.0.1:{port} (Ctrl+C to stop)...")
    try:
        server.serve_forever()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        server.server_close()
    print(f"\nSaved {count} event(s) to {out_path}")
    return 0


def replay_webhooks(log_path: Path, target: str, repeat: int, as_json: bool) -> int:
    if not log_path.is_file():
        msg = f"Fixture log not found: {log_path}"
        print(json.dumps({"error": msg}, indent=2) if as_json else f"Error: {msg}", file=sys.stderr)
        return 2

    lines = [line.strip() for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    events = [json.loads(line) for line in lines]

    results: list[dict] = []
    failures = 0

    for attempt in range(1, repeat + 1):
        for idx, ev in enumerate(events, start=1):
            body_bytes = (ev.get("body") or "").encode("utf-8")
            req = urllib.request.Request(target, data=body_bytes, method=ev.get("method") or "POST")
            for k, v in (ev.get("headers") or {}).items():
                if k.lower() in {"host", "content-length"}:
                    continue
                req.add_header(k, v)

            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    status_code = resp.status
                    ok = 200 <= status_code < 300
            except urllib.error.HTTPError as exc:
                status_code = exc.code
                ok = False
            except Exception as exc:
                status_code = 0
                ok = False
                if not ok:
                    failures += 1
                results.append({
                    "attempt": attempt,
                    "event": idx,
                    "path": ev.get("path", "/"),
                    "status": status_code,
                    "ok": ok,
                    "error": str(exc),
                })
                continue

            if not ok:
                failures += 1
            results.append({
                "attempt": attempt,
                "event": idx,
                "path": ev.get("path", "/"),
                "status": status_code,
                "ok": ok,
            })

    if as_json:
        print(json.dumps({
            "version": VERSION,
            "target": target,
            "repeat": repeat,
            "summary": {"total_requests": len(results), "failures": failures},
            "results": results,
        }, indent=2))
        return 1 if failures > 0 else 0

    print(f"\n=== webhookreplay -> {target} (repeat={repeat}) ===")
    for r in results:
        state = "PASS" if r["ok"] else "FAIL"
        err_suffix = f" ({r['error']})" if r.get("error") else ""
        print(f"  [{state}] attempt={r['attempt']} event=#{r['event']} {r['path']} -> HTTP {r['status']}{err_suffix}")
    print(f"\nSummary: {len(results) - failures} passed, {failures} failed\n")
    return 1 if failures > 0 else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-dependency local webhook recorder & replayer.")
    parser.add_argument("--version", action="version", version=f"webhookreplay {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    rec = sub.add_parser("record", help="Listen locally and save incoming webhook payloads")
    rec.add_argument("--port", type=int, default=8787, help="Port to listen on (default: 8787)")
    rec.add_argument("--out", type=Path, default=Path("webhooks.jsonl"), help="Output JSONL log path")
    rec.add_argument("--max", type=int, default=None, help="Stop after capturing N requests")

    rep = sub.add_parser("replay", help="Replay captured webhook events against a target URL")
    rep.add_argument("log", type=Path, help="Path to captured .jsonl fixture log")
    rep.add_argument("--target", required=True, help="Target endpoint URL (e.g., http://127.0.0.1:8000/webhook)")
    rep.add_argument("--repeat", type=int, default=1, help="Number of times to replay the sequence (default: 1)")
    rep.add_argument("--json", action="store_true", dest="as_json", help="Output structured JSON report")

    args = parser.parse_args()
    if args.command == "record":
        return record_webhooks(args.port, args.out, args.max)
    if args.command == "replay":
        return replay_webhooks(args.log, args.target, args.repeat, args.as_json)
    return 2


if __name__ == "__main__":
    sys.exit(main())
