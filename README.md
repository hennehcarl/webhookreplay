# webhookreplay

Zero-dependency local webhook recorder and deterministic replay CLI for testing idempotency and event handlers locally.

## Usage
    webhookreplay record --port 8787 --out events.jsonl
    webhookreplay replay events.jsonl --target http://127.0.0.1:8000/webhook --repeat 2
    webhookreplay replay events.jsonl --target http://127.0.0.1:8000/webhook --json
