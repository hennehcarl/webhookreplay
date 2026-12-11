# webhookreplay

Zero-dependency local webhook recorder and deterministic replayer with HMAC-SHA256 signing.

## Quick Try

```bash
pip install git+[https://github.com/hennehcarl/webhookreplay.git](https://github.com/hennehcarl/webhookreplay.git)
webhookreplay record --port 8787 --out events.jsonl
webhookreplay replay events.jsonl --target [http://127.0.0.1:8000/webhook](http://127.0.0.1:8000/webhook) --repeat 2 --sign-secret whsec_dev
webhookreplay replay events.jsonl --target [http://127.0.0.1:8000/webhook](http://127.0.0.1:8000/webhook) --sign-secret whsec_dev --tamper-sig
```
