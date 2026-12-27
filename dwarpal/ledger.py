"""Tamper-evident log: every line carries the hash of the line before it.

With a key, each entry is an HMAC, so someone who edits the file cannot
simply recompute the chain. Without a key it only catches accidental or
careless edits.
"""
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

START = "0" * 64


def _seal(body, prev, key):
    msg = (prev + json.dumps(body, sort_keys=True, ensure_ascii=False)).encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest() if key else hashlib.sha256(msg).hexdigest()


def append(path, body, key=b""):
    prev = START
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    prev = json.loads(line)["seal"]
    body = dict(body, time=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"body": body, "prev": prev, "seal": _seal(body, prev, key)}, ensure_ascii=False) + "\n")


def verify(path, key=b""):
    """Return (entries checked, error text or None)."""
    prev, n = START, 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            try:
                e = json.loads(line)
                good = e["prev"] == prev and hmac.compare_digest(e["seal"], _seal(e["body"], prev, key))
            except (ValueError, KeyError, TypeError):
                good = False
            if not good:
                return n, f"entry {n} was changed, removed or sealed with a different key"
            prev = e["seal"]
    return n, None
