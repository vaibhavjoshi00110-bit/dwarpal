"""Transfer gate between two networks, or from a USB drive to a desktop.

Default deny: only document types that pass inspection are copied across.
Programs, scripts and launchers are always held, whatever their score.
"""
import os
import re
from pathlib import Path

from . import engine, ledger

PASS_TYPES = {"pdf", "png", "jpeg", "text", "office", "archive"}


def decide(r):
    """Return (allowed, reason)."""
    if r.verdict != engine.ALLOW:
        return False, f"{r.verdict.lower()}: score {r.score}" if r.score >= engine.REVIEW_AT else "could not be fully inspected"
    for part in r.walk():
        if part.kind not in PASS_TYPES:
            return False, f"policy: {part.kind} files do not cross the gate"
    return True, "clean document"


def _safe_name(rel):
    return "/".join(re.sub(r"[^\w .()+@-]", "_", p, flags=re.UNICODE) for p in Path(rel).parts if p not in ("..", "/"))


def _write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def run(source, dest, held, log, key=b"", operator=""):
    source, dest, held = Path(source), Path(dest), Path(held)
    results = []
    for folder, dirs, files in os.walk(source, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            p = Path(folder) / name
            rel = p.relative_to(source).as_posix()
            if p.is_symlink() or not p.is_file():
                r, allowed, why = engine.Result(rel, kind="link", needs_review=True), False, "policy: links do not cross the gate"
            else:
                # Read once and write those same bytes, so the file cannot be
                # swapped between the check and the copy.
                with open(p, "rb") as f:
                    data = f.read(engine.MAX_FILE + 1)
                r = engine.scan(data, rel, outside=True)
                allowed, why = decide(r)
                if allowed:
                    try:
                        _write(dest / _safe_name(rel), data, 0o644)
                    except FileExistsError:
                        allowed, why = False, "a file with this name already exists at the destination"
                if not allowed and len(data) <= engine.MAX_FILE:
                    try:
                        _write(held / (r.sha256 + ".held"), data, 0o400)
                    except FileExistsError:
                        pass
            ledger.append(log, {"file": rel, "sha256": r.sha256, "size": r.size, "kind": r.kind,
                                "score": r.score, "rules": sorted({f.rule for x in r.walk() for f in x.findings}),
                                "action": "passed" if allowed else "held", "reason": why, "operator": operator}, key)
            results.append((r, allowed, why))
    return results
