import argparse
import os
import sys
from pathlib import Path

from . import __version__, engine, gate, ledger, persist, report, watch


def _files(paths):
    for p in map(Path, paths):
        if p.is_dir():
            yield from (f for f in sorted(p.rglob("*")) if f.is_file() and not f.is_symlink())
        else:
            yield p


def _key(path):
    return Path(path).read_bytes().strip() if path else b""


def _emit(results, a):
    if a.html:
        Path(a.html).write_text(report.as_html(results), encoding="utf-8")
    if a.stix:
        Path(a.stix).write_text(report.stix(results), encoding="utf-8")
    print(report.as_json(results) if a.json else report.text(results, a.hindi))


def main(argv=None):
    p = argparse.ArgumentParser(prog="dwarpal", description="Offline gatekeeper for files entering Linux desktops.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="inspect files or folders")
    s.add_argument("paths", nargs="+")
    s.add_argument("--outside", action="store_true", help="files came by mail, download or USB: also report shortcuts that do more than start a program")
    h = sub.add_parser("audit", help="inspect everything that starts by itself on this machine or a mounted disk")
    h.add_argument("--root", default="/")
    h.add_argument("--all", action="store_true", help="also show clean entries")
    for q in (s, h):
        q.add_argument("--json", action="store_true")
        q.add_argument("--hindi", action="store_true")
        q.add_argument("--html", metavar="FILE")
        q.add_argument("--stix", metavar="FILE")
    g = sub.add_parser("gate", help="copy only clean documents from SOURCE to DEST")
    g.add_argument("source")
    g.add_argument("dest")
    g.add_argument("--held", required=True, help="folder for files that were stopped")
    g.add_argument("--log", required=True)
    g.add_argument("--key", help="file holding the secret that seals the log")
    g.add_argument("--operator", default=os.environ.get("USER", ""))
    v = sub.add_parser("verify-log", help="check that the transfer log was not altered")
    v.add_argument("log")
    v.add_argument("--key")
    base = watch.HOME / "dwarpal"
    w = sub.add_parser("watch", help="live protection: hold dangerous files as they arrive")
    w.add_argument("folders", nargs="*", help="default: Downloads and Desktop")
    w.add_argument("--held", default=str(base / "held"))
    w.add_argument("--log", default=str(base / "activity.jsonl"))
    w.add_argument("--key")
    q = sub.add_parser("held", help="list files that live protection stopped")
    q.add_argument("--held", default=str(base / "held"))
    q = sub.add_parser("restore", help="put a stopped file back")
    q.add_argument("id")
    q.add_argument("--held", default=str(base / "held"))
    q = sub.add_parser("setup", help="start live protection now and at every login")
    q.add_argument("--remove", action="store_true")
    a = p.parse_args(argv)

    if a.cmd == "setup":
        print(watch.setup(a.remove))
        return 0
    if a.cmd == "held":
        for i in watch.held_items(a.held):
            print(f"{i['id']}  score {i['score']}  {i['from']!r}\n    " + "\n    ".join(i["why"][:3]))
        return 0
    if a.cmd == "restore":
        try:
            print("Restored to", watch.restore(a.id, a.held))
            return 0
        except (OSError, ValueError) as e:
            print(f"dwarpal: {e}", file=sys.stderr)
            return 1
    if a.cmd == "watch":
        folders = a.folders or [str(watch.HOME / f) for f in watch.DEFAULT_FOLDERS]
        Path(a.log).parent.mkdir(parents=True, exist_ok=True)
        try:
            watch.Watcher(folders, a.held, a.log, _key(a.key)).run()
        except KeyboardInterrupt:
            return 0

    if a.cmd == "verify-log":
        n, error = ledger.verify(a.log, _key(a.key))
        print(f"FAILED: {error}" if error else f"OK: {n} entries intact")
        return 2 if error else 0
    if a.cmd == "gate":
        done = gate.run(a.source, a.dest, a.held, a.log, _key(a.key), a.operator)
        for r, ok, why in done:
            print(f"{'PASSED' if ok else 'HELD':<7}{r.path!r}  ({why})")
        return 0 if all(ok for _, ok, _ in done) else 1
    if a.cmd == "audit":
        results = persist.audit(a.root)
        checked = len(results)
        if not a.all:
            results = [r for r in results if r.verdict != engine.ALLOW]
        if not a.json:
            print(f"{checked} startup entries checked, {len(results)} shown")
    else:
        results = []
        for f in _files(a.paths):
            try:
                with open(f, "rb") as fh:
                    results.append(engine.scan(fh.read(engine.MAX_FILE + 1), str(f), outside=a.outside))
            except OSError as e:
                print(f"dwarpal: {f}: {e.strerror}", file=sys.stderr)
                results.append(engine.Result(str(f), needs_review=True, notes=["Could not read"]))
    _emit(results, a)
    worst = {r.verdict for r in results}
    return 2 if engine.BLOCK in worst else 1 if engine.REVIEW in worst else 0
