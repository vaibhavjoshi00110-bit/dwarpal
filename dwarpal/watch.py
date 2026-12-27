"""Live protection: watches folders and holds dangerous files as they arrive.

Only BLOCK verdicts are moved, and every move can be undone with `restore`.
REVIEW verdicts produce a warning and leave the file where it is.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import engine, ledger, plain

HOME = Path.home()
DEFAULT_FOLDERS = ["Downloads", "Desktop"]
PARTIAL = (".part", ".crdownload", ".tmp", ".partial")


def notify(title, body):
    print(f"{title}: {body}", flush=True)
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "--urgency=critical", "--app-name=Dwarpal", "--", title, body],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def hold(path, result, held):
    """Move a file out of reach. Returns the id used to restore it."""
    held.mkdir(parents=True, exist_ok=True, mode=0o700)
    ident = f"{result.sha256[:12]}-{time.time_ns()}"
    target = held / (ident + ".held")
    mode = path.stat().st_mode & 0o777
    shutil.move(str(path), str(target))
    os.chmod(target, 0o400)
    (held / (ident + ".json")).write_text(json.dumps(
        {"id": ident, "from": str(path), "mode": mode, "sha256": result.sha256, "score": result.score,
         "why": [f.info.en for r in result.walk() for f in r.findings]}, ensure_ascii=False, indent=1), encoding="utf-8")
    return ident


def held_items(held):
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(Path(held).glob("*.json"))]


def restore(ident, held):
    if not all(c.isalnum() or c == "-" for c in ident):
        raise ValueError("bad id")
    held = Path(held)
    note = held / (ident + ".json")
    info = json.loads(note.read_text(encoding="utf-8"))
    target = Path(info["from"])
    if target.exists():
        raise FileExistsError(f"{target} already exists")
    os.chmod(held / (ident + ".held"), info["mode"] & 0o666)   # never restored as executable
    shutil.move(str(held / (ident + ".held")), str(target))
    note.unlink()
    return target


class Watcher:
    def __init__(self, folders, held, log, key=b""):
        self.folders, self.held, self.log, self.key = [Path(f) for f in folders], Path(held), str(log), key
        self.done, self.pending = {}, {}
        self.menu = plain.installed_menu() or None

    def _files(self):
        for folder in self.folders:
            for base, dirs, names in os.walk(folder, followlinks=False):
                dirs[:] = [d for d in dirs if Path(base, d) != self.held]
                for n in names:
                    if not n.endswith(PARTIAL):
                        yield Path(base, n)

    def step(self):
        """One pass. A file is scanned once its size and time stop changing."""
        events, alive = [], set()
        for p in self._files():
            try:
                st = p.lstat()
            except OSError:
                continue
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            alive.add(p)
            mark = (st.st_ino, st.st_size, st.st_mtime_ns)
            if self.done.get(p) == mark:
                continue
            if self.pending.get(p) != mark:
                self.pending[p] = mark
                continue
            try:
                with open(p, "rb") as f:
                    r = engine.scan(f.read(engine.MAX_FILE + 1), str(p), outside=True, menu=self.menu)
            except OSError:
                continue
            self.pending.pop(p, None)
            self.done[p] = mark
            if r.verdict == engine.ALLOW:
                continue
            why = next((f.info for x in r.walk() for f in sorted(x.findings, key=lambda f: -f.info.weight)), None)
            text = f"{p.name}\n{why.hi}\n{why.en}" if why else p.name
            action = "warned"
            if r.verdict == engine.BLOCK:
                try:
                    ident = hold(p, r, self.held)
                    action = "held"
                    notify("Dangerous file stopped / खतरनाक फ़ाइल रोकी गई", f"{text}\nid: {ident}")
                except OSError as e:
                    action = f"could not hold: {e.strerror}"
                    notify("DANGER, do not open / खतरा, मत खोलें", text)
            elif why:
                notify("Check before opening / खोलने से पहले जाँचें", text)
            ledger.append(self.log, {"file": str(p), "sha256": r.sha256, "score": r.score, "action": action}, self.key)
            events.append((p, r, action))
        for old in (self.done, self.pending):
            for p in [p for p in old if p not in alive]:
                del old[p]
        return events

    def run(self, every=1.0):
        print("Watching: " + ", ".join(map(str, self.folders)), flush=True)
        while True:
            self.step()
            time.sleep(every)


UNIT = """[Unit]
Description=Dwarpal live file protection

[Service]
ExecStart={python} {tool} watch
Restart=on-failure
Nice=10

[Install]
WantedBy=default.target
"""


def setup(remove=False, home=HOME, start=True):
    """Install for the current user only. No administrator rights needed."""
    unit = home / ".config/systemd/user/dwarpal.service"
    folder = home / "dwarpal"
    ctl = shutil.which("systemctl") if start else None
    if remove:
        if ctl:
            subprocess.run([ctl, "--user", "disable", "--now", "dwarpal.service"], check=False)
        unit.unlink(missing_ok=True)
        return "Live protection removed. Held files are still in " + str(folder / "held")
    source = Path(sys.argv[0]).resolve()
    if source.suffix != ".pyz":
        raise SystemExit("Run setup from dwarpal.pyz")
    folder.mkdir(exist_ok=True)
    tool = folder / "dwarpal.pyz"
    if source != tool:
        shutil.copyfile(source, tool)
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(UNIT.format(python=sys.executable, tool=tool), encoding="utf-8")
    if ctl:
        subprocess.run([ctl, "--user", "daemon-reload"], check=False)
        ok = subprocess.run([ctl, "--user", "enable", "--now", "dwarpal.service"], check=False).returncode == 0
        return "Live protection is on." if ok else "Installed, but the service did not start. Run: systemctl --user status dwarpal"
    return "Installed. systemd was not found, so start it by hand: " + f"{sys.executable} {tool} watch"
