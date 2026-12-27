"""Host check: lists everything that starts by itself and scores it.

Works on the running machine or on a mounted disk image (--root), read-only.
"""
import re
from pathlib import Path

from . import desktop, engine, rules

LIMIT = 2_000_000


def _homes(root):
    yield from (p for p in (root / "home").glob("*") if p.is_dir())
    if (root / "root").is_dir():
        yield root / "root"


def _sources(root):
    for home in _homes(root):
        for pattern in (".config/autostart/*.desktop", ".local/share/applications/*.desktop",
                        "Desktop/*.desktop", "Downloads/*.desktop"):
            for p in home.glob(pattern):
                yield ("autostart" if "autostart" in pattern else "launcher"), p
        for p in home.glob(".config/systemd/user/*.service"):
            yield "systemd", p
        for n in (".bashrc", ".profile", ".bash_profile", ".zshrc"):
            yield "shell-startup", home / n
    for p in (root / "etc/xdg/autostart").glob("*.desktop"):
        yield "autostart", p
    for p in (root / "etc/systemd/system").glob("*.service"):
        yield "systemd", p
    for folder in ("var/spool/cron/crontabs", "var/spool/cron", "etc/cron.d"):
        for p in (root / folder).glob("*"):
            yield "cron", p
    yield "cron", root / "etc/crontab"


_EXEC = re.compile(r"^\s*Exec(?:Start|StartPre|StartPost|Reload)?\s*=\s*[-@+!:]*(.+)$", re.M)
_CRON = re.compile(r"^\s*(@\w+|(?:[\d*/,\-A-Za-z]+\s+){4}[\d*/,\-A-Za-z]+)\s+(.+)$")
_RCRUN = re.compile(r"^\s*(?:nohup\s+|\(\s*)?[\"']?(?:/|~|\$HOME)\S+.*&\s*\)?\s*$|curl|wget|base64|/dev/tcp", re.M)


def entries(kind, text):
    """Yield (command, runs_every_minute) from one startup file."""
    if kind in ("autostart", "launcher"):
        for c in desktop.parse(text.encode()).commands:
            yield c, False
    elif kind == "systemd":
        for m in _EXEC.finditer(text):
            yield m.group(1), False
    elif kind == "cron":
        for line in text.splitlines():
            m = _CRON.match(line)
            if m and not line.lstrip().startswith("#"):
                command = re.sub(r"^(?:root|[a-z_][\w-]*)\s+(?=/|\[|cd |test )", "", m.group(2))
                yield command, m.group(1).split() in (["*"] * 5, ["*/1"] + ["*"] * 4)
    else:
        for line in text.splitlines():
            if not line.lstrip().startswith("#") and _RCRUN.search(line):
                yield line.strip(), False


def audit(root="/"):
    root, seen, out = Path(root), set(), []
    for kind, path in _sources(root):
        if path in seen or path.is_symlink() or not path.is_file():
            continue
        seen.add(path)
        try:
            data = path.read_bytes()[:LIMIT]
        except OSError as e:
            r = engine.Result(str(path), needs_review=True)
            r.notes.append(f"Could not read: {e.strerror}")
            out.append(r)
            continue
        if kind in ("autostart", "launcher"):
            r = engine.scan(data, str(path))
        else:
            r = engine.Result(str(path), engine.hashlib.sha256(data).hexdigest(), len(data))
        r.kind = kind
        for command, minutely in entries(kind, data.decode("utf-8", "replace")):
            if kind not in ("autostart", "launcher"):
                engine._commands(r, command, True)
            if kind != "launcher" and rules.HIDDEN_PROG.search(command):
                r.add("AUTO-HIDDEN", command)
            if minutely:
                r.add("AUTO-MINUTE", command)
        out.append(r)
    return out
