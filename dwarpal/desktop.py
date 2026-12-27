"""A tolerant parser for freedesktop .desktop launchers.

Real desktops ignore junk around the [Desktop Entry] group, so attackers pad
files with it. We parse the way a desktop would, and measure the padding.
"""
import re
from dataclasses import dataclass, field


@dataclass
class Launcher:
    keys: dict = field(default_factory=dict)      # first value of every main key
    commands: list = field(default_factory=list)  # every Exec/TryExec line, all groups
    size: int = 0
    comment_bytes: int = 0
    lead_bytes: int = 0    # bytes before [Desktop Entry]
    longest_value: int = 0

    @property
    def names(self):
        return [v for k, v in self.keys.items() if k.split("[")[0] in ("Name", "GenericName")]


def looks_like_launcher(data, name=""):
    """A file named .desktop counts even when junk comes first. Under any other
    name a desktop only starts it when the group opens the file, so a text page
    that quotes a launcher is not one."""
    if name.lower().endswith(".desktop"):
        return re.search(rb"^\s*\[Desktop Entry\]", data, re.M) is not None
    return re.match(rb"(?:\xef\xbb\xbf)?(?:[ \t]*(?:#[^\n]*)?\r?\n)*[ \t]*\[Desktop Entry\]", data) is not None


def _unescape(value):
    table = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
    return re.sub(r"\\([sntr\\])", lambda m: table[m.group(1)], value)


def parse(data):
    out = Launcher(size=len(data))
    text = data.decode("utf-8-sig", "replace")
    m = re.search(r"^\s*\[Desktop Entry\]", text, re.M)
    out.lead_bytes = len(text[:m.start()].encode()) if m else 0
    group = ""
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            out.comment_bytes += len(line)
        elif s.startswith("[") and s.endswith("]"):
            group = s[1:-1]
        elif "=" in s and group:
            key, value = (p.strip() for p in s.split("=", 1))
            out.longest_value = max(out.longest_value, len(value))
            value = _unescape(value)
            if group == "Desktop Entry":
                out.keys.setdefault(key, value)
            if key in ("Exec", "X-GNOME-Autostart-Exec") and value:
                out.commands.append(value)
    return out
