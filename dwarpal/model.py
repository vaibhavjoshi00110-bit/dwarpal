"""A small language model of normal launcher commands.

It is trained only on real, harmless launchers, so it needs no malware. It
learns which kinds of words follow each other in a normal command and scores
how surprising a new command is. It looks at the command only: names, icons
and categories are ignored, because an attacker can copy those for free.
"""
import json
import math
import re
from collections import Counter
from itertools import islice
from pathlib import Path

from . import plain

_TOKEN = re.compile(r"""%[A-Za-z]|"(?:[^"\\]|\\.)*"|'[^']*'|[;&|<>()`]+|\$\(|[^\s;&|<>()`"']+|["']""")
_URL = re.compile(r"^[a-z][a-z0-9+.-]{1,12}:/", re.I)
_EXT = plain.FILE_LIKE
FILE = Path(__file__).with_name("model.json")


def _place(path):
    if plain.INSTALLED.match(path):
        return "SYS"
    if path.startswith(("/tmp", "/var/tmp", "/dev")):
        return "TMP"
    if path.startswith(("~", "/home", "/media", "/mnt", "/run", "$", "/root")):
        return "USER"
    return "ABS" if path.startswith("/") else "REL"


def words(command, depth=0):
    """Turn a command into a short list of word kinds."""
    out, first = [], True
    for m in islice(_TOKEN.finditer(command[:200_000]), 400):
        t = m.group()
        if t[0] in "\"'" and len(t) > 1 and depth < 2:
            inner = t[1:-1]
            if re.search(r"[\s;&|$`]", inner):
                out += ["QUOTE"] + words(inner, depth + 1) + ["END"]
                first = False
                continue
            t = inner or "EMPTY"
        if re.match(r"[;&|<>()`$]", t) and not re.match(r"\$\w|\$\{", t):
            out.append("OP" + t[:2])
            first = True
            continue
        if t in "\"'":
            out.append("LOOSE")
            continue
        base = t.rsplit("/", 1)[-1]
        if first and re.match(r"^\w+=", t):
            out.append("ENV" if plain.SAFE_ENV.match(t) else "ENV?")
            continue
        if first or plain.GENERAL.match(base):
            kind = "GEN:" + re.sub(r"[\d.]+$", "", base) if plain.GENERAL.match(base) else "APP"
            out.append(kind + ("@" + _place(t) if "/" in t else ""))
            first = base == "env"
            continue
        if re.match(r"^%[A-Za-z]$", t):
            out.append("%" if t[1] in "fFuUick" else t)
        elif _URL.match(t):
            out.append("URL:" + t.split(":", 1)[0].lower())
        elif t.startswith("-"):
            key, _, value = t.partition("=")
            out.append(("--" if t.startswith("--") else "-") + ("=" if value else "")
                       + (("/" + _place(value)) if "/" in value else ""))
        elif "/" in t:
            out.append("PATH:" + _place(t))
        elif _EXT.search(t):
            out.append("FILE")
        else:
            out.append("LONG" if len(t) > 40 else "NUM" if t.isdigit() else "WORD" if re.match(r"^[\w.,:+@-]+$", t) else "ODD")
    return out


class Model:
    def __init__(self, uni, bi, threshold=0.0):
        self.uni, self.bi, self.threshold = Counter(uni), {k: Counter(v) for k, v in bi.items()}, threshold
        self.total, self.kinds = sum(self.uni.values()), len(self.uni) + 1

    @classmethod
    def train(cls, commands):
        uni, bi = Counter(), {}
        for c in commands:
            prev = "^"
            for w in words(c) + ["$"]:
                uni[w] += 1
                bi.setdefault(prev, Counter())[w] += 1
                prev = w
        return cls(uni, bi)

    def _bits(self, prev, w):
        """Surprise of w after prev, in bits (Witten-Bell style back-off)."""
        base = (self.uni[w] + 0.5) / (self.total + 0.5 * self.kinds)
        seen = self.bi.get(prev)
        if not seen:
            return -math.log2(base)
        n, t = sum(seen.values()), len(seen)
        return -math.log2((seen[w] + t * base) / (n + t))

    def score(self, command):
        """Total surprise in bits. Higher means less like a normal launcher."""
        prev, total = "^", 0.0
        for w in words(command) + ["$"]:
            total += self._bits(prev, w)
            prev = w
        return total

    def explain(self, command):
        """The single most surprising step."""
        prev, worst = "^", (0.0, "", "")
        for w in words(command) + ["$"]:
            worst = max(worst, (self._bits(prev, w), prev, w))
            prev = w
        return worst

    def dump(self, path=FILE, **about):
        Path(path).write_text(json.dumps({"about": about, "threshold": self.threshold, "uni": self.uni, "bi": self.bi},
                                         separators=(",", ":"), sort_keys=True), encoding="utf-8")

    @classmethod
    def load(cls, text=None):
        if text is None:
            import pkgutil
            text = pkgutil.get_data("dwarpal", "model.json")
        d = json.loads(text)
        return cls(d["uni"], d["bi"], d["threshold"])
