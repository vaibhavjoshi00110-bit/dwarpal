"""Turns bytes into a verdict. Never executes, never connects, never writes."""
import functools
import hashlib
import io
import re
import tarfile
import zipfile
from dataclasses import dataclass, field

from . import decode, desktop, model, plain, rules

BLOCK, REVIEW, ALLOW = "BLOCK", "REVIEW", "ALLOW"
BLOCK_AT, REVIEW_AT = 60, 30

MAX_FILE = 100_000_000
MAX_MEMBERS = 2_000
MAX_UNPACKED = 300_000_000
MAX_NESTING = 4

_URL = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>|;)\\]{4,300}", re.I)
_SHEBANG = re.compile(rb"^#!\s*/\S*(?:sh|python[\d.]*|perl|env)\b")


@functools.lru_cache(maxsize=1)
def _model():
    return model.Model.load()


@dataclass
class Finding:
    rule: str
    evidence: str
    layer: str = "surface"

    @property
    def info(self):
        return rules.RULES[self.rule]


@dataclass
class Result:
    path: str
    sha256: str = ""
    size: int = 0
    kind: str = "unknown"
    findings: list = field(default_factory=list)
    layers: list = field(default_factory=list)
    urls: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    children: list = field(default_factory=list)
    needs_review: bool = False   # we could not look inside

    @property
    def score(self):
        own = min(100, sum(rules.RULES[r].weight for r in {f.rule for f in self.findings}))
        return max([own] + [c.score for c in self.children])

    @property
    def verdict(self):
        if self.score >= BLOCK_AT:
            return BLOCK
        if self.score >= REVIEW_AT or self.needs_review or any(c.verdict == REVIEW for c in self.children):
            return REVIEW
        return ALLOW

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def add(self, rule, evidence, layer="surface"):
        if not any(f.rule == rule for f in self.findings):
            self.findings.append(Finding(rule, evidence[:200], layer))

    def to_dict(self):
        return {
            "path": self.path, "sha256": self.sha256, "size": self.size, "kind": self.kind,
            "verdict": self.verdict, "score": self.score, "notes": self.notes, "urls": self.urls,
            "findings": [{"rule": f.rule, "weight": f.info.weight, "attack": f.info.attack, "why": f.info.en,
                          "why_hi": f.info.hi, "evidence": f.evidence, "layer": f.layer} for f in self.findings],
            "layers": [{"depth": l.depth, "decoded_by": l.how, "binary": l.binary, "text": l.text[:2000]}
                       for l in self.layers],
            "children": [c.to_dict() for c in self.children],
        }


def scan(data, path="input", depth=0, use_decoding=True, outside=False, menu=None, use_model=True):
    """Scan bytes.

    outside: the file came by mail, download or USB, so launchers must also
    pass the positive model in plain.py. menu: programs known on this computer.
    use_decoding=False and use_model=False exist only to measure each part.
    """
    r = Result(path, hashlib.sha256(data).hexdigest(), len(data))
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if rules.BIDI.search(name):
        r.add("MASQ-UNICODE", repr(name))
    if len(data) > MAX_FILE:
        r.needs_review = True
        r.notes.append("Too large to inspect")
        return r
    magic = decode.magic(data)
    if magic == "elf":
        _elf(r, data, name)
    elif magic == "zip":
        _zip(r, data, path, depth, use_decoding, outside, menu)
    elif magic == "pdf":
        _pdf(r, data)
    elif magic in ("png", "jpeg"):
        r.kind = magic
    elif magic == "pe":
        r.kind, r.needs_review = "windows-program", True
        r.notes.append("Windows program: outside this tool's analysis")
    elif desktop.looks_like_launcher(data, name) or name.endswith(".desktop"):
        _launcher(r, data, name, use_decoding, outside, menu, use_model)
    elif _is_tar(data):
        _tar(r, data, path, depth, use_decoding, outside, menu)
    elif data[:4] == b"\xd0\xcf\x11\xe0":
        r.kind, r.needs_review = "old-office", True
        r.notes.append("Old binary Office format: may carry macros, needs a manual check")
    elif _SHEBANG.match(data) or name.endswith((".sh", ".bash", ".py", ".pl")):
        r.kind = "script"
        _commands(r, data.decode("utf-8", "replace"), use_decoding)
    elif b"\x00" not in data[:8192] and decode._printable(data[:4096] or b"      ") is not None:
        r.kind = "text"
    else:
        r.needs_review = True
        r.notes.append("Unknown file type: not inspected")
    return r


# ---------------------------------------------------------------- file types

def _commands(r, text, use_decoding, extra=""):
    """Apply command rules to visible text and to every hidden layer."""
    texts = [("surface", text)]
    if use_decoding:
        clean = decode.normalise(text)
        if clean != text:
            texts.append(("rejoined shell text", clean))
        for layer in decode.unfold(text + "\n" + extra):
            if layer.binary == "elf":
                r.add("EMBEDDED-ELF", "ELF header found", layer.how)
            words = set(rules.COMMANDY.findall(layer.text))
            # Reversed or rotated text is always "readable", so ask for more.
            if len(words) >= (2 if layer.how.endswith(("rot13", "reversed")) else 1):
                r.layers.append(layer)
                r.add("HIDDEN-CMD", " ".join(layer.text.split())[:200], layer.how)
                texts.append((layer.how, decode.normalise(layer.text)))
            elif layer.binary and layer.binary not in ("png", "jpeg"):
                r.layers.append(layer)
    for where, t in texts:
        for rule, evidence in rules.command_hits(t).items():
            r.add(rule, evidence, where)
        for u in _URL.findall(t):
            if u not in r.urls and len(r.urls) < 50:
                r.urls.append(u)


def _launcher(r, data, name, use_decoding, outside=False, menu=None, use_model=True):
    r.kind = "launcher"
    d = desktop.parse(data)
    command = "\n".join(d.commands)
    comments = "\n".join(l.lstrip("# ") for l in data.decode("utf-8", "replace").splitlines()
                         if l.lstrip().startswith("#")) if use_decoding else ""
    if use_decoding:      # any other key can also carry the payload
        comments += "\n" + "\n".join(v for k, v in d.keys.items() if k != "Exec")
    _commands(r, command, use_decoding, comments)
    if use_model and d.commands:
        m = _model()
        score, worst = max((m.score(c), c) for c in d.commands)
        if score > m.threshold:
            r.add("UNUSUAL", f"{score:.0f} bits of surprise (normal is under {m.threshold:.0f}); oddest step: "
                             + " then ".join(m.explain(worst)[1:]))
    if outside:
        why = plain.check(d, menu)
        if why:
            r.add("NOT-PLAIN", why)
    if any(rules.HIDDEN_PROG.search(c) for c in d.commands):
        r.add("RUNS-HIDDEN", command)
    url = d.keys.get("URL", "")
    if d.keys.get("Type") == "Link" and re.match(r"(?:smb|ftp|sftp|dav|davs|nfs|file://[^/])", url, re.I):
        r.add("REMOTE-LINK", url)
    if rules.mixed_scripts(d.keys.get("Name", "")) or rules.mixed_scripts(name):
        r.add("MASQ-UNICODE", "look-alike letters in the name")
    near = rules.NEIGHBOUR.search(command)
    if near:
        r.add("NEIGHBOUR", near.group())
    stem = re.sub(r"\.desktop$", "", name, flags=re.I)
    shown = [stem] + d.names
    fake = next((n for n in shown if rules.DOC_NAME.search(n)), None)
    if fake and (command or url):
        r.add("MASQ-EXT", fake)
    if rules.BIDI.search(d.keys.get("Name", "")):
        r.add("MASQ-UNICODE", "Name key")
    icon = d.keys.get("Icon", "").rsplit("/", 1)[-1]
    if rules.DOC_ICON.search(icon) and any(f.rule in ("SHELL", "DOWNLOAD", "DECODER") for f in r.findings):
        r.add("MASQ-ICON", "Icon=" + icon[:80])
    junk = d.comment_bytes + d.lead_bytes
    if (d.size > 10_000 and junk > d.size / 2) or d.lead_bytes > 4_000 or d.longest_value > 20_000:
        r.add("PADDING", f"{d.size} bytes, of which {d.comment_bytes} are comments; longest value {d.longest_value}")


def _elf(r, data, name):
    r.kind = "linux-program"
    if rules.DOC_NAME.search(name):
        r.add("ELF-MASQ", name)
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        r.notes.append("Packed with UPX")
    if b"Go build ID:" in data[:8192] or b"\xff Go buildinf:" in data:
        r.notes.append("Written in Go")


def _pdf(r, data):
    r.kind = "pdf"
    m = re.search(rb"/(?:JavaScript|JS|Launch|EmbeddedFile|RichMedia)\b", data)
    if m:
        r.add("PDF-ACTIVE", m.group().decode())
    r.notes.append("PDF checked for visible active content only; compressed parts are not unpacked")


def _is_tar(data):
    return data[257:262] == b"ustar" or data[:2] == b"\x1f\x8b" or data[:3] == b"BZh" or data[:6] == b"\xfd7zXZ\x00"


def _limits(r, depth):
    if depth >= MAX_NESTING:
        r.needs_review = True
        r.notes.append("Archives nested too deeply")
        return False
    return True


def _zip(r, data, path, depth, use_decoding, outside, menu):
    r.kind = "archive"
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        members = z.infolist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        r.needs_review = True
        r.notes.append("Damaged archive")
        return
    names = {m.filename for m in members}
    if "[Content_Types].xml" in names:
        r.kind = "office"
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            r.add("OFFICE-MACRO", "vbaProject.bin")
        return
    if "mimetype" in names and "content.xml" in names:
        r.kind = "office"
        if any(n.startswith(("Basic/", "Scripts/")) and not n.endswith("/") for n in names):
            r.add("OFFICE-MACRO", "Basic or Scripts folder")
        return
    if not _limits(r, depth):
        return

    def read(m):
        if m.flag_bits & 1:
            raise ValueError("password-protected")
        with z.open(m) as f:
            return f.read(MAX_FILE + 1)
    _members(r, [(m.filename, m.file_size, m) for m in members if not m.is_dir()], read, path, depth, use_decoding, outside, menu)


def _tar(r, data, path, depth, use_decoding, outside, menu):
    r.kind = "archive"
    if not _limits(r, depth):
        return
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as t:
            members = []
            for m in t:
                if m.issym() or m.islnk() or m.isdev():
                    r.needs_review = True
                    r.notes.append(f"Contains a link or device entry: {m.name[:80]}")
                elif m.isfile():
                    members.append((m.name, m.size, m))
                if len(members) > MAX_MEMBERS:
                    break
            _members(r, members, lambda m: t.extractfile(m).read(MAX_FILE + 1), path, depth, use_decoding, outside, menu)
    except (tarfile.TarError, OSError, EOFError, ValueError, lzma_error()):
        inner = decode._inflate(data)
        if inner and inner[1] and len(inner[1]) < decode.MAX_BYTES:
            r.children.append(scan(inner[1], re.sub(r"\.(gz|bz2|xz)$", "", path), depth + 1, use_decoding, outside, menu))
        else:
            r.needs_review = True
            r.notes.append("Damaged or unsupported archive")


def lzma_error():
    import lzma
    return lzma.LZMAError


def _members(r, members, read, path, depth, use_decoding, outside, menu):
    total = 0
    if len(members) > MAX_MEMBERS:
        r.needs_review = True
        r.notes.append("Too many files inside")
    for name, size, handle in members[:MAX_MEMBERS]:
        total += size
        if total > MAX_UNPACKED or size > MAX_FILE:
            r.needs_review = True
            r.notes.append("Unpacks to too much data")
            return
        try:
            r.children.append(scan(read(handle), f"{path}!{name}", depth + 1, use_decoding, outside, menu))
        except (ValueError, RuntimeError, NotImplementedError, OSError, EOFError, zipfile.BadZipFile) as e:
            r.needs_review = True
            r.notes.append(f"Could not open {name[:80]}: {e}")
        except Exception as e:  # zlib/lzma errors differ between Python versions
            r.needs_review = True
            r.notes.append(f"Could not unpack {name[:80]}: {type(e).__name__}")
