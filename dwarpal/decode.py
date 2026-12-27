"""Static unfolding of hidden shell text.

Nothing here is ever executed and nothing touches the network. We only undo
encodings (base64, hex, ASCII85, compression, reversal, split variables) and
hand every readable layer back to the rules.
"""
import base64
import binascii
import bz2
import codecs
import lzma
import re
import zlib
from dataclasses import dataclass

MAX_DEPTH = 8            # nested encodings to follow
MAX_LAYERS = 200         # total layers kept per file
MAX_BYTES = 8_000_000    # total decoded bytes per file

_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}){8,}(?![0-9A-Za-z])")
_XHEX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_OCT = re.compile(r"(?:\\0?[0-3][0-7]{2}){4,}")
_A85 = re.compile(r"""<~(.+?)~>|["']([!-u]{20,})["']""", re.S)
_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_ASSIGN = re.compile(
    r"""(?:^|[\s;&|"'(`])([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s;&|"'`]+)""")

MAGIC = [
    (b"\x7fELF", "elf"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"),
    (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"MZ", "pe"),
]


@dataclass
class Layer:
    depth: int
    how: str          # chain of decoders, for example "base64 > hex > base64"
    text: str         # readable text, or "" when the layer is binary
    binary: str = ""  # "elf", "png", ... when the layer is a known file type


def magic(data):
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    return ""


def _printable(data):
    """Return text when data is almost entirely readable, otherwise None."""
    if len(data) < 6:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok = sum(c.isprintable() or c in "\n\r\t" for c in text)
    return text if ok / len(text) >= 0.97 else None


def _inflate(data):
    """Undo one compression wrapper, with a hard output limit."""
    try:
        if data[:2] == b"\x1f\x8b":
            return "gzip", zlib.decompressobj(31).decompress(data, MAX_BYTES)
        if data[:3] == b"BZh":
            return "bzip2", bz2.BZ2Decompressor().decompress(data, MAX_BYTES)
        if data[:6] == b"\xfd7zXZ\x00":
            return "xz", lzma.LZMADecompressor().decompress(data, MAX_BYTES)
        if data[:1] == b"\x78" and len(data) > 8:
            return "zlib", zlib.decompressobj().decompress(data, MAX_BYTES)
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
        pass
    return None


def normalise(text):
    """Undo cheap shell tricks: split words, $'..' escapes, ${IFS}, variables."""
    text = text.replace("\\\n", "")
    text = _ANSI_C.sub(lambda m: _unescape(m.group(1)), text)
    text = re.sub(r"\$\{IFS[^}]*\}|\$IFS(?:\$\d)?", " ", text)
    text = _expand(text)
    text = re.sub(r"(?<=[\w/.+=-])(?:\"\"|'')(?=[\w/.+=-])", "", text)   # cu""rl
    return re.sub(r"(?<=[A-Za-z])\\(?=[A-Za-z]{2})", "", text)            # cu\rl


def _unescape(s):
    s = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"\\([0-3]?[0-7]{1,2})", lambda m: chr(int(m.group(1), 8)), s)


def _expand(text):
    """Substitute simple NAME=value assignments used to split a payload."""
    values = {}
    for i, m in enumerate(_ASSIGN.finditer(text)):
        if i >= 200:
            break
        raw = m.group(2)
        value = raw[1:-1] if raw[0] in "\"'" else raw
        if len(value) <= 200_000 and "$(" not in value and "`" not in value:
            values[m.group(1)] = value
    if not values:
        return text
    names = "|".join(sorted(map(re.escape, values), key=len, reverse=True))
    ref = re.compile(r"\$\{(" + names + r")\}|\$(" + names + r")(?!\w)")
    for _ in range(4):
        new = ref.sub(lambda m: values[m.group(1) or m.group(2)], text)
        if new == text or len(new) > MAX_BYTES:
            break
        text = new
    return text


def _candidates(text):
    """Yield (decoder name, bytes) for everything in text that decodes."""
    for m in _HEX.finditer(text):
        yield "hex", bytes.fromhex(m.group())
    for m in _XHEX.finditer(text):
        yield "hex-escape", bytes.fromhex(m.group().replace("\\x", ""))
    for m in _OCT.finditer(text):
        yield "octal", bytes(int(p, 8) & 255 for p in m.group().split("\\")[1:])
    for m in _B64.finditer(text):
        s = m.group().rstrip("=").replace("-", "+").replace("_", "/")
        if len(s) % 4 == 1:
            s = s[:-1]
        try:
            yield "base64", base64.b64decode(s + "=" * (-len(s) % 4))
        except (binascii.Error, ValueError):
            pass
    for m in re.finditer(r"(?:\b\d{1,3}\s*,\s*){11,}\d{1,3}\b", text):
        numbers = [int(x) for x in re.findall(r"\d+", m.group())]
        if all(x < 256 for x in numbers):
            yield "character codes", bytes(numbers)
    if re.search(r"b85decode|base85", text):
        for m in re.finditer(r"""["']([^"'\s]{15,})["']""", text):
            try:
                yield "base85", base64.b85decode(m.group(1))
            except ValueError:
                pass
    if re.search(r"a85|ascii85|<~", text, re.I):
        for m in _A85.finditer(text):
            try:
                yield "ascii85", base64.a85decode(m.group(1) or m.group(2))
            except ValueError:
                pass
    if re.search(r"base32|b32decode", text):
        for m in re.finditer(r"[A-Z2-7]{16,}={0,6}", text):
            t = m.group().rstrip("=")
            try:
                yield "base32", base64.b32decode(t + "=" * (-len(t) % 8))
            except (binascii.Error, ValueError):
                pass
    if re.search(r"\btr\b|rot_?13", text):
        for m in re.finditer(r"""["']([^"']{8,})["']""", text):
            yield "rot13", codecs.encode(m.group(1), "rot13").encode()
    if re.search(r"\brev\b|\[::-1\]", text):
        for m in re.finditer(r"""["']([^"']{8,})["']""", text):
            yield "reversed", m.group(1)[::-1].encode()


def unfold(text):
    """Return every hidden layer found in text, outermost first."""
    layers, seen, budget = [], set(), MAX_BYTES
    queue = [(0, "", text)]
    while queue and len(layers) < MAX_LAYERS:
        depth, how, current = queue.pop(0)
        if depth >= MAX_DEPTH:
            continue
        sources = {current, normalise(current)}
        for source in sources:
            for name, data in _candidates(source):
                chain = f"{how} > {name}" if how else name
                for _ in range(3):
                    packed = _inflate(data)
                    if not packed or not packed[1]:
                        break
                    chain, data = f"{chain} > {packed[0]}", packed[1]
                key = hash(data)
                if key in seen or len(layers) >= MAX_LAYERS:
                    continue
                kind = magic(data)
                plain = None if kind else _printable(data)
                if not kind and plain is None:
                    continue
                seen.add(key)
                budget -= len(data)
                if budget < 0:
                    return layers
                layers.append(Layer(depth + 1, chain, plain or "", kind))
                if plain:
                    queue.append((depth + 1, chain, plain))
    return layers
