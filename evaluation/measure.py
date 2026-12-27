"""False alarms on real Ubuntu packages, and what each layer of analysis adds.

usage: measure.py DEB_FOLDER {tune|heldout}
Packages are split in two by a hash of their name. Rules were adjusted while
looking at `tune` only.
"""
import collections
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1]), str(Path(__file__).parents[1] / "tests")]
from dwarpal import engine, persist, rules  # noqa: E402
from fixtures import ATTACKS  # noqa: E402

folder, half = Path(sys.argv[1]), sys.argv[2]
count, flagged, blocked, shown = collections.Counter(), collections.Counter(), collections.Counter(), []
naive, times, packages = 0, [], 0
for deb in sorted(folder.glob("*.deb")):
    if (hashlib.sha256(deb.stem.encode()).digest()[0] % 2 == 0) != (half == "tune"):
        continue
    packages += 1
    tar = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(deb)], capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        for m in t:
            if not m.isfile() or m.size > 5_000_000:
                continue
            path = m.name.lstrip(".")
            if path.endswith(".desktop") and "/doc/" not in path:
                kind = "launcher"
            elif path.startswith(("/usr/bin/", "/usr/sbin/", "/usr/games/")):
                kind = "script"
            else:
                continue
            data = t.extractfile(m).read()
            if kind == "script" and not engine._SHEBANG.match(data):
                continue
            t0 = time.perf_counter()
            r = engine.scan(data, path)
            times.append(time.perf_counter() - t0)
            count[kind] += 1
            if kind == "launcher":
                naive += bool(re.search(rb"^Exec=.*\b(?:ba)?sh -c", data, re.M))
            if r.verdict != "ALLOW":
                flagged[kind] += 1
                blocked[kind] += r.verdict == "BLOCK"
                shown.append((r.verdict, r.score, deb.stem, path, [(f.rule, f.evidence[:70]) for f in r.findings]))
for s in shown:
    print(*s)
times.sort()
full = sum(engine.scan(d, n).verdict == "BLOCK" for n, d in ATTACKS.values())
flat = sum(engine.scan(d, n, use_decoding=False).verdict == "BLOCK" for n, d in ATTACKS.values())
simple = sum(bool(re.search(rb"^Exec=.*\b(?:ba)?sh -c", d, re.M)) for _, d in ATTACKS.values())
print(json.dumps({
    "half": half, "packages": packages, "checked": dict(count), "flagged": dict(flagged), "blocked": dict(blocked),
    "simple_shell_c_rule_flags_launchers": naive, "median_ms": round(times[len(times) // 2] * 1000, 2),
    "slowest_ms": round(times[-1] * 1000, 1),
    "synthetic_attacks": len(ATTACKS), "blocked_with_decoding": full, "blocked_without_decoding": flat,
    "caught_by_simple_shell_c_rule": simple}, indent=1))
