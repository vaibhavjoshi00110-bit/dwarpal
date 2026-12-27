"""False alarms per layer on launchers the model was not trained on.

usage: layers.py TEST_FOLDER KNOWN_FOLDER [KNOWN_FOLDER ...]
"""
import hashlib, json, sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).parents[1]), str(Path(__file__).parents[1] / "tests"), str(Path(__file__).parent)]
from bench import package_files, upper95
from dwarpal import engine

known = {hashlib.sha256(d).hexdigest() for f in sys.argv[2:] for _, k, _, d in package_files(f) if k == "launcher"}
LAYERS = {"rules": dict(use_model=False), "rules + model": {}, "all layers": dict(outside=True)}
flag, block, n = dict.fromkeys(LAYERS, 0), dict.fromkeys(LAYERS, 0), 0
for _, k, path, d in package_files(sys.argv[1]):
    h = hashlib.sha256(d).hexdigest()
    if k != "launcher" or h in known:
        continue
    known.add(h)
    n += 1
    for name, kw in LAYERS.items():
        v = engine.scan(d, path, **kw).verdict
        flag[name] += v != "ALLOW"
        block[name] += v == "BLOCK"
print(json.dumps({"launchers": n, "layers": {k: {"flagged": flag[k], "blocked": block[k], "percent": round(100 * flag[k] / n, 2),
                  "upper95_percent": round(100 * upper95(flag[k], n), 2)} for k in LAYERS}}, indent=1))
