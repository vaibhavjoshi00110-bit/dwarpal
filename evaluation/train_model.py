"""Train the model on real launchers and measure it.

usage: train_model.py TRAIN_FOLDER [TRAIN_FOLDER ...] -- TEST_FOLDER
Launchers come from package files. Packages, not files, are split into five
parts, so near-identical launchers of one package never sit on both sides.
The threshold is set from harmless files only: no attack is ever used.
"""
import hashlib, json, sys
from pathlib import Path
sys.path[:0] = [str(Path(__file__).parents[1]), str(Path(__file__).parents[1] / "tests"), str(Path(__file__).parent)]
from bench import package_files, upper95
from dwarpal import desktop, engine
from dwarpal.model import Model

TARGET = 0.01      # share of normal launchers we accept to warn about


def load(folders, skip=()):
    rows, seen = [], set(skip)
    for f in folders:
        for pkg, kind, path, data in package_files(f):
            h = hashlib.sha256(data).hexdigest()
            if kind == "launcher" and h not in seen:
                seen.add(h)
                c = desktop.parse(data).commands
                if c:
                    rows.append((pkg, path, c))
    return rows, seen


def worst(m, commands):
    return max(m.score(c) for c in commands)


if __name__ == "__main__":
    i = sys.argv.index("--")
    train, seen = load(sys.argv[1:i])
    test, _ = load(sys.argv[i + 1:], seen)
    fold = lambda pkg: hashlib.md5(pkg.encode()).digest()[0] % 5
    held = []
    for k in range(5):
        m = Model.train(c for p, _, cs in train if fold(p) != k for c in cs)
        held += [worst(m, cs) for p, _, cs in train if fold(p) == k]
    held.sort()
    cut = held[int(len(held) * (1 - TARGET))]
    final = Model.train(c for _, _, cs in train for c in cs)
    final.threshold = round(cut, 2)
    final.dump(launchers=len(train), packages=len({p for p, _, _ in train}), target=TARGET)
    flagged = [(round(worst(final, cs), 1), path, cs[0][:90]) for _, path, cs in test if worst(final, cs) > final.threshold]
    print(json.dumps({"train_launchers": len(train), "threshold_bits": final.threshold, "word_kinds": len(final.uni),
                      "test_launchers": len(test), "test_flagged": len(flagged),
                      "test_rate_percent": round(100 * len(flagged) / len(test), 2),
                      "upper95_percent": round(100 * upper95(len(flagged), len(test)), 2),
                      "examples": sorted(flagged, reverse=True)[:12]}, indent=1, ensure_ascii=False))
