#!/bin/sh
# Repeats every measurement. Needs Linux with python3, pytest and dpkg-deb.
# usage: evaluation/run_all.sh NOBLE_DEBS JAMMY_DEBS   (folders of Ubuntu .deb files)
set -eu
cd "$(dirname "$0")/.."
mkdir -p results/rerun
python3 -m pytest -q
for r in evasion round2 round3 round4 round5; do python3 evaluation/$r.py > results/rerun/$r.txt; done
python3 evaluation/bench.py matrix > results/rerun/matrix.json
if [ $# -ge 2 ]; then
  python3 evaluation/bench.py falsealarms "$1" > results/rerun/noble.json
  python3 evaluation/bench.py falsealarms "$2" "$1" > results/rerun/jammy.json
  python3 evaluation/layers.py "$2" "$1" > results/rerun/layers.json
  python3 evaluation/bench.py speed "$1" > results/rerun/speed.json
  python3 evaluation/startup.py "$1" > results/rerun/startup.txt
fi
echo "Done. See results/rerun"
