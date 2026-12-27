#!/bin/sh
# Makes the single-file dwarpal.pyz
set -eu
cd "$(dirname "$0")"
t=$(mktemp -d)
mkdir "$t/dwarpal" && cp dwarpal/*.py dwarpal/model.json "$t/dwarpal/"
printf 'from dwarpal.cli import main\nraise SystemExit(main())\n' > "$t/__main__.py"
python3 -m zipapp "$t" -o dwarpal.pyz -p "/usr/bin/env python3" -c
rm -r "$t"
