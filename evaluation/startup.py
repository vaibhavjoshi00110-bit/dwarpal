"""Unpack only startup files from real packages into a fake root, then audit it."""
import io, subprocess, sys, tarfile, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1]))
from dwarpal import persist
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for deb in sorted(Path(sys.argv[1]).glob("*.deb")):
        tar = subprocess.run(["dpkg-deb", "--fsys-tarfile", str(deb)], capture_output=True).stdout
        for m in (t := tarfile.open(fileobj=io.BytesIO(tar))):
            n = m.name.lstrip("./")
            to = {"etc/xdg/autostart": "etc/xdg/autostart", "etc/cron.d": "etc/cron.d", "usr/lib/systemd/system": "etc/systemd/system",
                  "lib/systemd/system": "etc/systemd/system", "usr/lib/systemd/user": "home/u/.config/systemd/user"}.get(n.rsplit("/", 1)[0])
            if m.isfile() and to:
                (root / to).mkdir(parents=True, exist_ok=True)
                (root / to / n.rsplit("/", 1)[1]).write_bytes(t.extractfile(m).read())
    rs = persist.audit(root)
    kinds = {k: sum(r.kind == k for r in rs) for k in {r.kind for r in rs}}
    print("checked", len(rs), kinds)
    for r in rs:
        if r.verdict != "ALLOW":
            print(r.verdict, r.score, r.path, [(f.rule, f.evidence) for f in r.findings])
