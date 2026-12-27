import io
import json
import os
import sys
import tarfile
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from dwarpal import cli, engine, gate, ledger, persist, report, watch  # noqa: E402
from fixtures import ATTACKS, FETCH, b64, launcher  # noqa: E402


@pytest.mark.parametrize("shape", ATTACKS)
def test_attack_shapes_are_blocked(shape):
    name, data = ATTACKS[shape]
    r = engine.scan(data, name)
    assert r.verdict == "BLOCK", (r.score, [f.rule for f in r.findings])


def test_triple_encoding_is_opened_to_the_url():
    r = engine.scan(ATTACKS["base64, hex, base64"][1], "x.desktop")
    assert "http://stage.invalid/client.txt" in r.urls
    assert any(l.how == "base64 > hex > base64" for l in r.layers)


@pytest.mark.parametrize("command", [
    "firefox %u", "libreoffice --writer %F", "gnome-terminal", "/usr/bin/python3 /usr/share/app/main.py",
    'sh -c "exec /usr/lib/app/start --lang=hi"', "env GTK_THEME=Adwaita evince %U"])
def test_ordinary_launchers_are_allowed(command):
    assert engine.scan(launcher(command), "app.desktop").verdict == "ALLOW"


def _zip(files, **kw):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return b.getvalue()


def test_attack_inside_nested_archives():
    name, data = ATTACKS["base64 one layer"]
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        i = tarfile.TarInfo(name)
        i.size = len(data)
        t.addfile(i, io.BytesIO(data))
    assert engine.scan(_zip({"docs/inner.tar.gz": b.getvalue()}), "mail.zip").verdict == "BLOCK"


def test_archive_we_cannot_open_is_never_allowed():
    z = bytearray(_zip({"a.txt": b"hello"}))
    z[6] |= 1                              # mark as password-protected
    z[z.index(b"PK\x01\x02") + 8] |= 1
    assert engine.scan(bytes(z), "a.zip").verdict == "REVIEW"
    assert engine.scan(b"PK\x03\x04junk", "b.zip").verdict == "REVIEW"


def test_unpack_limit(monkeypatch):
    monkeypatch.setattr(engine, "MAX_UNPACKED", 1000)
    assert engine.scan(_zip({"a.txt": b"0" * 5000}), "a.zip").verdict == "REVIEW"


def test_program_named_like_a_document():
    assert engine.scan(b"\x7fELF" + b"\0" * 100, "order.pdf").verdict == "BLOCK"


def test_gate_copies_only_clean_documents(tmp_path):
    src, dst, held = tmp_path / "in", tmp_path / "out", tmp_path / "held"
    (src / "sub").mkdir(parents=True)
    (src / "note.txt").write_text("Meeting at 10")
    (src / "ok.zip").write_bytes(_zip({"a.txt": b"hello there"}))
    (src / "tool").write_bytes(b"\x7fELF" + b"\0" * 64)
    (src / "sub" / "app.desktop").write_bytes(launcher("firefox %u"))
    (src / ATTACKS["plain fetch and run"][0]).write_bytes(ATTACKS["plain fetch and run"][1])
    (src / "link").symlink_to("/etc/passwd")
    log = tmp_path / "log.jsonl"
    gate.run(src, dst, held, log, b"secret", "tester")
    assert sorted(p.name for p in dst.rglob("*") if p.is_file()) == ["note.txt", "ok.zip"]
    assert len(list(held.iterdir())) == 3
    assert ledger.verify(log, b"secret") == (6, None)
    assert ledger.verify(log, b"wrong")[1]


def test_edited_log_is_noticed(tmp_path):
    log = tmp_path / "l"
    for i in range(3):
        ledger.append(log, {"n": i}, b"k")
    log.write_text(log.read_text().replace('"n": 1', '"n": 9'))
    assert ledger.verify(log, b"k")[1]


def test_audit_finds_four_persistence_places(tmp_path):
    home = tmp_path / "home/asha"
    for d in (".config/autostart", ".config/systemd/user"):
        (home / d).mkdir(parents=True)
    (tmp_path / "var/spool/cron/crontabs").mkdir(parents=True)
    prog = "/home/asha/.config/system-backup/agent"
    (home / ".config/autostart/upd.desktop").write_bytes(launcher(prog))
    (home / ".config/systemd/user/upd.service").write_text(f"[Service]\nExecStart={prog}\n")
    (home / ".bashrc").write_text(f"alias ll='ls -l'\nnohup {prog} >/dev/null 2>&1 &\n")
    (tmp_path / "var/spool/cron/crontabs/asha").write_text(f"* * * * * {prog}\n")
    (home / ".config/autostart/ok.desktop").write_bytes(launcher("nm-applet"))
    bad = {os.path.basename(r.path) for r in persist.audit(tmp_path) if r.verdict != "ALLOW"}
    assert bad == {"upd.desktop", "upd.service", ".bashrc", "asha"}


def test_reports(tmp_path):
    f = tmp_path / "Order.pdf.desktop"
    f.write_bytes(launcher(f'bash -c "echo {b64(FETCH)} | base64 -d | bash"', name="<script>alert(1)</script>"))
    h, s = tmp_path / "r.html", tmp_path / "r.json"
    assert cli.main(["scan", str(f), "--html", str(h), "--stix", str(s)]) == 2
    assert "<script>" not in h.read_text()
    bundle = json.loads(s.read_text())
    ids = {o["id"] for o in bundle["objects"]}
    rels = [o for o in bundle["objects"] if o["type"] == "relationship"]
    assert rels and all(o["source_ref"] in ids and o["target_ref"] in ids for o in rels)
    assert report.defang("http://a.invalid/x") == "hxxp://a[.]invalid/x"


def test_random_bytes_do_not_crash():
    import random
    rng = random.Random(1)
    for i in range(300):
        d = rng.randbytes(rng.randint(0, 2000))
        for head in (b"", b"PK\x03\x04", b"\x1f\x8b", b"[Desktop Entry]\nExec=", b"BZh9", b"#!/bin/sh\n"):
            engine.scan(head + d, "f.desktop" if i % 2 else "f")


def test_hindi_joiners_are_fine_but_direction_tricks_are_not():
    assert engine.scan(launcher("evince %U", name="\u0930\u0915\u094d\u200d\u0937\u093e"), "a.desktop").verdict == "ALLOW"
    assert engine.scan(b"hello there", "order\u202efdp.sh").verdict != "ALLOW"
    assert engine.scan(b"hello there", "ord\u200ber.txt").verdict != "ALLOW"


def test_hostile_input_cannot_stall_the_scanner():
    import time
    head = b"[Desktop Entry]\nExec=bash -c "
    for block in (b"curl ", b"firefox ", b"openssl enc ", b"chmod -a ", b"systemctl --a ", b"a=b;", b"'", b"$HOME/", b"A"):
        start = time.perf_counter()
        engine.scan(head + block * (400_000 // len(block)), "x.desktop")
        assert time.perf_counter() - start < 5, block


def test_watch_holds_then_restores(tmp_path):
    inbox, held = tmp_path / "Downloads", tmp_path / "held"
    inbox.mkdir()
    w = watch.Watcher([inbox], held, tmp_path / "log")
    bad = inbox / "Order.pdf.desktop"
    bad.write_bytes(ATTACKS["plain fetch and run"][1])
    bad.chmod(0o755)
    (inbox / "note.txt").write_text("hello there")
    (inbox / "big.zip.part").write_bytes(b"unfinished")
    assert w.step() == []                 # first sight: wait until the file is complete
    events = w.step()
    assert [e[2] for e in events] == ["held"]
    assert not bad.exists() and (inbox / "note.txt").exists()
    item = watch.held_items(held)[0]
    watch.restore(item["id"], held)
    assert bad.exists() and not bad.stat().st_mode & 0o111
    assert ledger.verify(tmp_path / "log")[1] is None


def test_restore_refuses_path_tricks(tmp_path):
    with pytest.raises(ValueError):
        watch.restore("../../etc/passwd", tmp_path)


def test_setup_writes_a_service_the_audit_accepts(tmp_path, monkeypatch):
    home = tmp_path / "home/u"
    home.mkdir(parents=True)
    tool = tmp_path / "dwarpal.pyz"
    tool.write_bytes(b"x")
    monkeypatch.setattr(sys, "argv", [str(tool)])
    monkeypatch.setattr(sys, "executable", "/usr/bin/python3")  # the usual system Python
    watch.setup(home=home, start=False)
    assert (home / "dwarpal/dwarpal.pyz").exists()
    unit = home / ".config/systemd/user/dwarpal.service"
    # pytest works under /tmp, which the audit rightly distrusts; use the real-life path
    unit.write_text(unit.read_text().replace(str(home), "/home/u"))
    assert [r.verdict for r in persist.audit(tmp_path)] == ["ALLOW"]
    watch.setup(remove=True, home=home, start=False)
    assert not (home / ".config/systemd/user/dwarpal.service").exists()


@pytest.mark.parametrize("command,ok", [
    ("firefox %u", True), ("env GTK_THEME=Adwaita evince %U", True), ("/usr/bin/python3 /usr/share/app/main.py --new", True),
    ("bash ./x.sh", False), ("env LD_PRELOAD=/tmp/a.so firefox", False), ("firefox http://files.invalid", False),
    ("/usr/bin/../../tmp/x", False), ("evince /home/u/a.pdf", False), ("sh -c 'x'", False)])
def test_positive_model(command, ok):
    r = engine.scan(launcher(command), "a.desktop", outside=True)
    assert ("NOT-PLAIN" not in {f.rule for f in r.findings}) is ok


def test_positive_model_reaches_into_archives():
    z = _zip({"a.desktop": launcher("java -jar x.jar")})
    assert engine.scan(z, "m.zip", outside=True).verdict == "REVIEW"
    assert engine.scan(z, "m.zip").verdict == "ALLOW"


def test_model_accepts_normal_and_notices_odd_commands():
    from dwarpal.model import Model
    m = Model.load()
    for c in ("firefox %u", "/usr/bin/gimp-2.10 %U", "env GDK_BACKEND=x11 evince %U"):
        assert m.score(c) < m.threshold, c
    odd = "find . -name r.dat -exec sh {} ;"
    assert m.score(odd) > m.threshold
    found = {f.rule for f in engine.scan(launcher(odd), "a.desktop").findings}
    assert "UNUSUAL" in found
    assert "UNUSUAL" not in {f.rule for f in engine.scan(launcher(odd), "a.desktop", use_model=False).findings}


def test_model_ignores_things_an_attacker_can_copy():
    a = launcher("sh ./x", name="Order", icon="firefox")
    b = launcher("sh ./x", name="Totally Normal", icon="gimp", after="Categories=Office;\nComment=Hello\n")
    pick = lambda r: [f.evidence for f in r.findings if f.rule == "UNUSUAL"]
    assert pick(engine.scan(a, "a.desktop")) == pick(engine.scan(b, "a.desktop"))


def test_a_page_that_quotes_a_launcher_is_text():
    quoted = b"# Notes\n\nA bad shortcut looks like this:\n\n" + launcher(FETCH)
    assert engine.scan(quoted, "README.md", outside=True).verdict == "ALLOW"
    # the same bytes under a launcher's name are still judged as a launcher
    assert engine.scan(quoted, "notes.desktop", outside=True).verdict == "BLOCK"


def test_a_launcher_without_the_extension_is_still_caught():
    for lead in (b"", b"\n\n", b"# comment\n" * 500, b"\xef\xbb\xbf"):
        assert engine.scan(lead + launcher(FETCH), "Meeting_Notice.pdf", outside=True).verdict == "BLOCK"
