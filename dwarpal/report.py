"""Output formats: terminal text, JSON, STIX 2.1 and a self-contained HTML page."""
import html
import json
import re
import uuid
from datetime import datetime, timezone

NS = uuid.UUID("5b0b4c1e-6d0a-4a53-9c55-0f6d3b1f7a11")
LABEL = {"BLOCK": "Dangerous / खतरनाक", "REVIEW": "Needs a check / जाँच ज़रूरी", "ALLOW": "No threat found / खतरा नहीं मिला"}


def defang(s):
    return re.sub(r"^(\w+)://([^/]+)", lambda m: m.group(1).replace("tt", "xx") + "://" + m.group(2).replace(".", "[.]"), s)


def text(results, hindi=False):
    out = []
    for top in results:
        for r in top.walk():
            if r is not top and not r.findings and not r.needs_review:
                continue
            out.append(f"{r.verdict:<6} {r.score:>3}  {r.path!r}  [{r.kind}]")
            for f in sorted(r.findings, key=lambda f: -f.info.weight):
                out.append(f"        +{f.info.weight:<3}{f.info.attack:<10} {f.info.hi if hindi else f.info.en}")
                out.append(f"             found in {f.layer}: {defang_all(f.evidence)!r}")
            out += [f"        contacts {defang(u)}" for u in r.urls]
            out += [f"        note: {n}" for n in r.notes]
    return "\n".join(out)


def defang_all(s):
    return re.sub(r"\b(?:https?|wss?|ftp)://[^\s\"'`]+", lambda m: defang(m.group()), s)


def as_json(results):
    return json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)


def stix(results):
    """STIX 2.1 bundle of blocked files only, ready for a threat-sharing platform."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def obj(kind, seed, **kw):
        return dict({"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(NS, kind + seed)}",
                     "created": now, "modified": now}, **kw)

    me = obj("identity", "dwarpal", name="Dwarpal scanner", identity_class="system")
    objects = {me["id"]: me}
    for r in (x for top in results for x in top.walk()):
        if r.verdict != "BLOCK" or not r.findings:
            continue
        patterns = [("file", r.sha256, f"[file:hashes.'SHA-256' = '{r.sha256}']")]
        for u in r.urls:
            quoted = u.replace("\\", "\\\\").replace("'", "\\'")
            patterns.append(("url", u, f"[url:value = '{quoted}']"))
        for kind, value, pattern in patterns:
            ind = obj("indicator", value, name=f"Dwarpal {kind} indicator", pattern=pattern, pattern_type="stix",
                      valid_from=now, created_by_ref=me["id"], confidence=min(r.score, 100) if kind == "file" else 50,
                      indicator_types=["malicious-activity"] if kind == "file" else ["anomalous-activity"])
            objects[ind["id"]] = ind
            if kind != "file":
                continue
            for f in r.findings:
                t = f.info.attack
                ap = obj("attack-pattern", t, name=t, external_references=[
                    {"source_name": "mitre-attack", "external_id": t,
                     "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/")}])
                rel = obj("relationship", ind["id"] + ap["id"], relationship_type="indicates",
                          source_ref=ind["id"], target_ref=ap["id"], created_by_ref=me["id"])
                objects[ap["id"]], objects[rel["id"]] = ap, rel
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}, indent=2)


CSS = """
:root{--bg:#f6f7f5;--card:#fff;--ink:#1c2321;--soft:#5b6764;--line:#d9dedb;--bad:#a3261b;--warn:#8a5a00;--ok:#1f6b43}
@media(prefers-color-scheme:dark){:root{--bg:#141817;--card:#1d2321;--ink:#e7ecea;--soft:#9aa7a3;--line:#323b38;--bad:#ff8b7e;--warn:#efb650;--ok:#6fd19c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Noto Sans Devanagari",sans-serif}
main{max-width:820px;margin:auto;padding:24px 16px 48px}h1{font-size:1.5rem;margin:0 0 4px}.soft{color:var(--soft)}
article{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin:16px 0}
h2{font-size:1.05rem;margin:0;overflow-wrap:anywhere}.v{font-weight:700;margin:2px 0 8px}.BLOCK{color:var(--bad)}.REVIEW{color:var(--warn)}.ALLOW{color:var(--ok)}
ul{padding-left:20px;margin:8px 0}li{margin:10px 0}code,pre{font:13px/1.45 ui-monospace,monospace;overflow-wrap:anywhere;white-space:pre-wrap}
pre{border:1px solid var(--line);border-radius:6px;padding:10px;margin:8px 0;max-height:260px;overflow:auto}summary{cursor:pointer;padding:6px 0}
"""


def as_html(results):
    e = lambda s: html.escape(str(s))
    rows = [r for top in results for r in top.walk() if r is top or r.findings or r.needs_review]
    rows.sort(key=lambda r: ({"BLOCK": 0, "REVIEW": 1, "ALLOW": 2}[r.verdict], -r.score))
    n = {v: sum(r.verdict == v for r in results) for v in LABEL}
    body = []
    for r in rows:
        items = "".join(
            f"<li>{e(f.info.en)}<br><span lang=hi>{e(f.info.hi)}</span><br><span class=soft>"
            f"{e(f.info.attack)}, found in {e(f.layer)}</span><br><code>{e(defang_all(f.evidence))}</code></li>"
            for f in sorted(r.findings, key=lambda f: -f.info.weight))
        layers = "".join(f"<p class=soft>Layer {l.depth}: {e(l.how)}</p><pre>{e(defang_all(l.text[:3000]) or l.binary)}</pre>" for l in r.layers)
        body.append(
            f"<article><h2>{e(r.path)}</h2><p class='v {r.verdict}'>{LABEL[r.verdict]} ({r.score}/100)</p>"
            + (f"<ul>{items}</ul>" if items else "")
            + "".join(f"<p class=soft>{e(x)}</p>" for x in r.notes)
            + (f"<details><summary>Decoded layers ({len(r.layers)})</summary>{layers}</details>" if layers else "")
            + f"<p class=soft><code>SHA-256 {e(r.sha256)}</code></p></article>")
    return (f"<!DOCTYPE html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>Dwarpal report</title><style>{CSS}</style><main><h1>Dwarpal report</h1>"
            f"<p class=soft>{n['BLOCK']} dangerous, {n['REVIEW']} to check, {n['ALLOW']} with no threat found. "
            f"Files were read only, never opened or run.</p>{''.join(body)}</main></html>")
