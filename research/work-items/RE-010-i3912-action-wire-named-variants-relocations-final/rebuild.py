#!/usr/bin/env python3
"""Give Serde readers of vote and SetBole variants a compiled body that names the variant as #115 does, then fill the fields (#3912).

Usage: rebuild.py --select | --write | --check | --self-test | --apply | --texts. The placement code is in
RE-001-node115-relocation-engine/engine.py. bodies.json holds the compiled bodies with their relocations and with the texts that
extract.py followed in the object. --texts compares those texts with #115 at the filled destinations.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
sys.path.insert(0, str(HERE))
import engine  # noqa: E402
import extract  # noqa: E402

MARK = "listed in bodies.json"
REL = "research/work-items/" + HERE.name
RECORDS = json.loads((HERE / "bodies.json").read_text(encoding="utf-8"))["records"]
ROWS = {hex(r["start"]): {
    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"],
               "body_sha256": r["source_body_sha256"]},
    "source_kind": "rustc 1.95.0 ThinLTO build of the renamed probe (%s) with vendored serde, rmp-serde and serde_json" % r["build"],
    "evidence": REL + "/bodies.json",
    "relocations": {"path": REL + "/bodies.json", "pointer": ["records", i, "relocations"]}} for i, r in enumerate(RECORDS)}


def named(w):
    """The registry row on the body of bodies.json. Id, owner and tag stay; the row it replaces is kept."""
    new = {k: v for k, v in w.items() if k not in engine.STALE}
    return {**new, **ROWS[hex(w["start"])], "prior_candidate": w}


def select():
    """The engine selects by owner. It is shown the rows of bodies.json under a mark, with their new bodies; nothing is written there."""
    registry, seen = engine.shards, set()

    def marked():
        for path, doc in registry():
            rows = []
            for w in doc.get("windows", []):
                if w["target"] == "node115" and hex(w["start"]) in ROWS:
                    seen.add(hex(w["start"]))
                    w = {**{k: v for k, v in named(w).items() if k != "dependency"}, "component": MARK}
                rows.append(w)
            yield path, {**doc, "windows": rows}
    engine.shards = marked
    try:
        engine.select(HERE, MARK, 3912, 0, 1 << 63, None, None)
    finally:
        engine.shards = registry
    chosen = {hex(w["start"]) for w in json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]}
    engine.need(seen == chosen == set(ROWS), "not selected: %s" % sorted(set(ROWS) - chosen))


def install():
    """Put the rows on their new bodies; engine.apply then fills them. Inside work/four/land.sh only."""
    index = json.loads((ROOT / engine.INDEX).read_text(encoding="utf-8"))
    pins, done, out = index["evidence_sha256"], set(), {}
    old = {r["id"]: r for r in json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]}
    for path in sorted({r["shard"] for r in old.values()}, key=lambda p: p == engine.INDEX):
        text = (ROOT / path).read_text(encoding="utf-8")
        doc = index if path == engine.INDEX else json.loads(text)
        for i, w in enumerate(doc["windows"]):
            if w["id"] in old and not w["source"]["path"].startswith("research/work-items/" + HERE.name + "/placed"):
                want = old[w["id"]]["prior_candidate"]
                engine.need(all(w.get(k) == want.get(k) for k in ("start", "end", "source", "relocations", "evidence")),
                            w["id"] + ": the registry row changed since --select")
                doc["windows"][i] = named(w)
                done.add(w["id"])
        out[path] = doc, text
    if not done:
        return
    engine.need(done == set(old), "windows not in their shard")
    for r in ROWS.values():
        for name in (r["source"]["path"], r["evidence"]):
            digest = engine.sha((ROOT / name).read_bytes())
            engine.need(pins.setdefault(name, digest) == digest, name + ": the index pins other bytes")
    out.setdefault(engine.INDEX, (index, (ROOT / engine.INDEX).read_text(encoding="utf-8")))
    for path in sorted(out, key=lambda p: p == engine.INDEX):
        doc, text = out[path]
        lines = text.strip().split("\n")
        indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
        style = dict(indent=indent) if indent else dict(separators=(",", ":"))
        new = json.dumps(doc, ensure_ascii=text.isascii(), **style) + ("\n" if text.endswith("\n") else "")
        (ROOT / path).write_text(new, encoding="utf-8")
        if path in pins:
            pins[path] = engine.sha(new.encode())


def texts(show=print):
    """Every text that a field of a compiled body leads to in its object is what #115 has behind the filled destination."""
    image, count = engine.Image(), 0
    ends = {r["start"]: {f[0]: f[3] for f in r["fields"]} for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]}
    for r in RECORDS:
        for off, (kind, want) in r["texts"].items():
            got = extract.target_text(image, ends[r["start"]][int(off)], kind)
            engine.need(got == want, "%#x+%s: the compiled body has %r, #115 %r" % (r["start"], off, want, got))
            show("%#x+%s %r" % (r["start"], off, want))
            count += 1
    return count


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        select()
    elif sys.argv[1:] == ["--texts"]:
        texts()
    else:
        if sys.argv[1:] == ["--apply"]:
            install()
        engine.main(packet=HERE)
