#!/usr/bin/env python3
"""Give 13 action-wire windows the compiled body with their own texts, then fill and audit the relocation fields (#3912).

Usage: rebuild.py --select | --write | --check | --self-test | --apply | --texts. The placement code is in
RE-001-node115-relocation-engine/engine.py. rows.json names the compiled body of every window; two landed packets hold them.
--texts compares the constants of the compiled bodies with #115.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

MARK = "listed in rows.json"
ROWS = json.loads((HERE / "rows.json").read_text(encoding="utf-8"))


def named(w):
    """The registry row on the body of rows.json. Id, owner and tag stay; the row it replaces is kept."""
    new = {k: v for k, v in w.items() if k not in engine.STALE}
    return {**new, **ROWS[hex(w["start"])], "prior_candidate": w}


def select():
    """The engine selects by owner. It is shown the rows of rows.json under a mark, with their new bodies; nothing is written there."""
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


def constants(start):
    """{field offset: constant} of a window's compiled body, as the packet that compiled it recorded them from its object."""
    row = ROWS[hex(start)]
    doc = json.loads((ROOT / row["evidence"]).read_text(encoding="utf-8"))
    record = doc["records"][row["relocations"]["pointer"][1]]
    if "compiler_sections" in record:
        path = (ROOT / row["evidence"]).with_name("unlinked.json")
        section = json.loads(path.read_text(encoding="utf-8"))["sections"][record["compiler_sections"][0]]
        pairs = [(f["offset"], what) for f, what in section["fields"]]
    elif "edges" in record:
        pairs = [(f["offset"], ["bytes", e["bytes"]]) for f, e in zip(record["relocations"], record["edges"]) if "bytes" in e]
    else:
        pairs = [(f["offset"], ["str", f["text"]]) for f in record["relocations"] if "text" in f]
    return {off: what for off, what in pairs if what[0] in ("bytes", "strings", "str")}


def texts(show=print):
    """Every constant in the compiled bodies is what #115 has at the destination of that field."""
    image, count = engine.Image(), 0

    def at(slot):
        value = image.addends[image.slots.searchsorted(slot)]
        engine.need(image.slots[image.slots.searchsorted(slot)] == slot, "no pointer at %#x" % slot)
        return int(value)

    for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]:
        ends = {f[0]: f[3] for f in r["fields"]}
        for off, (kind, want) in sorted(constants(r["start"]).items()):
            va = ends[off]
            if kind == "bytes":
                same = image.read(va, len(want) // 2).hex() == want
            elif kind == "strings":
                same = all(image.read(at(va + 8 * i), len(t)) == t.encode() for i, t in enumerate(want))
            else:
                same = image.read(va + 8, 8) == len(want).to_bytes(8, "little") and image.read(at(va), len(want)) == want.encode()
            text = bytes.fromhex(want) if kind == "bytes" else want
            engine.need(same, "%#x+%d: the compiled body has %r, #115 does not" % (r["start"], off, text))
            show("%#x+%d %r" % (r["start"], off, text))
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
