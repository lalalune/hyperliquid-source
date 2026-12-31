#!/usr/bin/env python3
"""The 25-byte Visitor::expecting windows of foundation, assets, l1-shared, vaults and staking, compiled with their real text.

--write        expecting.o.xz + texts.tsv + #115 -> placed.bin, comparison.json
--check        the same, compared with the stored files; then the corruption controls
--rows FILE    the replacement rows of the windows that had been compiled with another text, as JSON {shard: [row, ...]}, from the registry as it is now
"""
import collections
import hashlib
import importlib.util
import json
import lzma
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-001-node115-relocation-engine"), str(ITEMS / "RE-002-node115-data-objects")]
import engine as E  # noqa: E402
import objects  # noqa: E402

WITNESS = ITEMS / "RE-007-alt-visitor-description-witness/rebuild.py"
# Packets that had already compiled the real text of a window: file, and the keys of its text and destination.
REAL = {"RE-001-node115-visitor-diagnostics": ("comparison.json", "text", "destination"),
        "RE-008-alt-chain-diagnostics": ("records.json", "description", "literal"),
        "RE-001-node115-l1shared-high-visitors": ("records.json", "text", "target_literal")}
FIELD, SIZE = 14, 25
# The function at 0x47d4cd0 reads UserState and has the visitor of its Ownership field inlined (its table 0x649abd8 reaches this window), so the
# witness finds the name of the outer record. The window itself writes "struct Ownership". It counts as a window without a witness.
OUTER = {0x4d9c3d0: "struct UserState"}


def sha(b): return hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise SystemExit("repair: " + why)


def texts():
    """{window start: (text, component, id, source, text compiled before)}."""
    out = {}
    for line in (HERE / "texts.tsv").read_text().splitlines()[1:]:
        start, size, text, component, ident, source, old = line.split("\t")
        need(int(size) == SIZE and len(old) == len(text), start + ": another size")
        out[int(start, 16)] = text, component, ident, source, old
    return out


def functions():
    """{text: (symbol, code)}. The text is what the object's own relocation reaches; the code must pass its length."""
    o, out = objects.Object("expecting.o", lzma.decompress((HERE / "expecting.o.xz").read_bytes())), {}
    for _, f in o.funcs:
        if "expecting_" not in f[0]:
            continue
        code = o.body(f[3])[f[4]:f[4] + f[5]]
        rel = [(at - f[4], kind, sym, add) for at, kind, sym, add in o.rela(f[3]) if f[4] <= at < f[4] + f[5]]
        need(len(code) == SIZE and [(r[0], r[1]) for r in rel] == [(FIELD, 2)], f[0] + ": another form")
        size = struct.unpack_from("<I", code, FIELD + 5)[0]
        s = o.syms[rel[0][2]]
        at = s[4] + rel[0][3] + 4
        text = o.body(s[3])[at:at + size].decode()
        need(len(text) == size and text not in out, "two functions for " + text)
        out[text] = f[0], code
    return out


def recorded():
    """{(packet, start): (text, destination)} of the packets in REAL."""
    out = {}
    for packet, (name, text, to) in REAL.items():
        for r in json.loads((ITEMS / packet / name).read_text())["records"]:
            out[packet, E.number(r["start"])] = r[text], E.number(r[to])
    return out


def witness(lengths):
    """Names and destinations found without reading the windows: visitor vtable -> its deserializer -> "<name> with N elements"."""
    spec = importlib.util.spec_from_file_location("visitor_witness", WITNESS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.predict(module.Image(), lengths)


def rebuild(image, want, made, seen):
    """(bodies with the operand placed, records): fails unless code, length and text all equal #115."""
    lo, size = image.named[".rodata"]["address"], image.named[".rodata"]["size"]
    rodata, where = image.read(lo, size), {}
    for t in {w[0] for w in want.values()}:
        hits, at = [], rodata.find(t.encode())
        while at >= 0:
            hits.append(lo + at)
            at = rodata.find(t.encode(), at + 1)
        where[t] = hits
    placed, records, before = bytearray(), [], recorded()
    for start in sorted(want):
        text, component, ident, source, old = want[start]
        need(text in made, "no compiled function for " + text)
        symbol, code = made[text]
        need(image.starts.get(start) == SIZE, "%#x: not a function of %d bytes" % (start, SIZE))
        node = image.read(start, SIZE)
        need(code[:FIELD] == node[:FIELD] and code[FIELD + 4:] == node[FIELD + 4:], "%#x: code or length differs from #115" % start)
        to = start + FIELD + 4 + struct.unpack_from("<i", node, FIELD)[0]
        need(to in where[text], "%#x: #115 holds another text at %#x" % (start, to))
        w = seen[start]
        named = None if w.get("name") == OUTER.get(start, "") else w.get("name")
        need(named in (None, text), "%#x: the deserializer names %s" % (start, named))
        if w["status"] == "predicted":
            need(w["destination"] == to, "%#x: the witness predicts %#x" % (start, w["destination"]))
            basis = "derived: the deserializer names the type, one copy of the text"
        elif len(where[text]) == 1:
            basis = "derived from the text: its only copy; the text " + ("is named by the deserializer" if named else "comes from the label")
        else:
            basis = "read from #115: one of %d copies of the text; the text %s" % (len(where[text]), "is named by the deserializer" if named else "comes from the label")
        packet = source.split("/")[2]
        need(packet not in REAL or before.get((packet, start)) == (text, to), "%#x: %s holds another text or destination" % (start, packet))
        body = bytearray(code)
        struct.pack_into("<i", body, FIELD, to - start - FIELD - 4)
        need(bytes(body) == node, "%#x: placed body differs" % start)
        records.append({"id": ident, "component": component, "start": start, "end": start + SIZE, "text": text, "symbol": symbol, "replaces": old != text, "text_before": old,
                        "earlier_compiled_source": source, "source_offset": len(placed), "source_body_sha256": sha(bytes(body)), "compiled_body_sha256": sha(code),
                        "placed": {"offset": FIELD, "width": 4, "kind": 2, "addend": -4, "destination": to, "basis": basis}, "relocations": [], "raw_equal": True})
        placed += body
    return bytes(placed), records


def document(records):
    n = lambda rs, key: dict(sorted(collections.Counter(key(r) for r in rs).items()))
    new = [r for r in records if r["replaces"]]
    return {"schema_version": 1, "target_sha256": E.SHA256, "object_sha256": sha(lzma.decompress((HERE / "expecting.o.xz").read_bytes())),
            "windows": len(records), "replaced": len(new), "replaced_by_component": n(new, lambda r: r["component"]),
            "replaced_by_basis": n(new, lambda r: r["placed"]["basis"]), "basis": n(records, lambda r: r["placed"]["basis"]),
            "not_replaced_by_source": n([r for r in records if not r["replaces"]], lambda r: r["component"] + ": " + r["earlier_compiled_source"].split("/")[2]), "records": records}


def write(check=False):
    want, image = texts(), E.Image()
    seen = witness({s: len(w[0]) for s, w in want.items()})
    placed, records = rebuild(image, want, functions(), seen)
    text = json.dumps(document(records), indent=1, sort_keys=True) + "\n"
    if check:
        need((HERE / "placed.bin").read_bytes() == placed, "placed.bin is stale")
        need((HERE / "comparison.json").read_text() == text, "comparison.json is stale")
    else:
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "comparison.json").write_text(text)
    d = document(records)
    print("repair: %d windows compiled with their text, all raw-equal; %d of them replace another text" % (d["windows"], d["replaced"]))
    for k in ("replaced_by_component", "replaced_by_basis", "not_replaced_by_source"):
        print(k + ": " + json.dumps(d[k], indent=1, sort_keys=True))
    if check:
        controls(image, want, seen)


def controls(image, want, seen):
    """Every wrong input must be refused by rebuild()."""
    made, n = functions(), collections.Counter()

    def refused(name, w, m, s=None):
        try:
            rebuild(image, w, m, s or seen)
        except SystemExit:
            n[name] += 1
            return
        need(False, "control accepted: " + name)

    for start, (t, *rest) in want.items():
        fake, fn = "x" * len(t), made[t]
        refused("run of x of the right length", {start: (fake, *rest)}, {fake: fn})
        for u in sorted(made):
            if u != t and len(u) == len(t):
                refused("another real text of the same length", {start: (u, *rest)}, made)
                break
        for i in (0, FIELD + 5, SIZE - 1):
            code = bytearray(fn[1])
            code[i] ^= 1
            refused("a flipped byte outside the field", {start: want[start]}, {t: (fn[0], bytes(code))})
        refused("a window moved by 16 bytes", {start + 16: want[start]}, made, {start + 16: seen[start]})
        if seen[start].get("name"):
            refused("a deserializer that names another type", {start: want[start]}, made, {start: {**seen[start], "name": fake}})
    print("controls refused: " + json.dumps(dict(sorted(n.items())), sort_keys=True))


def rows(path):
    import byte_progress
    doc = json.loads((HERE / "comparison.json").read_text())
    todo = {r["id"]: r for r in doc["records"] if r["replaces"]}
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for shard in index["shards"]:
        text = (ROOT / shard).read_text()
        if not any('"%s"' % k in text for k in todo):
            continue
        for w in json.loads(text)["windows"]:
            r = todo.get(w["id"])
            if r is None or w.get("target") != "node115":
                continue
            todo.pop(w["id"])
            need((w["start"], w["end"]) == (r["start"], r["end"]), w["id"] + ": another extent")
            if w["source"]["path"].startswith(REL + "/"):
                continue
            oldest = w
            while oldest.get("prior_candidate"):
                oldest = oldest["prior_candidate"]
            need(oldest["source"]["path"] == r["earlier_compiled_source"], w["id"] + ": the row rests on another body")
            new = {k: v for k, v in w.items() if k not in E.STALE and k != "relocations"}
            new["prior_candidate"] = w
            new["source"] = {"path": REL + "/placed.bin", "encoding": "binary", "offset": r["source_offset"], "length": SIZE, "body_sha256": r["source_body_sha256"]}
            new["evidence"] = REL + "/comparison.json"
            new["boundary_basis"] = "Exact node #115 .text FDE; rustc 1.95.0 rebuild with the real text, its operand placed at that text"
            out.setdefault(shard, []).append(new)
    need(not todo, "not in the registry: " + ", ".join(todo))
    Path(path).write_text(json.dumps(out, sort_keys=True))
    print("rows: %d in %s" % (sum(map(len, out.values())), ", ".join("%s (%d)" % (k, len(v)) for k, v in sorted(out.items()))))


if __name__ == "__main__":
    mode = sys.argv[1:]
    if mode == ["--write"]: write()
    elif mode == ["--check"]: write(True)
    elif len(mode) == 2 and mode[0] == "--rows": rows(mode[1])
    else: raise SystemExit(__doc__)
