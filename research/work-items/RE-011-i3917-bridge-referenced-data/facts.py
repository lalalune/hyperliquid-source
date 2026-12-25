#!/usr/bin/env python3
"""facts.py extract OUT NAME DIR   search the objects under DIR for the functions of users.json and write OUT/facts/NAME.json
facts.py merge OUT [--check]    reduce OUT/facts to facts.json (or compare with it): the sections that hold a wanted destination, the
                                bodies that use them, and what their pointer words name

#115 is read here only to select: which compiled bodies equal their function outside the relocation fields, and which of their data
sections reach a destination of destinations.json. Every byte written to facts.json is compiler output."""
import glob
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import data  # noqa: E402  (adds tools/ to the path)
from elf_index import sections  # noqa: E402

FORMAT = "<IIQQQQIIQQ"


class Obj:
    def __init__(self, path):
        self.name, self.raw = path.name, path.read_bytes()
        self.secs = sections(self.raw)
        at, = struct.unpack_from("<Q", self.raw, 40)
        self.hdr = [struct.unpack_from(FORMAT, self.raw, at + 64 * i) for i in range(len(self.secs))]
        by = {s["name"]: i for i, s in enumerate(self.secs)}
        names = self.data(by[".strtab"])
        self.syms = [(names[n:names.index(b"\0", n)].decode(), info & 15, info >> 4, sec, value, size) for n, info, _, sec, value, size
                     in struct.iter_unpack("<IBBHQQ", self.data(by[".symtab"]))]
        self.rel = {}
        for i, h in enumerate(self.hdr):
            if h[1] == 4:
                self.rel.setdefault(h[7], []).extend((o, k & 0xFFFFFFFF, k >> 32, a)
                                                     for o, k, a in struct.iter_unpack("<QQq", self.data(i)))
        for rows in self.rel.values():
            rows.sort()

    def data(self, i):
        s = self.secs[i]
        return bytes(s["size"]) if self.hdr[i][1] == 8 else self.raw[s["offset"]:s["offset"] + s["size"]]


def extract(out, name, folder):
    users = {int(k, 16): n for k, n in json.loads((HERE / "users.json").read_text()).items()}
    node = data.Node()
    target = {a: node.read(a, n) for a, n in users.items()}
    objs = []
    for path in sorted(Path(folder).rglob("*.o")):
        with path.open("rb") as f:
            if f.read(4) == b"\x7fELF":
                objs.append(Obj(path))
    defs = {s[0]: (o, *s[3:]) for o in objs for s in o.syms if s[0] and s[2] and 0 < s[3] < len(o.secs)}
    store, found = {}, []

    def ref(o, k, depth=0):
        sym, _, _, sec, value, size = o.syms[k]
        if not 0 < sec < len(o.secs):
            if sym not in defs:
                return dict(symbol=sym)
            o, sec, value, size = defs[sym]
        h, title = o.hdr[sec], o.secs[sec]["name"]
        row = dict(symbol=sym, section=title, value=value, size=size)
        if h[2] & 4:
            row["text"] = True
            if depth:
                body = o.data(sec)
                end = value + size if size else len(body)
                row["body"] = body[value:end].hex()
                row["fields"] = [[a - value, data.WIDTH.get(c, 4)] for a, c, _, _ in o.rel.get(sec, []) if value <= a < end]
            return row
        row["key"] = key = "%s#%d" % (o.name, sec)
        if key not in store:
            store[key] = None
            store[key] = dict(section=title, type=h[1], flags=h[2], align=h[8], entsize=h[9], bytes=o.data(sec).hex(),
                              relocations=[dict(offset=a, kind=c, addend=e, **ref(o, d, depth + 1)) for a, c, d, e in o.rel.get(sec, [])])
        return row

    for o in objs:
        for sym, kind, _, sec, value, size in o.syms:
            if kind != 2 or not 0 < sec < len(o.secs) or size not in users.values():
                continue
            body = o.data(sec)[value:value + size]
            rows = [(a - value, c, d, e) for a, c, d, e in o.rel.get(sec, []) if value <= a < value + size]
            fields = [(a, data.WIDTH.get(c, 4)) for a, c, _, _ in rows]
            for start, n in users.items():
                if n == size and data.masked(body, fields) == data.masked(target[start], fields):
                    found.append(dict(start=start, size=size, symbol=sym, body=body.hex(),
                                      relocations=[dict(offset=a, kind=c, addend=e, **ref(o, d)) for a, c, d, e in rows]))
    (Path(out) / "facts" / (name + ".json")).write_text(json.dumps(dict(functions=found, sections=store)))
    print(name, len(objs), "objects;", " ".join(sorted({hex(f["start"]) for f in found})) or "no match", flush=True)


def clean(name):
    """Drop the parts of a symbol that hash the checkout path."""
    name = re.sub(r"17h[0-9a-f]{16}E", "17hE", re.sub(r"\.llvm\.\d+", "", name))
    return re.sub(r"(anon\.)[0-9a-f]{32}", r"\1", re.sub(r"Cs[0-9A-Za-z]+_", "C", name))


def entry(sec, at):
    """The unit the linker places: an entry of a mergeable section, or the whole input section."""
    body = bytes.fromhex(sec["bytes"])
    if sec["flags"] & 0x20:
        start = body.rfind(b"\0", 0, at) + 1
        return start, body[start:body.index(b"\0", at) + 1]
    if sec["flags"] & 0x10:
        start = at // sec["entsize"] * sec["entsize"]
        return start, body[start:start + sec["entsize"]]
    return 0, body


def merge(out):
    node, best = data.Node(), {}
    wanted = [int(row[1], 16) for row in json.loads((HERE / "destinations.json").read_text())]
    for path in sorted(glob.glob(str(Path(out) / "facts/*.json"))):
        doc = json.loads(Path(path).read_text())
        for fn in doc["functions"]:
            for r in fn["relocations"]:
                if r["kind"] != 2 or "key" not in r:
                    continue
                sec = doc["sections"][r["key"]]
                at, body = entry(sec, r["value"])
                disp, = struct.unpack("<i", node.read(fn["start"] + r["offset"], 4))
                va = fn["start"] + r["offset"] + disp - r["addend"] - (r["value"] - at)
                rows = [x for x in sec["relocations"] if at <= x["offset"] < at + len(body)]
                table = any(x["kind"] == 2 for x in rows)
                if any(va <= t < va + len(body) for t in wanted) and (table or node.read(va, len(body)) == body):
                    best.setdefault(va, []).append((Path(path).stem, fn, r, sec, at, body, rows, doc["sections"]))
    objects, bodies = [], {}
    for va in sorted(best):
        uses = []
        for name, fn, r, sec, at, body, rows, _ in best[va]:
            key = "%x" % fn["start"]
            bodies.setdefault(key, dict(harness=name, symbol=clean(fn["symbol"]), size=fn["size"], body=fn["body"],
                                        fields=[[x["offset"], x["kind"]] for x in fn["relocations"]]))
            use = dict(function=key, offset=r["offset"], kind=r["kind"], addend=r["addend"], entry=r["value"] - at)
            if bodies[key]["harness"] == name and use not in uses:
                uses.append(use)
            data.require(body == best[va][0][5], "builds disagree at " + hex(va))
        name, fn, r, sec, at, body, rows, everything = best[va][0]
        slots = []
        for x in rows:
            slot = dict(offset=x["offset"] - at, kind=x["kind"], addend=x["addend"], value=x["value"], section=clean(x["section"]),
                        text=x.get("text", False))
            if x["kind"] == 1 and slot["text"]:
                slot.update(body=x["body"], fields=x["fields"])
            elif x["kind"] == 1:
                named = everything[x["key"]]
                first, unit = entry(named, x["value"] + x["addend"])
                unit = unit[x["value"] + x["addend"] - first:]
                slot.update(body=(unit[:-1] if named["flags"] & 0x20 else unit).hex(), fields=[])
            slots.append(slot)
        objects.append(dict(address=hex(va), harness=name, section=clean(sec["section"]), flags=sec["flags"], align=sec["align"],
                            entry_offset=at, bytes=body.hex(), relocations=slots, uses=uses))
    return json.dumps(dict(objects=objects, bodies=dict(sorted(bodies.items()))), indent=1) + "\n"


if __name__ == "__main__":
    if sys.argv[1] == "extract":
        extract(*sys.argv[2:5])
    else:
        text = merge(sys.argv[2])
        if "--check" in sys.argv:
            data.require((HERE / "facts.json").read_text() == text, "facts.json differs from this build")
            print("facts.json equals this build")
        else:
            (HERE / "facts.json").write_text(text)
