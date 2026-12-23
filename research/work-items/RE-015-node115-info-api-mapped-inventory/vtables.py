#!/usr/bin/env python3
"Vtable check for the info-api identity scope: Rust trait-object vtables in .data.rel.ro that hold a scope FDE, and the class of every other function slot."
import csv, glob, json, os, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
sys.path.insert(0, "tools")
from elf_index import unwind_index
data = open("artifacts/node/115/hl-node", "rb").read()
secs, ents = unwind_index(data)
fs = {e["start"] for e in ents}
rows = list(csv.DictReader(open(Path(__file__).with_name("inventory.tsv")), delimiter="	"))
scope = {int(r["start"], 16) for r in rows if r["ownership_class"] in ("info_api_owned", "info_api_callee_only", "info_api_vtable_slot")}
reg = {}
for f in glob.glob("research/byte-windows/*.json") + ["research/byte-windows.json"]:
    for w in json.load(open(f)).get("windows", []):
        if w.get("target") == "node115":
            reg[w["start"]] = w["component"]
rs = next(s for s in secs if s["name"] == ".rela.dyn")
dr = next(s for s in secs if s["name"] == ".data.rel.ro")
rel = {}
for k in range(0, rs["size"], 24):
    off, info, add = struct.unpack("<QQq", data[rs["offset"] + k:rs["offset"] + k + 24])
    if info & 0xffffffff == 8 and dr["address"] <= off < dr["address"] + dr["size"]:
        rel[off] = add
def word(va):
    o = dr["offset"] + va - dr["address"]
    return struct.unpack("<Q", data[o:o + 8])[0]
def header(h):
    # [drop fn | 0, size, align]: size and align are plain words (no relocation), align a power of two <= 4096.
    if not (dr["address"] <= h and h + 24 <= dr["address"] + dr["size"]):
        return False
    if h in rel:
        if rel[h] not in fs:
            return False
    elif word(h) != 0:
        return False
    if h + 8 in rel or h + 16 in rel:
        return False
    size, align = word(h + 8), word(h + 16)
    return 0 < align <= 4096 and align & (align - 1) == 0 and size < 1 << 24 and size % align == 0
vts = {}
for off, a in sorted(rel.items()):
    if a not in scope:
        continue
    for h in range(off, off - 8 * 24, -8):
        if header(h) and all(p in rel and rel[p] in fs for p in range(h + 24, off + 1, 8) if p != off) and (h == off or h + 24 <= off):
            vts[h] = None
            break
def cls(t):
    if t in scope:
        return "scope"
    if t in reg:
        return "registered:" + reg[t]
    return "unregistered_out_of_scope"
counts = {}
outside = {}
for h in sorted(vts):
    slots = [h] if h in rel else []
    p = h + 24
    while p in rel and rel[p] in fs and not header(p):
        slots.append(p)
        p += 8
    vts[h] = [(p, rel[p]) for p in slots]
    for p, t in vts[h]:
        c = cls(t)
        counts[c.split(":")[0]] = counts.get(c.split(":")[0], 0) + 1
        if c == "unregistered_out_of_scope":
            outside.setdefault(t, []).append(h)
print("vtables holding a scope FDE:", len(vts), "function slots:", sum(len(v) for v in vts.values()), "by class:", dict(sorted(counts.items())))
print("unregistered out-of-scope slot targets:", len(outside))
for t in sorted(outside):
    print(hex(t), "in vtables", " ".join(hex(x) for x in outside[t][:4]))
for h in sorted(vts):
    print("vtable", hex(h), "size", word(h + 8), "align", word(h + 16), " ".join("%s=%s" % (hex(t), cls(t)) for p, t in vts[h]))
