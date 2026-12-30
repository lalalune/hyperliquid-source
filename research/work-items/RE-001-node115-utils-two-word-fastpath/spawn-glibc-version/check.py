"""MIT. RE-001 #3929. Parent to version parser and character search."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

parent = Path(__file__).resolve().parents[1]/"spawn-parent"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    p = runpy.run_path(str(parent/"check.py"))
check = p["check"]
check(log.getvalue() == (parent/"offline.log").read_text(encoding="utf-8"), "parent replay")
print(p["pin"], "parent replay passed", p["digest"](p["out"]))
b, rel, w, section, prefix, order, native, prior, builds, objects = (
    p[k] for k in "b rel w section prefix order native prior builds objects".split())
version, search = 0x5ca19c0, 0x5ca9530
p["extents"]({t: w[t] for t in (version, search)})
name = prefix+"794"
check(order[order.index(name)+1] == prefix+"803", "descriptor order")
locations = {}
for key in (name, prefix+"803"):
    raw = section(key)
    row = p["rela"].split("Relocation section '.rela"+key+"'")[1].splitlines()[2].split()
    check(row[2] == "R_X86_64_64" and row[4] == ".rodata.str1.1" and
          int(row[0], 16) == 0 and len(raw) == 24, "descriptor")
    off = int(row[-1], 16)
    size = int.from_bytes(raw[8:16], "little")
    path = section(row[4])[off:off+size]
    hits = [s for s, v in rel.items() if b[v:v+size] == path and b[s-8192+8:s-8192+24] == raw[8:]]
    print(key, raw.hex(), path.decode(), list(map(hex, hits)))
    locations[key] = hits
anchor, = locations[prefix+"803"]
dest = anchor-24
check(len(locations[name]) == 18 and dest in locations[name], "descriptor prediction")
for t, sites, symbol, kind, address in (
        (search, [721], name, "R_X86_64_PC32", dest),
        (version, [163, 334], ".text."+w[search]["label"].split()[-1], "R_X86_64_PLT32", search)):
    raw, fields = builds(objects, w[t]["label"].split()[-1])
    target = native(t)
    old = prior(w[t], len(raw))
    check(len(raw) == len(target), "extent")
    linked = bytearray(raw)
    print("compiler", raw.hex())
    for i, k, sym, add in fields:
        check(raw[i:i+4] == bytes(4), "RELA")
        if i in sites:
            check((k, sym, add) == (kind, symbol, -4), "residual")
            struct.pack_into("<i", linked, i, address+add-t-i)
        else:
            linked[i:i+4] = old[i:i+4]
        print(hex(t+i), k, sym, add, linked[i:i+4].hex())
    for tag, data in (("raw", raw), ("prior", old), ("linked", linked)):
        print(tag, sum(x == y for x, y in zip(data, target)), p["digest"](data))
    check(linked == target, "whole function")
    print(w[t]["id"], linked.hex())
    for i in sites:
        for wrong in ([address+1] + (locations[name] if t == search else [])):
            if wrong != address:
                bad = linked.copy()
                struct.pack_into("<i", bad, i, wrong-4-t-i)
                check(bad != target, "wrong placement")
    check(linked[:-1] != target and bytes([linked[0]^1])+linked[1:] != target, "opcode and extent")
print("17 alternate descriptors, shifted fields, opcode and extent rejected")
site = 0x5c85e59
seq = bytes(p["out"][site-p["spawn"]:0x5c85e8c-p["spawn"]])
print(hex(site), seq.hex())
check(seq[0] == 232 and site+5+struct.unpack_from("<i", seq, 1)[0] == version, "version call")
check(seq[5:].hex() == "80bdd0fcffff00742531c04883bde0fcffff180f92c031c94883bdd8fcffff020f92c10f44c884c90f84ed020000", "tuple test")
# Decode comparison immediates, model setb, cmove and je.
for present, major, minor, expected in [(False, 3, 0, False), (True, 1, 99, False),
                                        (True, 2, 23, False), (True, 2, 24, True),
                                        (True, 3, 0, True)]:
    low = minor < seq[23] if major == seq[36] else major < seq[36]
    taken = present and not low
    print(present, major, minor, hex(0x5c86179 if taken else 0x5c85e8c))
    check(taken == expected, "version boundary")
