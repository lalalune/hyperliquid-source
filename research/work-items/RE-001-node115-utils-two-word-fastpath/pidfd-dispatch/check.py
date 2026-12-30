"""MIT. RE-001 #3929. Link Linux waitid and its six-way dispatch offline."""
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
check(log.getvalue() == (parent/"offline.log").read_text(encoding="utf-8"), "spawn replay")
print(p["pin"], "parent replay passed", p["digest"](p["out"]))
b, rel, w, section, prefix, native, prior, builds, objects, m = (
    p[k] for k in "b rel w section prefix native prior builds objects m".split())
t, drop, panic = 0x5c875f0, 0x5c74b90, 0x1680e80
calls = [(0x5c94a80, 0x5c94ab7, 4), (0x5c902e0, 0x5c9031b, 5)]
p["extents"]({a: w[a] for a in [t, drop, panic, *(a for a, _, _ in calls)]})
for a, site, flags in calls:
    code = native(a)
    check(prior(w[a], len(code)) == code, "caller identity")
    edge = code[site-a-5:site-a+5]
    print(hex(site), edge.hex(), flags)
    check(edge == struct.pack("<BIBi", 186, flags, 232, t-site-5), "wait flags or target")
sym, = [k[6:] for k in p["sections"] if k.startswith(".text."+w[t]["label"].split()[-1]+".llvm.")]
raw, fields = builds(objects, sym)
print("compiler", raw.hex())
check(len(raw) == 436 and len(fields) == 9, "extent")


def entries(key):
    block = p["rela"].split("Relocation section '.rela"+key+"'")[1].split("\n\n")[0]
    print(block)
    return [line.split() for line in block.splitlines()[2:]]


table = ".rodata."+sym
rows = entries(table)
check(section(table) == bytes(24) and len(rows) == 6, "table")
offsets = []
for i, row in enumerate(rows):
    check(int(row[0], 16) == 4*i and row[2] == "R_X86_64_PC32" and
          row[4:6] == [".text."+sym, "+"], "dispatch relocation")
    offsets.append(int(row[6], 16)-4*i)
lo, hi = 0x430400, 0xb9ea40
# Invert the first table relocation across aligned rodata, without reading the LEA.
base, = [a for a in range(lo, hi-23, 4)
         if a+struct.unpack_from("<i", b, a)[0] == t+offsets[0] and
         all(a+struct.unpack_from("<i", b, a+4*i)[0] == t+d for i, d in enumerate(offsets))]
linked = struct.pack("<6i", *(t+d-base for d in offsets))
print(hex(base), linked.hex(), [hex(t+d) for d in offsets])
check(linked == b[base:base+24] and len(set(offsets)) == 5, "table link")
for i in range(6):
    bad = bytearray(linked)
    bad[4*i] ^= 1
    check(bad != b[base:base+24], "table corruption")
desc = prefix+"262"
row, = entries(desc)
check(row[2] == "R_X86_64_64" and row[4:6] == [".rodata.str1.1", "+"]
      and int(row[0], 16) == 0, "file")
data = section(desc)
off = int(row[-1], 16)
n, line, col = struct.unpack("<QII", data[8:])
path = section(row[4])[off:off+n]
loc, = [s for s, v in rel.items() if b[v:v+n] == path and b[s-8192+8:s-8192+24] == data[8:]]
literal = ".rodata."+p["anon"]+"261"
msg = section(literal)
check(b.count(msg, lo, hi) == 1, "panic message")
print(hex(loc), hex(rel[loc]), path.decode(), line, col, data.hex(), msg.hex())
bindings = m["imports"]()
bindings.update({table: ("PC32", base), desc: ("PC32", loc),
                 literal: ("PC32", b.index(msg, lo, hi)),
                 w[drop]["label"].split()[-1]: ("PLT32", drop),
                 w[panic]["label"].split()[-1]: ("GOTPCREL", p["slot"](panic))})
for a in (drop, panic):
    print(hex(a), p["digest"](native(a)))
m["compare"](w[t], native(t), raw, fields, bindings, 9)
print("six table mutations rejected")
