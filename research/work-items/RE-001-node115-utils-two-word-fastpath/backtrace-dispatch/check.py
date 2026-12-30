"""MIT. RE-001 #3929. Capture, creation and libunwind callback linkage."""
import contextlib
import io
import json
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
prev = here.parent/"pidfd-dispatch"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    pid = runpy.run_path(str(prev/"check.py"))
p = pid["p"]
check, digest, b, w, builds, objects, native, prior, rel, slot, prefix = (
    p[k] for k in "check digest b w builds objects native prior rel slot prefix".split())
check(log.getvalue() == (prev/"offline.log").read_text(encoding="utf-8"), "waitid replay")
print(p["pin"], digest(log.getvalue().encode()))
create, capture, callback = 0x5c8ae00, 0x5c8afb0, 0x5c80f90
peers = [create, capture, callback, 0x5c81950, 0x5c74b90, 0x5c9a340]
key = prefix+"263"
check(p["order"][p["order"].index(pid["desc"])+1] == key, "section adjacency")
vt = pid["loc"]+24
data = p["section"](key)
rows = pid["entries"](key)
check(len(data) == 40 and data[24:] == bytes(16) and len(rows) == 2, "vtable")
check(data[:24] == b[vt-8192:vt-8192+24] and vt not in rel, "header")
shim = rel[vt+24]
check(rel[vt+32] == callback and shim not in w, "callback pair")
print(hex(vt), data.hex(), hex(shim), hex(callback))
for i, row in enumerate(rows):
    check(int(row[0], 16) == 24+8*i and row[2] == "R_X86_64_64" and
          row[5:] == ["+", "0"] and row[4].startswith(".text."), "method")
name = lambda a: w[a]["label"].split()[-1]
check(rows[1][4] == ".text."+name(callback), "closure")
raw, fields = builds(objects, rows[0][4][6:])
check(len(raw) == 13 and fields == [(5, "R_X86_64_PLT32", rows[1][4], -4)], "shim")
p["extents"]({**{a: w[a] for a in peers}, shim: {"end": shim+len(raw)}})
for a in peers:
    print(hex(a), digest(native(a)), name(a))
check(prior(w[callback], len(native(callback))) == native(callback), "closure identity")
linked = raw[:5]+struct.pack("<i", callback-shim-9)+raw[9:]
print(hex(shim), raw.hex(), linked.hex(), digest(linked))
check(linked == b[shim-4096:shim-4096+13], "shim bytes")
methods = struct.pack("<QQ", rel[vt+24], rel[vt+32])
check(struct.pack("<QQ", callback, shim) != methods, "swapped methods")
bad = raw[:5]+struct.pack("<i", callback-shim-8)+raw[9:]
check(bad != b[shim-4096:shim-4096+13], "shifted shim call")
print("rejected swapped methods and shifted shim call")
report = (here.parents[1]/"RE-002-node115-tracing-subscriber-link/linked-comparison.json").read_bytes()
check(digest(report) == "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5", "panic")
panic = json.loads(report)["panic"]
slow = "_RNvNtNtCsjrHSEGnQ3l9_3std9panicking11panic_count17is_zero_slow_path"
check(slot(panic["tls"]) == panic["tls_got"], "panic helper")
bindings = {**p["data"], key: vt, slow: panic["tls_got"],
            name(capture): slot(capture), ".text."+name(create): create,
            name(0x5c81950): 0x5c81950, name(0x5c74b90): 0x5c74b90,
            name(0x5c9a340): slot(0x5c9a340)}
for t, count in [(create, 10), (capture, 7)]:
    raw, fields = builds(objects, name(t))
    old = prior(w[t], len(raw))
    target = native(t)
    check(len(raw) == len(target), "extent")
    print("compiler", raw.hex())
    ref = w[t]["relocations"]
    residual = json.loads(Path(ref["path"]).read_text(encoding="utf-8"))
    for k in ref["pointer"]:
        residual = residual[k]
    pending = {f["offset"]: f for f in residual}
    check(len(pending) == count, "baseline")
    out = bytearray(raw)
    for i, kind, symbol, add in fields:
        check(raw[i:i+4] == bytes(4), "RELA")
        if i in pending:
            f = pending.pop(i)
            check(f["width"] == 4 and f["addend"] == add and
                  kind == "R_X86_64_"+{2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[f["kind"]], "field")
            dest = bindings[symbol]
            struct.pack_into("<i", out, i, dest+add-t-i)
            origin = hex(dest)
        else:
            out[i:i+4] = old[i:i+4]
            origin = "prior"
        print(hex(t+i), kind, symbol, add, origin, out[i:i+4].hex())
    for label, body in [("raw", raw), ("prior", old), ("linked", out)]:
        print(hex(t), label, sum(a == z for a, z in zip(body, target)), digest(body))
    check(not pending and out == target, "exact")
    print(w[t]["id"], out.hex())
    for i, *_ in fields:
        bad = out.copy()
        bad[i] ^= 1
        check(bad != target, "operand")
    check(out[:-1] != target and bytes([out[0]^1])+out[1:] != target, "extent and opcode")
    print("rejected", len(fields), "field flips, truncation and opcode flip")
