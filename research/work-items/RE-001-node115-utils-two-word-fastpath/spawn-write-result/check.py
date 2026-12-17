"""MIT. RE-001 #3929. Identify a previously uncovered spawn cleanup."""
import runpy
import struct
from pathlib import Path

base = runpy.run_path(str(Path(__file__).resolve().parents[1]/"spawn-signal-exec/check.py"))
check, digest, inputs, builds, prior, target, spawn, extents = (
    base[k] for k in "check digest inputs builds prior target spawn extents".split())
drop, error, write = 0x5c731e0, 0x5c74b90, 0x5c874d0
symbol = "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtB4_6result6ResultjNtNtNtCsjrHSEGnQ3l9_3std2io5error5ErrorEEB19_"
w, native, objects = inputs([spawn, error, write])
extents({drop: {"end": drop+15}})
for a in (error, write):
    check(prior(w[a], len(native[a])) == native[a], "exact registered peer")
    print(hex(a), w[a]["label"], digest(native[a]))
raw, fields = builds(objects, symbol)
check(fields == [(10, "R_X86_64_PLT32", w[error]["label"].split()[-1], -4)]
      and raw[10:14] == bytes(4) and len(raw) == 15, "tail relocation")
parent, refs = builds(objects, w[spawn]["label"].split()[-1])
off, = [i for i, k, s, v in refs if s == ".text."+symbol and k == "R_X86_64_PLT32" and v == -4]
check(parent[off-1] == 232, "probe call")
print("probe call operand", hex(off))
for a, dest in [(0x5c86bc2, write), (0x5c86be1, drop)]:
    i = a-spawn
    call = native[spawn][i:i+5]
    check(call[0] == 232 and a+5+struct.unpack("<i", call[1:])[0] == dest, "target call")
    print(hex(a), call.hex(), hex(dest))
b = target.read_bytes()
actual = b[drop-4096:drop-4096+15]


def place(dest):
    return raw[:10]+struct.pack("<i", dest-4-(drop+10))+raw[14:]


linked = place(error)
print("raw", raw.hex(), "equal", sum(x == y for x, y in zip(raw, actual)))
print("linked", linked.hex(), digest(linked), "target", actual.hex())
check(linked == actual, "whole FDE")
check(place(error+1) != actual and linked[:-1] != actual and
      linked[:3]+bytes([linked[3]^1])+linked[4:] != actual, "controls")
print("rejected shifted error drop, truncation and inverted branch")
bridge = native[spawn][0x5c86bc7-spawn:0x5c86be1-spawn]
print("result stores, test, branch and address", bridge.hex())
check(bridge.hex() == "488985d0fcffff488995d8fcffff4885c07541488dbdd0fcffff", "result flow")
