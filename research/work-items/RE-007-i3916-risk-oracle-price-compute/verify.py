#!/usr/bin/env python3
"""Re-derive the packet's claims from the pinned #115 binary (read as data only).

1. The SHA-256 of artifacts/node/115/hl-node (tools/x86_115.load_image refuses any other file).
2. The .eh_frame extents of 0x38b97a0 and of every live or hooked callee.
3. The GOT slots through which 0x38b97a0 and its callers reach their targets, and the two
   caller sites (0x2d198ac in 0x2d193f0, 0x5181364 in the twin 0x5180e40).
4. The f64 constants of the premium and scaling path, decoded at their rip-relative targets.
5. The two panic Locations.
6. emulate.py: all vectors re-emulated equal to vectors.tsv, and every instruction mutation
   (13 edits of 0x38b97a0) changes at least one result.

    python3 verify.py
"""
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import emulate  # noqa: E402
from x86_115 import load_image  # noqa: E402

EXTENTS = {
    0x38B97A0: 0x38B9F34,  # price computation (live)
    0x3CC68E0: 0x3CC698C,  # configuration map lookup (live)
    0x3CC6240: 0x3CC62E9,  # extra-word map lookup (live)
    0x455BFA0: 0x455C287,  # ring search, configuration map (live)
    0x4558710: 0x4558A09,  # ring search, extra-word map (live)
    0x35BDE50: 0x35BDFA2,  # B-tree search, configuration map (live)
    0x35BF030: 0x35BF182,  # B-tree search, extra-word map (live)
    0x455CC40: 0x455CD5B,  # ring search, premium map (live)
    0x45547E0: 0x4554901,  # ring search, kind-2 set (live)
    0x63EFE40: 0x63EFEB1,  # f64 round (live)
    0x3DBB010: 0x3DBB161,  # slice to Vec (live)
    0x452AEC0: 0x452B014,  # unsigned median (live)
    0x3D6F370: 0x3D6F511,  # discarded collector (live)
    0x38D26A0: 0x38D2788,  # book price (hooked)
    0x3671530: 0x3671719,  # result-discarded call (hooked)
}
GOT = {
    0x64E8088: 0x38B97A0, 0x64E4E78: 0x38D26A0, 0x64E8CD0: 0x3671530, 0x64E1890: 0x63EFE40,
    0x64DF480: 0x6355830, 0x64DF590: 0x63577F0, 0x64DF4A0: 0x635DE30, 0x64E9510: 0x43BBCD0,
    0x64DF830: 0x1680C10, 0x64DF620: 0x1680CBF,
}
CALLERS = {0x2D198AC: 0x2D193F0, 0x5181364: 0x5180E40}
# (instruction VA, opcode prefix, constant VA, value)
CONSTANTS = [
    (0x38B9AA6, b"\xf2\x0f\x10", 0x459BA0, 1e-15),               # |den| >= 1e-15
    (0x38B9AFA, b"\xf2\x0f\x10", 0x458DC8, -1.0),                # clamp lower
    (0x38B9B06, b"\xf2\x0f\x10", 0x4592B0, 1.0),                 # clamp upper, 1 + r
    (0x38B9B37, b"\xf2\x0f\x10", 0x459BA0, 1e-15),               # |1 + r| >= 1e-15
    (0x38B9B88, b"\xf2\x0f\x10", 0x459490, 0.5),                 # |q| < 0.5
    (0x38B9BBB, b"\xf2\x0f\x58", 0x4592B0, 1.0),                 # q + 1
    (0x38B9BEC, b"\x66\x0f\x2e", 0x459090, 18446744073709551616.0),  # cap at 2^64
    (0x38B9C2F, b"\x66\x0f\x2e", 0x458D58, 18446744073709549568.0),  # above: u64::MAX
]
LOCATIONS = {0x64768A8: ("l1/src/perp_meta.rs", 163, 38), 0x647DC08: ("l1/src/books.rs", 14, 16)}


def main():
    image = load_image()
    failures = []
    for start, end in EXTENTS.items():
        got = image.exact_fde(start)
        ok = got == (start, end)
        print("fde %#x..%#x %d B %s" % (start, end, end - start, "ok" if ok else "got %r" % (got,)))
        if not ok:
            failures.append("fde %#x" % start)
    relative = image.relative()
    for slot, target in GOT.items():
        ok = relative.get(slot) == target
        print("got %#x -> %#x %s" % (slot, relative.get(slot, 0), "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("got %#x" % slot)
    for site, fn in CALLERS.items():
        raw = image.blob[image.offset(site):image.offset(site) + 6]
        target = site + 6 + struct.unpack("<i", raw[2:6])[0]
        start = image.exact_fde(fn)
        ok = raw[:2] == b"\xff\x15" and target == 0x64E8088 and start and start[0] <= site < start[1]
        print("call %#x in %#x -> [%#x] %s" % (site, fn, target, "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("call %#x" % site)
    for va, prefix, const, value in CONSTANTS:
        insn = image.blob[image.offset(va):image.offset(va) + 8]
        target = va + 8 + struct.unpack("<i", insn[4:8])[0]
        got = struct.unpack("<d", image.blob[image.offset(target):image.offset(target) + 8])[0]
        ok = insn[:3] == prefix and insn[3] & 0xC7 == 0x05 and target == const and got == value
        print("const %#x -> %#x = %r %s" % (va, target, got, "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("const %#x" % va)
    for slot, want in LOCATIONS.items():
        got = image.location(slot, relative)
        ok = got == want
        print("location %#x %s:%d:%d %s" % ((slot,) + got + ("ok" if ok else "MISMATCH",)))
        if not ok:
            failures.append("location %#x" % slot)
    if emulate.main(["--self-test"]):
        failures.append("emulate.py")
    print("FAIL: %s" % ", ".join(failures) if failures else "verify: ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
