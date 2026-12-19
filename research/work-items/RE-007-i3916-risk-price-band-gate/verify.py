#!/usr/bin/env python3
"""Re-derive the packet's claims from the pinned #115 binary (read as data only).

1. The SHA-256 of artifacts/node/115/hl-node (tools/x86_115.load_image refuses any other file).
2. The .eh_frame extents of the gate and every live callee.
3. The f64 constants the gate and 0x38bb170 load, decoded at their rip-relative targets.
4. The GOT slots through which the gate reaches 0x38bb170 and 0x3c43150.
5. emulate.py: all vectors re-emulated equal to vectors.tsv, and every mutation control changes
   at least one result.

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
    0x4488E00: 0x44895EE,  # gate
    0x38BB170: 0x38BB325,  # timed price lookup
    0x4551D60: 0x4551E81,  # ring-buffer binary search over (u64, f64) rows
    0x3C43150: 0x3C432F4,  # margin-table resolver
    0x15ED960: 0x15EDB81,
    0x162A9A0: 0x162AB02,
    0x16290D0: 0x16292FC,
}
# (instruction VA, constant VA, value): movsd loads decoded from rip + disp32.
CONSTANTS = [
    (0x4488ECE, 0x459490, 0.5),     # default primary width (B-tree form)
    (0x4489227, 0x459490, 0.5),     # default primary width (ring-buffer form)
    (0x44891BE, 0x4592D8, 0.2),     # width when the first tier's leverage byte is below 6
    (0x448927A, 0x4592B0, 1.0),     # numerator of 1 / leverage
    (0x4489348, 0x458DC8, -1.0),    # price / reference + (-1)
    (0x4489388, 0x458EB0, 2.0),     # default secondary width (B-tree form)
    (0x44894C7, 0x458EB0, 2.0),     # default secondary width (ring-buffer form)
    (0x38BB1B9, 0x459718, 60.0),    # timed-price TTL, Main
    (0x38BB1C3, 0x4592F8, 1800.0),  # timed-price TTL, other DEX
]
GOT = {0x64E78B0: 0x38BB170, 0x64E6DC0: 0x3C43150}


def main():
    image = load_image()
    failures = []
    for start, end in EXTENTS.items():
        got = image.exact_fde(start)
        ok = got == (start, end)
        print("fde %#x..%#x %d B %s" % (start, end, end - start, "ok" if ok else "got %r" % (got,)))
        if not ok:
            failures.append("fde %#x" % start)
    for va, const, value in CONSTANTS:
        off = image.offset(va)
        insn = image.blob[off:off + 8]
        disp = struct.unpack("<i", insn[4:8])[0]
        target = va + 8 + disp
        raw = image.blob[image.offset(target):image.offset(target) + 8]
        got = struct.unpack("<d", raw)[0]
        # movsd xmmN, [rip + disp32]: f2 0f 10, ModRM mod=00 r/m=101.
        ok = insn[:3] == b"\xf2\x0f\x10" and insn[3] & 0xC7 == 0x05 and target == const and got == value
        print("const %#x -> %#x = %r %s" % (va, target, got, "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("const %#x" % va)
    relative = image.relative()
    for slot, target in GOT.items():
        ok = relative.get(slot) == target
        print("got %#x -> %#x %s" % (slot, relative.get(slot, 0), "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("got %#x" % slot)
    status = emulate.main(["--self-test"])
    if status:
        failures.append("emulate.py")
    print("FAIL: %s" % ", ".join(failures) if failures else "verify: ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
