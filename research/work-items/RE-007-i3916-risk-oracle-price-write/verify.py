#!/usr/bin/env python3
"""Re-derive the packet's claims from the pinned #115 binary (read as data only).

1. The SHA-256 of artifacts/node/115/hl-node (tools/x86_115.load_image refuses any other file).
2. The .eh_frame extents of the write loop, its twin, and every live or hooked callee.
3. The GOT slots through which the loop reaches its callees.
4. The f64 constants of the band and clamp, decoded at their rip-relative targets.
5. The two formatter templates and the two panic Locations.
6. emulate.py: round 0x63efe40 on its edge cases, all vectors re-emulated equal to
   vectors.tsv on 0x2d193f0 and on its twin 0x5180e40, and every instruction mutation
   (8 in the loop, 2 in the twin) changes at least one result.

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
    0x2D193F0: 0x2D1A310,  # write loop (caller 0x274f9d0)
    0x5180E40: 0x5181D9F,  # twin (callers 0x5aeb8e0, 0x5aebac0; live in the twin run)
    0x57F47C0: 0x57F48E1,  # twin's ring search copy (live)
    0x57FB910: 0x57FBA31,  # twin's ring search copy (live)
    0x51B50F0: 0x51B5441,  # twin's set drop copy (live)
    0x38BB330: 0x38BB86F,  # mark-override pass (live)
    0x63EFE40: 0x63EFEB1,  # f64 round (live)
    0x24C5280: 0x24C53A1,  # ring search (live)
    0x1D66A60: 0x1D66BB2,  # B-tree key search (live)
    0x2478180: 0x24784D1,  # set drop (live)
    0x38B97A0: 0x38B9F34,  # price computation (hooked)
    0x38BB870: 0x38BBD6C,  # batch pass (hooked)
    0x38BA5D0: 0x38BB164,  # slot +0x40 pass (hooked)
}
GOT = {
    0x64E8080: 0x38BB870, 0x64E8088: 0x38B97A0, 0x64E80A0: 0x38BA5D0, 0x64E80A8: 0x38BB330,
    0x64E1890: 0x63EFE40, 0x64DF6E8: 0x141E3A0,
}
# The loop and its twin both call the same four oracle.rs slots.
TWIN_CALLS = {0x2D193F0: (0x2D194E5, 0x2D198AC, 0x2D1A109, 0x2D1A134),
              0x5180E40: (0x5180F32, None, 0x5181B98, 0x5181BC3)}
# (instruction VA, opcode prefix, constant VA, value)
CONSTANTS = [
    (0x2D19AFA, b"\xf2\x0f\x58", 0x458DC8, -1.0),               # new / previous + (-1)
    (0x2D19B0E, b"\xf2\x0f\x10", 0x458D10, 0.010000000000001),  # no-clamp limit
    (0x2D19B4C, b"\xf2\x0f\x10", 0x458E60, -0.01),              # lower clamp
    (0x2D19B58, b"\xf2\x0f\x10", 0x458E48, 0.01),               # upper clamp
    (0x2D19B74, b"\xf2\x0f\x58", 0x4592B0, 1.0),                # (delta + 1) * previous
]
TEMPLATES = {
    0x436AA4: b"Price moved too far asset=",
    0x438D3A: b"Price moved too far, new price is clamped asset=",
}
LOCATIONS = {0x64768A8: ("l1/src/perp_meta.rs", 163, 38), 0x6478258: ("l1/src/perp_meta.rs", 287, 28)}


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
    for fn, sites in TWIN_CALLS.items():
        for site, slot in zip(sites, (0x64E8080, 0x64E8088, 0x64E80A0, 0x64E80A8)):
            if site is None:
                continue
            raw = image.blob[image.offset(site):image.offset(site) + 6]
            target = site + 6 + struct.unpack("<i", raw[2:6])[0]
            ok = raw[:2] == b"\xff\x15" and target == slot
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
    for va, text in TEMPLATES.items():
        ok = bytes(image.blob[image.offset(va):image.offset(va) + len(text)]) == text
        print("template %#x %r %s" % (va, text.decode(), "ok" if ok else "MISMATCH"))
        if not ok:
            failures.append("template %#x" % va)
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
