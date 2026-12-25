"""Verify the discount path and incoming call against the pinned ELF."""
import runpy
from pathlib import Path

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "wide-integer-rates/replay.py"))
check, image = api["require"], api["image"]
bodies = api["capture"]([0x2385530, 0x3c18390], {
    0x3c18710: "ucomisd xmm0, qword ptr [rsp + 8]",
    0x3c18716: "ja 0x3c18754",
    0x3c18742: "ucomisd xmm0, qword ptr [rsp + 8]",
    0x3c18748: "jbe 0x3c18730",
    0x3c18764: "cmpltpd xmm2, xmm6",
    0x3c18771: "subsd xmm3, xmm1",
    0x3c18781: "mulpd xmm6, xmm3",
    0x3c1879c: "cmpltpd xmm5, xmm1",
    0x3c187a1: "mulpd xmm3, xmm1",
    0x3c187bb: "subpd xmm1, xmm6",
    0x3c187c3: "subpd xmm2, xmm5",
    0x3c187c7: "maxpd xmm1, xmm0",
    0x3c187cb: "maxpd xmm2, xmm0",
    0x3c187cf: "cmpneqpd xmm2, xmm0",
    0x3c187d4: "cmpneqpd xmm1, xmm0",
    0x3c187d9: "shufps xmm1, xmm2, 0x88",
    0x3c187dd: "movmskps eax, xmm1",
    0x3c187eb: "je 0x3c18a5c",
    0x3c187fd: "minpd xmm0, xmm6",
    0x3c18801: "cmpunordpd xmm6, xmm6",
    0x3c18823: "minpd xmm0, xmm5",
    0x3c18827: "cmpunordpd xmm5, xmm5",
    0x3c18a4b: "mov cx, 0x1a2",
    0x3c18a5c: "mov cx, 0x14b",
}, {0x2385647: 0x3c18390})
load, = api["decode"](image, 0x3c18769, 8)[1]
dest = load.address + load.size + int.from_bytes(load.bytes[-4:], "little", signed=True)
api["show"](load)
one = image.get(dest, 8)
print(hex(dest), one.hex())
check(dest == 0x4592b0 and one == bytes.fromhex("000000000000f03f"), "factor")
check(image.get(dest + 1, 8) != one, "shifted factor")
