"""Check both complete trial write sequences and the two preceding calls."""
import runpy
from pathlib import Path

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "wide-integer-rates/replay.py"))
check = api["require"]
checks = {
    0x3c18816: "movapd xmmword ptr [rsp + 0x120], xmm6",
    0x3c1883c: "movapd xmmword ptr [rsp + 0x110], xmm5",
    0x3c188ab: "call 0x4717c50",
    0x3c189db: "call 0x4717c50",
    0x3c1891b: "add r12, 0x40",
    0x3c18a4b: "mov cx, 0x1a2",
}
writes = [0x3c188b0, 0x3c189e0]
# (stack offset, destination offset, byte width)
layout = [(0x120,8,16), (0x110,24,16), (8,40,8), (64,48,8), (48,56,16),
          (32,72,8), (96,80,16), (80,96,16), (20,112,4), (24,120,8)]
raw = []
for start in writes:
    data, rows = api["decode"](api["image"], start, 107)
    raw.append(data)
    check(len(rows) == 21, "write count")
    checks[start] = "mov qword ptr [rax], 1"
    for (src, dst, width), load, store in zip(layout, rows[1::2], rows[2::2], strict=True):
        read = {16:"movaps xmm0, xmmword", 8:"movsd xmm0, qword", 4:"mov ecx, dword"}[width]
        if src in (32,64):
            read = "movaps xmm0, xmmword"
        write = {16:"movups xmmword", 8:"movsd qword", 4:"mov dword"}[width]
        reg = "ecx" if width == 4 else "xmm0"
        checks[load.address] = f"{read} ptr [rsp + {src if src < 10 else hex(src)}]"
        checks[store.address] = f"{write} ptr [rax + {dst if dst < 10 else hex(dst)}], {reg}"
api["capture"]([0x3c18390], checks, {})
check(raw[0] == raw[1], "write difference")
print("identical store spans", len(raw[0]), "bytes each, checks", len(checks))
