"""Static fee-trial decimal branch evidence. Run at repository root."""
import hashlib
import runpy
from pathlib import Path

import capstone

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(data).hexdigest() != pin:
    raise ValueError("node #115 digest")
print("RE-004 #3913 node115", pin, "Capstone", capstone.__version__)
elf = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = elf["Image"](data)
_, frames = elf["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
slot = 0x64e95c0
if image.relocs()[slot][:2] != (8, 0x5c44210):
    raise ValueError("parser relocation")
print("RELATIVE", hex(slot), "-> 0x5c44210")
roots = [
    0x43099f0, 0x5c44210, 0x5c43b40, 0x5c42380, 0x5c423d0,
    0x5c42950, 0x5c42c40, 0x5c424f0, 0x5c424a0, 0x5c42870, 0x5c42540,
    0x5c43ae0, 0x5c439d0, 0x5c43870, 0x5c43910,
    0x5c43c40, 0x5c43b00, 0x5c437f0, 0x5c43650,
]
raw = {}
for start in roots:
    end, = [f["end"] for f in frames if f["start"] == start]
    body = image.get(start, end - start)
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    rows = list(decoder.disasm(body, start))
    if sum(r.size for r in rows) != len(body):
        raise ValueError("partial decode")
    for row in rows:
        raw[row.address] = row.bytes
        if start != roots[0] or row.address == 0x4309a0f:
            print(f"{row.address:x} {row.bytes.hex()} {row.mnemonic} {row.op_str}".rstrip())

checks = {
    0x4309a0f: "call qword ptr [rip + 0x21dfbab]",
    0x5c44214: "cmp rdx, 0x12", 0x5c44287: "cmp al, 0x2e",
    0x5c44293: "call 0x5c42380", 0x5c43bbd: "call 0x5c423d0",
    0x5c43bd2: "call 0x5c42380", 0x5c423a4: "call 0x5c42870",
    0x5c423f3: "jmp 0x5c42540", 0x5c42391: "jae 0x5c423bb",
    0x5c423e3: "jae 0x5c423f8", 0x5c43ae0: "cmp r8b, 0x5f",
    0x5c439d0: "cmp r8b, 0x5f", 0x5c43c40: "cmp r9b, 0x5f",
    0x5c43b00: "cmp r9b, 0x5f", 0x5c4388c: "jmp 0x5c42950",
    0x5c4392c: "jmp 0x5c42c40", 0x5c43810: "jmp 0x5c42870",
    0x5c43670: "jmp 0x5c42540", 0x5c425b7: "setne cl",
}
for va, expected in checks.items():
    def matches(code):
        return any(r.size == len(code) and f"{r.mnemonic} {r.op_str}" == expected
                   for r in decoder.disasm(code, va))
    if not matches(raw[va]):
        raise ValueError(hex(va))
    changed = bytearray(raw[va])
    changed[-1] ^= 1
    if matches(changed):
        raise ValueError("mutation survived")
    print("rejected", hex(va), changed.hex(), "expected", expected)
