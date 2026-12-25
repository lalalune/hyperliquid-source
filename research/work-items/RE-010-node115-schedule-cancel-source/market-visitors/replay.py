"""Run from repository root. Static #115 expiry path, only selected ELF VAs."""
import hashlib
import runpy
from pathlib import Path

import capstone

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(data).hexdigest() != digest or capstone.__version__ != "5.0.7":
    raise ValueError("wrong ELF or decoder")
print("RE-010 Linux x86-64 #115", digest, "capstone", capstone.__version__)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
extents = {
    0x22f2000: 0x22f215c, 0x22f2160: 0x22f229e,
    0x23e33b0: 0x23e3674, 0x23e3680: 0x23e3b31,
    0x2d34fc0: 0x2d3551a, 0x2d34a60: 0x2d34fba,
}
rows = {}
for start, end in extents.items():
    if [f["end"] for f in records if f["start"] == start] != [end]:
        raise ValueError(hex(start))
    print("FDE", hex(start), hex(end))
    if start not in (0x22f2000, 0x22f2160):
        continue
    body = image.get(start, end-start)
    decoded = list(decoder.disasm(body, start))
    if sum(i.size for i in decoded) != len(body):
        raise ValueError("short decode")
    for i in decoded:
        rows[i.address] = bytes(i.bytes)
        print(f"{i.address:x} {i.bytes.hex():<22} {i.mnemonic} {i.op_str}".rstrip())

facts = {
    0x22f2042: "cmp r8, 1", 0x22f205a: "jne 0x22f20bd",
    0x22f205c: "movabs rdx, 0x346dc5d63886594b",
    0x22f2069: "mul rdx", 0x22f206c: "shr rdx, 0xb",
    0x22f2070: "imul rdx, rdx, 0x2710", 0x22f207a: "sub rax, rdx",
    0x22f2081: "jae 0x22f214f", 0x22f20b6: "call 0x23e33b0",
    0x22f20c4: "je 0x22f211a", 0x22f20e0: "lea r13, [rdi + 0x120]",
    0x22f20fb: "mov edx, 1", 0x22f2109: "call 0x23e33b0",
    0x22f2118: "jne 0x22f20e0", 0x22f211f: "je 0x22f2140",
    0x22f213b: "call 0x2d34fc0",
    0x22f21a2: "cmp rdx, 1", 0x22f21ba: "jne 0x22f21fe",
    0x22f21bc: "cmp rsi, qword ptr [rcx + 0x10]", 0x22f21c0: "jae 0x22f2291",
    0x22f21f7: "call 0x23e3680", 0x22f2205: "je 0x22f225c",
    0x22f2220: "lea r13, [rdi + 0x120]", 0x22f223d: "mov edx, 1",
    0x22f224b: "call 0x23e3680", 0x22f225a: "jne 0x22f2220",
    0x22f2261: "je 0x22f2282", 0x22f227d: "call 0x2d34a60",
}
# Bound the reciprocal error for every unsigned 64-bit dividend.
m = int.from_bytes(rows[0x22f205c][2:], "little")
scale = 1 << (64 + rows[0x22f206c][-1])
d = int.from_bytes(rows[0x22f2070][-4:], "little")
if not 0 <= (m*d-scale)*((1<<64)-1) < scale:
    raise ValueError("quotient bound")
for x in (9999, 10000, 10001, (1<<64)-1):
    print("perpetual", x, x - ((x*m)//scale)*d, "spot", x)
def matches(va, raw):
    decoded = list(decoder.disasm(raw, va))
    return len(decoded) == 1 and decoded[0].size == len(raw) and (
        decoded[0].mnemonic + " " + decoded[0].op_str).strip() == facts[va]


for va, expected in facts.items():
    raw = rows[va]
    if not matches(va, raw):
        raise ValueError((hex(va), expected))
    changed = raw[:-1] + bytes([raw[-1] ^ 1])
    if matches(va, changed):
        raise ValueError(("mutation accepted", hex(va)))
    print(f"reject {va:x} {changed.hex()} (expected {expected})")
print(len(rows), "instructions", sum(map(len, rows.values())), "bytes",
      len(facts), "checks and rejected mutations")
