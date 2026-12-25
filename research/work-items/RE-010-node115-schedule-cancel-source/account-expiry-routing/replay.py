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
    0x2bdf8f0: 0x2beafa1, 0x2bf9910: 0x2bf9e1a, 0x2dceaf0: 0x2dcf026,
    0x22f2000: 0x22f215c, 0x22f2160: 0x22f229e,
    0x2419810: 0x241a3c0, 0x241a3c0: 0x241b097,
}
for start, end in extents.items():
    if [f["end"] for f in records if f["start"] == start] != [end]:
        raise ValueError(hex(start))
    print("FDE", hex(start), hex(end))

rows = {}
for start, spans in [
    (0x2bdf8f0, [(0x2be22c0, 0x2be24b3)]),
    (0x2bf9910, [(0x2bf9910, 0x2bf998e), (0x2bf9afc, 0x2bf9d4f),
                 (0x2bf9d7b, 0x2bf9d7d)]),
]:
    decoded = list(decoder.disasm(image.get(start, extents[start] - start), start))
    for lo, hi in spans:
        part = [i for i in decoded if lo <= i.address < hi]
        if part[0].address != lo or sum(i.size for i in part) != hi - lo:
            raise ValueError("incomplete decode")
        for i in part:
            rows[i.address] = bytes(i.bytes)
            print(f"{i.address:x} {i.bytes.hex():<22} {i.mnemonic} {i.op_str}".rstrip())

# Independent checks on the immediate values, conditions, strides and call edges.
facts = {
    0x2be2379: "inc rax", 0x2be2383: "cmove rax, rcx",
    0x2be238b: "mov dword ptr [r13 + 8], 0",
    0x2be2398: "jmp 0x2be22c2", 0x2be23c5: "je 0x2be241f",
    0x2be23fb: "mov edx, 2", 0x2be2408: "mov r8d, 0xf",
    0x2be240e: "xor r9d, r9d", 0x2be2411: "call 0x2bf9910",
    0x2be2416: "add r12, 0x14", 0x2be241d: "jne 0x2be23e0",
    0x2be249d: "mov eax, dword ptr [rbx + 0x6c]",
    0x2be24a0: "cmp eax, dword ptr [rbx + 0x60]",
    0x2be24a3: "jge 0x2be28e6", 0x2be24ae: "call 0x2dceaf0",
    0x2bf9937: "cmp rdx, 2", 0x2bf993b: "jne 0x2bf9a7a",
    0x2bf994b: "je 0x2bf9c76", 0x2bf9b40: "add rdx, 0x1440",
    0x2bf9b66: "add rcx, 0x50", 0x2bf9b7a: "add rcx, 0x510",
    0x2bf9b95: "cmp rbp, qword ptr [rbx + 0x3ad0]",
    0x2bf9b9c: "jae 0x2bf9d21", 0x2bf9c30: "call 0x22f2000",
    0x2bf9c52: "call 0x2419810", 0x2bf9c57: "add r15, 8",
    0x2bf9c60: "jne 0x2bf9b90", 0x2bf9ce9: "call 0x22f2160",
    0x2bf9d0a: "call 0x241a3c0", 0x2bf9d4d: "jmp 0x2bf9d7b",
    0x2bf9d7b: "ud2",
}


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
