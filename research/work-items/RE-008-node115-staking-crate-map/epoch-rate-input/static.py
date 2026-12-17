"""Select ELF instructions supporting the exact-key input to 0x3c38360."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("run without -O")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux x86-64 #115", digest, "Capstone", capstone.__version__)
sections, index = unwind_index(data)
starts = {(row["start"], row["fde"]) for row in index}
extents = {r["start"]: r for r in eh_frame_records(data, sections)[1]}


def read(va, size):
    s = next(s for s in sections if s["address"] <= va
             and va + size <= s["address"] + s["size"])
    offset = s["offset"] + va - s["address"]
    return data[offset:offset + size]


decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
instructions = {}
for lo, hi in [(0x22ed900, 0x22ee14d), (0x45547e0, 0x4554901),
               (0x3c3f780, 0x3c403f7), (0x422c320, 0x422c95f),
               (0x3c38360, 0x3c3854e), (0x3be6f50, 0x3be71fc),
               (0x434f110, 0x434f28c)]:
    fde = extents[lo]
    assert fde["end"] == hi and (lo, fde["fde"]) in starts
    raw = read(lo, hi - lo)
    print("FDE", hex(lo), hex(hi), sha256(raw).hexdigest())
    decoded = list(decoder.disasm(raw, lo))
    assert sum(i.size for i in decoded) == len(raw)
    instructions.update({i.address: i for i in decoded})

for va, target in [(0x22ed935, 0x22ed9d6), (0x22ed9bb, 0x22eda26),
                   (0x22ed9c6, 0x22edfe8), (0x22ed9ea, 0x45547e0),
                   (0x22ed9f4, 0x22eda32), (0x22ed9fd, 0x22eda32),
                   (0x3c3f938, 0x422c320), (0x422c342, 0x422c3fa),
                   (0x422c371, 0x3c38360), (0x3c3837d, 0x3be6f50),
                   (0x3c38385, 0x3c383ca), (0x3c38394, 0x3c38544),
                   (0x3c38460, 0x434f110)]:
    insn = instructions[va]
    assert insn.operands[0].imm == target
    print("edge", hex(va), insn.mnemonic, hex(target))

call = instructions[0x22eda47]
slot = call.address + call.size + call.disp
assert call.mnemonic == "call" and slot == 0x64e4f40
rela = next(s for s in sections if s["name"] == ".rela.dyn")
records = struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
assert [(info, value) for off, info, value in records if off == slot] == [(8, 0x3c3f780)]
print(hex(call.address), "R_X86_64_RELATIVE", hex(slot), "0x3c3f780")

windows = [(0x22ed918, 0x22eda4d), (0x22edfe8, 0x22edfed),
           (0x45547e0, 0x4554901), (0x3c3f796, 0x3c3f7cc),
           (0x3c3f87d, 0x3c3f93d), (0x422c33e, 0x422c380),
           (0x3c38369, 0x3c3839e), (0x3c383ca, 0x3c383d4),
           (0x3c38460, 0x3c3854e),
           (0x3be6f57, 0x3be6f91), (0x434f182, 0x434f192),
           (0x434f1c9, 0x434f1da), (0x434f25a, 0x434f28c)]
for va, i in instructions.items():
    if any(start <= va < end for start, end in windows):
        print(f"{va:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
