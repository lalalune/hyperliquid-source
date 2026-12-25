"""Bind the 40-byte deque and unwind guard in the same tier build."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tier-vector-reuse"))
import chain as h

c = h.c
for row in h.parents:
    if row.startswith("0x") and 0x3cc5c0e <= int(row.split()[0], 16) <= 0x3cc5c7f:
        print("caller", row)
c.direct[0x451fd30] = "shrink_to..Guard"
calls = h.compare(0x4565590, h.follow(0x3cc5c6c, 0x4565590, 157))
name = calls[0x451fd30]
assert c.witness(0x45656ed, "call") == 0x451fd30
va, end = 0x451fd30, 0x451fdbb
assert (va, end) in c.bounds
print("FDE", hex(va), hex(end))
pair = []
for index in h.builds:
    obj, = index["unlikely." + name]
    print("unit", c.elf.sha(obj.read_bytes()), name)
    pair.append(c.extract(obj, name, None))
assert pair[0] == pair[1]
body, refs = pair[0]
assert len(body) == end - va
target = c.im.get(va, len(body))
print("object", c.elf.sha(body), body.hex())
print("target", c.elf.sha(target), target.hex())
placed = bytearray(body)
sites = {0x451fd8c: ("call", 0x64df568), 0x451fdb5: ("jmp", 0x64df508)}
fields = {}
pc = va
for ins in c.md.disasm(target, va):
    assert pc == ins.address
    pc += ins.size
    print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or "-")
    if "rip" in ins.op_str:
        op, slot = sites.pop(ins.address)
        assert ins.mnemonic == op and ins.disp_size == 4 and pc + ins.disp == slot
        fields[ins.address - va + ins.disp_offset] = slot
assert pc == end and not sites and len(refs) == 2
for off, kind, add, label, _, _ in refs:
    slot = fields.pop(off)
    assert (kind, add, label) == (9, -4, c.slots[slot][1])
    assert body[off:off+4] == bytes(4)
    print("RELA", off, kind, add, label, hex(slot))
    struct.pack_into("<i", placed, off, slot + add - va - off)
    other = 0x64df508 if slot == 0x64df568 else 0x64df568
    assert target[off:off+4] != struct.pack("<i", other + add - va - off)
assert not fields and placed == target
print("placed", c.elf.sha(placed), placed.hex())
for j in range(len(body)):
    bad = placed.copy()
    bad[j] ^= 1
    assert bad != target
print("raw", sum(a == b for a, b in zip(body, target)), "placed", len(body),
      "byte flips", len(body), "swapped slots", len(refs))
