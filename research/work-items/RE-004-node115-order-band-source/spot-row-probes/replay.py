"""From repository root. Decode only authenticated #115 ELF bytes."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "research/work-items/RE-001-node115-registry-row-labels")
import verify as elf

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(raw).hexdigest() != pin or not __debug__:
    raise ValueError("target or Python mode")
im = elf.Image(raw)
rels = im.relocs()
bounds = {(f["start"], f["end"]) for f in elf.eh_frame_records(raw, im.sections)[1]}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
windows = [
    (0x3c0f840, 0x3c0fb01, "882c6c91d30c74e80dd266804349c9a55f297c5c57c973ce3c46f20fd9c44064"),
    (0x3ed2180, 0x3ed2274, "c4d4c76f269e308e1734203d35e0cfc20e8df8541b19673cdc9f2c28f6fb7cef"),
    (0x3ed2280, 0x3ed2374, "7c5757d4f2991d2a386d7a8b7f89c8b2fa1d04292f03f9d1f07876d65c327330"),
]
print(pin, capstone.__version__)
for start, end, digest in windows:
    assert (start, end) in bounds
    data = im.get(start, end-start)
    assert elf.sha(data) == digest
    print("FDE", hex(start), hex(end), digest)
    rows = list(cs.disasm(data, start))
    assert sum(i.size for i in rows) == len(data)
    if start == windows[0][0]:
        assert [(i.address, i.operands[0].imm) for i in rows
                if i.mnemonic == "call" and i.operands[0].type == capstone.x86.X86_OP_IMM] == [
            (0x3c0f92e, 0x47172c0), (0x3c0f93e, 0x3ed2180),
            (0x3c0fa7b, 0x47172c0), (0x3c0fa8b, 0x3ed2280)]
        continue  # already exported by the parent records.json
    for i in rows:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
    refs = [i.address + i.size + i.disp for i in rows
            if any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                   for o in i.operands)]
    assert refs == [0x647a958, 0x64df520, 0x647a970, 0x64df520,
                    0x647a850, 0x64df620, 0x647a940, 0x64df520]
    cmp = next(i for i in rows if i.mnemonic == "cmp" and i.op_str.startswith("r10,"))
    assert cmp.disp == (8 if start == 0x3ed2180 else 152)
    changed = bytearray(data)
    changed[cmp.address-start+cmp.disp_offset] ^= 8
    assert elf.sha(changed) != digest
    altered = next(cs.disasm(bytes(changed[cmp.address-start:]), cmp.address))
    assert altered.disp != cmp.disp
    print("rejected changed key offset", altered.op_str)
for slot, dest in [(0x64e6a90, 0x3c0f840), (0x64df520, 0x1681da0), (0x64df620, 0x1680cbf)]:
    assert rels[slot][:2] == (8, dest)
    print(hex(slot), "RELATIVE", hex(dest))
for addr, line, col in [(0x647a958,89,9), (0x647a970,1886,29), (0x647a850,59,35), (0x647a940,88,9)]:
    kind, ptr, _ = rels[addr]
    record = im.get(addr+8, 16)
    size, ln, column = struct.unpack("<QII", record)
    assert (kind, ln, column) == (8, line, col)
    path = im.get(ptr, size).split(b"z_vendor/")[-1].decode()
    assert path == ("indexmap/src/map/core.rs" if line == 59 else "hashbrown-0.15.2/src/raw/mod.rs")
    print(hex(addr), hex(ptr), record.hex(), path, ln, column)
print(json.dumps(dict(fdes=3, finder_bytes=488, finder_rip_refs=16, changed_offsets_rejected=2)))
