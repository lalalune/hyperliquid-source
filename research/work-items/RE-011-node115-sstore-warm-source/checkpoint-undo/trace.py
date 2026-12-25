"""Static VA replay of the two storage journal variants, repository root."""
import hashlib
import runpy
import struct
import sys
from pathlib import Path

import capstone

if not __debug__:
    sys.exit("assertions required")
elf = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #3918", digest, sys.version.split()[0], capstone.__version__)
image = elf["Image"](data)
_, records = elf["eh_frame_records"](data, image.sections)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rows = {}
for start, end, spans in [
    (0x2977910, 0x2977cc4, [(0x2977ac3,0x2977ae2),(0x2977bb0,0x2977c75)]),
    (0x29710e0, 0x29712bc, [(0x2971136,0x2971203)]),
    (0x5be3400, 0x5be3b49, [(0x5be3400,0x5be3427),(0x5be358e,0x5be35dc),(0x5be3915,0x5be397e)])]:
    assert [r["end"] for r in records if r["start"] == start] == [end]
    body = image.get(start, end-start)
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for i in md.disasm(body, start):
        if any(a <= i.address < b for a, b in spans):
            rows[i.address] = bytes(i.bytes)
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
slot = 0x297119c + struct.unpack("<i", rows[0x2971195][-4:])[0]
rel = image.relocs()[slot][:2]
base = 0x5be341e + struct.unpack("<i", rows[0x5be3417][-4:])[0]
table = image.get(base, 48)
print("slot",hex(slot),rel[0],hex(rel[1]),"table",hex(base),table.hex())
def check(code, targets, relocation):
    assert tuple(relocation) == (8, 0x5be3400)
    assert code[0x29711f7] == bytes.fromhex("ffd3")
    assert code[0x29711f9].endswith(b"\xa8")
    assert code[0x29711ab][-1] == 3 and code[0x29711b0].hex() == "0f93c1"
    for writer, tag, dest in [(0x2977ac3,2,0x5be358e),(0x2977c1e,8,0x5be3915)]:
        assert code[writer][-1] == tag
        assert base + struct.unpack_from("<i",targets,4*tag)[0] == dest
    assert code[0x5be35a7][-4:] == bytes.fromhex("00000003")
    assert code[0x5be35d0][-1] == 0xfb
    assert [code[x][-1] for x in (0x2977c62,0x2977c68,0x5be3963,0x5be396c,0x5be3977,0x5be3972)] == [56,72,56,16,32,48]
check(rows, table, rel)
for addr in (0x29711ab,0x29711f9,0x5be35d0,0x5be3972,0x2977c62,base+32,slot):
    changed = dict(rows)
    altered = bytearray(table)
    binding = list(rel)
    if addr == slot:
        binding[1] += 1
    elif addr == base+32:
        altered[32] ^= 1
    else:
        changed[addr] = rows[addr][:-1] + bytes([rows[addr][-1]^1])
    try:
        check(changed, altered, binding)
    except AssertionError:
        print("rejected",hex(addr))
    else:
        sys.exit("missed corruption")
