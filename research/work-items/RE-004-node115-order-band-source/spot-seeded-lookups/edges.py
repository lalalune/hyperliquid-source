"""Validate the two map-to-hash edges and the actual writer against node 115."""
import hashlib
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "research/work-items/RE-001-node115-registry-row-labels")
import verify as elf

raw = Path("artifacts/node/115/hl-node").read_bytes()
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__ or hashlib.sha256(raw).hexdigest() != pin:
    raise ValueError("digest or interpreter mode")
print(pin, capstone.__version__)
im = elf.Image(raw)
bounds = {(f["start"], f["end"]) for f in elf.eh_frame_records(raw, im.sections)[1]}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ref = Path("research/work-items/RE-014-u64-key-hash-115/owners.capstone.tsv")
old = {int(row[0], 16): row[1] for row in (s.split("\t") for s in ref.read_text().splitlines())}
rows = {}
for a, b in [(0x3c0f840, 0x3c0fb01), (0x47172c0, 0x4717433), (0x45927a0, 0x4592977)]:
    assert (a, b) in bounds
    code = im.get(a, b-a)
    body = list(cs.disasm(code, a))
    assert sum(i.size for i in body) == b-a
    print(hex(a), hex(b), len(body), elf.sha(code))
    for i in body:
        if a != 0x3c0f840:
            assert old[i.address] == i.bytes.hex()
        rows[i.address] = i
        if any(l <= i.address < h for l, h in [
            (0x3c0f905, 0x3c0f943), (0x3c0f966, 0x3c0f97b),
            (0x3c0fa57, 0x3c0fa90), (0x4717327, 0x4717340)]):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
for addr, core in [(0x3c0f905, 0x58), (0x3c0fa57, 0xe8)]:
    ins = [rows[addr], rows[addr + rows[addr].size]]
    ins.append(rows[ins[1].address + ins[1].size])
    assert [i.disp for i in ins] == [core, core+56, core+64]
    for i in ins[1:]:
        damaged = bytearray(i.bytes)
        damaged[i.disp_offset] ^= 8
        assert next(cs.disasm(bytes(damaged), i.address)).disp != i.disp
        print("rejected shifted seed", hex(i.address))
for site, dest in [(0x3c0f92e, 0x47172c0), (0x3c0fa7b, 0x47172c0), (0x471733b, 0x45927a0)]:
    assert rows[site].mnemonic == "call" and rows[site].operands[0].imm == dest
assert rows[0x4717336].op_str == "edx, 8"
