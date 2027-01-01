"""Audit the compiler function, admitting only instruction-backed RELA fields."""
import json
import struct
import sys
from pathlib import Path

import capstone as cs

sys.path.insert(0, "research/work-items/RE-001-node115-registry-row-labels")
import verify as elf

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
if not __debug__ or elf.sha(raw) != pin:
    raise ValueError("target or Python mode")
im = elf.Image(raw)
base, end = 0x3c0f840, 0x3c0fb01
bounds = {(f["start"], f["end"]) for f in elf.eh_frame_records(raw, im.sections)[1]}
assert (base, end) in bounds
obj = Path("work/i3908/spot1.o").read_bytes()
sections = elf.sections(obj)


def section(name):
    s, = [s for s in sections if s["name"] == name]
    return obj[s["offset"]:s["offset"]+s["size"]]


strings = section(".strtab")
symbols = list(struct.iter_unpack("<IBBHQQ", section(".symtab")))


def name(sym):
    return strings[sym[0]:].split(b"\0")[0].decode()


fn, = [s for s in symbols if name(s) == "spot_gate"]
code = section(".text.spot_gate")
assert sections[fn[3]]["name"] == ".text.spot_gate" and fn[1] == 18
assert fn[4:] == (0, end-base) and len(code) == end-base
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows = list(md.disasm(code, 0))
assert sum(i.size for i in rows) == len(code)
refs = {}
for i in rows:
    if i.mnemonic == "call" and i.imm_size == 4:
        refs[i.address+i.imm_offset] = 4
    elif i.disp_offset + 4 == i.size and any(o.type == cs.x86.X86_OP_MEM and
            o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
        refs[i.address+i.disp_offset] = 9 if i.mnemonic == "call" else 2
relocs = {}
mask = set()
for off, info, addend in struct.iter_unpack("<QQq", section(".rela.text.spot_gate")):
    kind = info & 0xffffffff
    sym = symbols[info >> 32]
    assert refs.pop(off) == kind and addend == -4 and code[off:off+4] == bytes(4)
    relocs[off] = (kind, sym, addend)
    mask.update(range(off, off+4))
assert not refs and len(mask) == 60 and len(relocs) == 15
target = im.get(base, end-base)


def differences(candidate):
    assert len(candidate) == len(target)
    return {j for j, (a, b) in enumerate(zip(candidate, target)) if a != b}


if __name__ == "__main__":
    print("RE-004 #3908", pin, cs.__version__, "object", elf.sha(obj))
    print("FDE", hex(base), hex(end), elf.sha(target), target.hex())
    print("spot_gate", elf.sha(code), code.hex())
    for off, (kind, sym, addend) in relocs.items():
        print(hex(off), kind, name(sym) or sections[sym[3]]["name"], addend)
    diff = differences(code)
    print("differences", sorted(diff))
    assert diff <= mask
    for j in set(range(len(code))) - mask:
        bad = bytearray(code)
        bad[j] ^= 1
        assert differences(bad) - mask == {j}
    print(json.dumps(dict(length=len(code), raw_equal=len(code)-len(diff),
                          masks=len(mask), unmasked_mutations=len(code)-len(mask),
                          normalized_mismatches=len(diff-mask)), sort_keys=True))
