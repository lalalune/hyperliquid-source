"""Run from repo root. Static ELF reads only."""
import hashlib
from pathlib import Path
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with target.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    stream.seek(0)
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    frame = elf.get_section_by_name(".eh_frame")
    code = elf.get_section_by_name(".text")
    rela = elf.get_section_by_name(".rela.dyn")
    frames, raw = frame.data(), code.data()
    slots = {place: addend for place, info, addend in struct.iter_unpack("<QQq", rela.data())
             if info == 8 and place in (0x64e0008, 0x64e0a10)}
assert slots == {0x64e0008: 0x154ce40, 0x64e0a10: 0x15027d0}
print("RE-008 #115", digest, "capstone", cs.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
for fde, start, length in [
    (0xfc4c24, 0x5a71e20, 185), (0x13771a4, 0x57d37c0, 632),
    (0xcb1430, 0x15027d0, 273), (0x12f2f34, 0x4d55380, 374),
    (0x13bf934, 0x5b72830, 766), (0xfc326c, 0x5a30130, 1194),
]:
    offset = fde - frame["sh_addr"]
    size, back, delta, span = struct.unpack_from("<IIiI", frames, offset)
    assert size >= 12 and struct.unpack_from("<I", frames, offset+8-back)[0] == 0
    assert (fde+8+delta, span) == (start, length)
    pos = start - code["sh_addr"]
    body = raw[pos:pos+span]
    block = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in block.values()) == span
    for i in block.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in block
    print(f"FDE {fde:x} {start:x}+{span} instructions={len(block)}")
    ins.update(block)


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


for site, dest in [(0x5a71e47, 0x57d37c0), (0x5a71ec3, 0x4d55380),
                   (0x4d553cc, 0x5b72830), (0x5b72879, 0x5a30130),
                   (0x5b72a26, 0x5a30130), (0x57d3883, 0x50dce20)]:
    i = ins[site]
    assert i.mnemonic == "call" and i.op_str == hex(dest)
    show(i)
for site, slot in [(0x57d37ef, 0x64e0008), (0x57d3810, 0x64e0a10)]:
    i = ins[site]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    assert site+i.size+i.disp == slot
    show(i)
    print(f"RELATIVE {slot:x} -> {slots[slot]:x}")


def check_order(decoded):
    for va, op in [(0x57d384d, "setg"), (0x57d3859, "seta"), (0x57d3865, "jbe")]:
        assert decoded[va].mnemonic == op, hex(va)
    for va in (0x57d37f7, 0x57d3865, 0x57d386f):
        assert decoded[va].op_str == "0x57d3942"
    assert decoded[0x57d388d].op_str == "al, 2"
    assert decoded[0x57d388f].mnemonic == "jne" and decoded[0x57d388f].op_str == "0x57d3958"


check_order(ins)
# Walk normal branch edges, treating calls as returning. Record writes to
# the configuration base. Skip unwind-only landing pads.
def stores(entry):
    todo, seen, fields = [entry], set(), set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == "ret":
            continue
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
            if i.mnemonic == "jmp":
                continue
        for op in i.operands:
            if (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RBX
                    and op.access & cs.CS_AC_WRITE):
                fields.add(op.mem.disp)
        todo.append(pc+i.size)
    return fields


for entry, fields in [(0x57d3942, set()), (0x57d381f, set()),
                      (0x57d3895, {0x40}), (0x57d3958, {0x18, 0x20, 0x40, 0x48, 0x4c, 0x50})]:
    assert stores(entry) == fields
    print(f"{entry:x} reachable direct stores", sorted(map(hex, fields)))
for va, i in sorted(ins.items()):
    if (0x57d384a <= va <= 0x57d386f or 0x57d3958 <= va <= 0x57d3978
            or 0x150287a <= va <= 0x1502888 or va in (
                0x5a71e36, 0x5a71eb3, 0x57d37f7, 0x57d381a, 0x57d381d,
                0x57d388d, 0x57d388f, 0x57d393e, 0x57d3942, 0x57d3989,
                0x57d39a6, 0x5a303af, 0x5a30446)):
        show(i)
pc = 0x57d3865
bad = bytearray(ins[pc].bytes)
bad[1] ^= 4  # 0f86 jbe -> 0f82 jb, same destination
mutant = next(decoder.disasm(bytes(bad), pc))
assert mutant.mnemonic == "jb" and mutant.op_str == ins[pc].op_str
try:
    check_order({**ins, pc: mutant})
except AssertionError as error:
    assert str(error) == hex(pc)
    print("REJECT equal timestamp would fall through")
    show(mutant)
else:
    raise AssertionError("corrupt comparison accepted")
