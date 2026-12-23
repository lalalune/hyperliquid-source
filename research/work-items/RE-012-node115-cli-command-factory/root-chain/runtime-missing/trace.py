"""Check the error continuation of the recursive parser without running it."""
from pathlib import Path
import sys
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "validator-reason"))
from check import img, bounds, span, fde, rel

for entry in (0x564d700, 0x1630c90, 0x164df60):
    fde(entry)
name = rel(0x564d9a0, b"\x48\x8d\x2d")
assert span(name, name+5) == b"chain"
flags = int.from_bytes(span(0x564d9d3, 0x564d9de)[-4:], "little")
assert flags == 0x425 and flags ^ 1 == 0x424
assert img.relative[rel(0x564daa5, b"\xff\x15")] == 0x1638840
entry = 0x1630c90
assert rel(0x1633e56, b"\xe8") == entry
assert span(0x1633e5b, 0x1633e6d).hex() == "488b5c247048b800000000000000804839c3"
failure = rel(0x1633e6d, b"\x0f\x85")
validator = 0x16343d1
assert img.relative[rel(validator, b"\xff\x15")] == 0x164df60
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {i.address: i for i in md.disasm(img.read(entry, bounds[entry]-entry), entry)}
assert max(code) + code[max(code)].size == bounds[entry]
def walk(start):
    todo, visited, exits = [start], set(), set()
    while todo:
        pc = todo.pop()
        if pc in visited:
            continue
        visited.add(pc)
        ins = code[pc]
        if ins.mnemonic == "ret":
            exits.add(pc)
            continue
        if ins.group(cs.CS_GRP_JUMP):
            assert ins.operands[0].type == cs.CS_OP_IMM
            todo.append(ins.operands[0].imm)
            if ins.mnemonic == "jmp":
                continue
        todo.append(pc + ins.size)
    return visited, exits

visited, exits = walk(failure)
for pc in sorted(visited):
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str.rstrip(), sep="|")
assert exits == {0x1634bf6} and validator not in visited
assert code[0x163459f].bytes.hex() == "488918"
assert validator in walk(0x1633e73)[0]
print("error continuation", len(visited), "instructions, parent validation unreachable")
print("inverted branch control reaches parent validation")
for pc in sorted(visited):
    ins = code[pc]
    if ins.mnemonic != "call":
        continue
    op = ins.operands[0]
    if op.type == cs.CS_OP_IMM:
        target = op.imm
    else:
        assert op.mem.base == cs.x86.X86_REG_RIP
        target = img.relative[pc + ins.size + op.mem.disp]
    print("cleanup call", hex(pc), "->", hex(target))
    assert target != 0x164df60
