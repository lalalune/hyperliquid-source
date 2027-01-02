"""Partition the #115 standard-name decision tree over independent byte domains."""
import hashlib
import struct
from pathlib import Path

import capstone as cs


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #115", digest, "capstone", cs.__version__)
start, end = 0x2e51860, 0x2e542f0
body = elf[start-4096:end-4096]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {i.address: i for i in decoder.disasm(body, start)}
assert sum(i.size for i in code.values()) == len(body)
print("text", hex(start), len(body), hashlib.sha256(body).hexdigest())
assert body[:14].hex() == "4883c6fe4883fe210f879b000000"
assert body[14:30].hex() == "488d05677b7cfd48630cb04801c1ffe1"
assert code[0x2e51909].bytes.hex() == "b051"
seen = set(list(code)[:8])
tables = {}
names = {}


def jump(base, index):
    assert 0x430400 <= base < 0xb9ea40 and 0 <= index < 34
    dest = base + struct.unpack_from("<i", elf, base + 4*index)[0]
    tables.setdefault(base, {})[index] = dest
    return dest


def walk(pc, domains, reg=None, bias=0, result=None):
    while True:
        i = code[pc]
        seen.add(pc)
        pc += i.size
        op, args = i.mnemonic, i.operands
        if op == "ret":
            assert result is not None
            if result != 81:
                assert _strict_all(len(d) == 1 for d in domains)
                assert result not in names
                names[result] = bytes(next(iter(d)) for d in domains)
            return
        if op == "movzx":
            assert i.op_str.startswith("eax, byte ptr [rdi")
            reg, bias, result = args[1].mem.disp, 0, None
        elif op == "cmp":
            if i.op_str.startswith("byte ptr [rdi"):
                pos, offset = args[0].mem.disp, 0
            else:
                assert i.op_str.startswith("eax,") and reg is not None
                pos, offset = reg, bias
            limit = args[1].imm
        elif op in ("je", "jne", "ja"):
            taken = set()
            for byte in domains[pos]:
                value = (byte + offset) & 0xffffffff
                if {"je": value == limit, "jne": value != limit, "ja": value > limit}[op]:
                    taken.add(byte)
            if taken:
                branch = domains.copy()
                branch[pos] = taken
                walk(args[0].imm, branch, reg, bias, result)
            domains[pos] = domains[pos] - taken
            if not domains[pos]:
                return
        elif op == "mov":
            assert i.op_str.startswith("al,")
            result, reg = args[1].imm, None
        elif op == "xor":
            assert i.op_str == "eax, eax"
            result, reg = 0, None
        elif op == "add" and i.op_str.startswith("eax,"):
            bias += args[1].imm
        elif op == "lea":
            assert i.op_str.startswith("rcx, [rip")
            base = pc + args[1].mem.disp
            assert elf[pc-4096:pc-4096+9].hex() == "486304814801c8ffe0"
            seen.update([pc, pc+4, pc+7])
            for byte in domains[reg]:
                branch = domains.copy()
                branch[reg] = {byte}
                walk(jump(base, (byte+bias) & 0xffffffff), branch)
            return
        else:
            assert op == "jmp" and args[0].type == cs.CS_OP_IMM
            pc = args[0].imm


for n in range(2, 36):
    walk(jump(0x6193dc, n-2), [set(range(256))]*n)
assert seen == set(code), set(code)-seen
assert set(names) == set(range(81)) and len(set(names.values())) == 81
for base, entries in sorted(tables.items()):
    assert set(entries) == set(range(len(entries)))
    print(hex(base), elf[base:base+4*len(entries)].hex())
print("instructions", len(seen), "tables", len(tables))
for tag, name in sorted(names.items()):
    print(tag, name.decode("ascii"))
