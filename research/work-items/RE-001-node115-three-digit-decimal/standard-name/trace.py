"""Partition the #115 standard-name decision tree over independent byte domains."""
import hashlib
import struct
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #115", digest, "capstone", cs.__version__)
start, end = 0x2e51860, 0x2e542f0
body = elf[start-4096:end-4096]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {i.address: i for i in decoder.disasm(body, start)}
if not (sum(i.size for i in code.values()) == len(body)):
    raise AssertionError()
print("text", hex(start), len(body), hashlib.sha256(body).hexdigest())
if not (body[:14].hex() == "4883c6fe4883fe210f879b000000"):
    raise AssertionError()
if not (body[14:30].hex() == "488d05677b7cfd48630cb04801c1ffe1"):
    raise AssertionError()
if not (code[0x2e51909].bytes.hex() == "b051"):
    raise AssertionError()
seen = set(list(code)[:8])
tables = {}
names = {}


def jump(base, index):
    if not (0x430400 <= base < 0xb9ea40 and 0 <= index < 34):
        raise AssertionError()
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
            if not (result is not None):
                raise AssertionError()
            if result != 81:
                if not (all(len(d) == 1 for d in domains)):
                    raise AssertionError()
                if not (result not in names):
                    raise AssertionError()
                names[result] = bytes(next(iter(d)) for d in domains)
            return
        if op == "movzx":
            if not (i.op_str.startswith("eax, byte ptr [rdi")):
                raise AssertionError()
            reg, bias, result = args[1].mem.disp, 0, None
        elif op == "cmp":
            if i.op_str.startswith("byte ptr [rdi"):
                pos, offset = args[0].mem.disp, 0
            else:
                if not (i.op_str.startswith("eax,") and reg is not None):
                    raise AssertionError()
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
            if not (i.op_str.startswith("al,")):
                raise AssertionError()
            result, reg = args[1].imm, None
        elif op == "xor":
            if not (i.op_str == "eax, eax"):
                raise AssertionError()
            result, reg = 0, None
        elif op == "add" and i.op_str.startswith("eax,"):
            bias += args[1].imm
        elif op == "lea":
            if not (i.op_str.startswith("rcx, [rip")):
                raise AssertionError()
            base = pc + args[1].mem.disp
            if not (elf[pc-4096:pc-4096+9].hex() == "486304814801c8ffe0"):
                raise AssertionError()
            seen.update([pc, pc+4, pc+7])
            for byte in domains[reg]:
                branch = domains.copy()
                branch[reg] = {byte}
                walk(jump(base, (byte+bias) & 0xffffffff), branch)
            return
        else:
            if not (op == "jmp" and args[0].type == cs.CS_OP_IMM):
                raise AssertionError()
            pc = args[0].imm


for n in range(2, 36):
    walk(jump(0x6193dc, n-2), [set(range(256))]*n)
if not (seen == set(code)):
    raise AssertionError(set(code)-seen)
if not (set(names) == set(range(81)) and len(set(names.values())) == 81):
    raise AssertionError()
for base, entries in sorted(tables.items()):
    if not (set(entries) == set(range(len(entries)))):
        raise AssertionError()
    print(hex(base), elf[base:base+4*len(entries)].hex())
print("instructions", len(seen), "tables", len(tables))
for tag, name in sorted(names.items()):
    print(tag, name.decode("ascii"))
