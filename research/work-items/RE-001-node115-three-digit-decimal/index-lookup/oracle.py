"""Follow signed static jump offsets to output stores, offline only."""
from pathlib import Path
import struct
import capstone as cs

b = Path("artifacts/node/115/hl-node").read_bytes()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
start, end = 0x177b6c0, 0x177bafa
code = {i.address: i for i in md.disasm(b[start-4096:end-4096], start)}

def lea(i):
    return i.address + i.size + i.operands[1].mem.disp

table = lea(code[0x177b6d5])
limit = code[0x177b6c5].operands[1].imm
for index in range(1, limit):
    entry = table + struct.unpack_from("<i", b, table + 4*(index-1))[0]
    pc = entry
    reg = {"rax": lea(code[0x177b6cb])}
    for _ in range(20):
        i = code[pc]
        if pc == 0x177bace:
            break
        pc += i.size
        if i.mnemonic == "jmp":
            pc = i.operands[0].imm
            continue
        dst, src = i.op_str.split(", ")
        dst = {"ecx":"rcx", "edx":"rdx", "esi":"rsi", "r8d":"r8",
               "r9b":"r9", "r9d":"r9", "r10d":"r10"}.get(dst, dst)
        if i.mnemonic == "xor":
            if not (i.operands[0].reg == i.operands[1].reg):
                raise AssertionError()
            reg[dst] = 0
        elif i.mnemonic == "lea":
            reg[dst] = lea(i)
        else:
            if not (i.mnemonic in ("mov", "movabs")):
                raise AssertionError()
            reg[dst] = reg[src] if src in reg else int(src, 0)
    if not (pc == 0x177bace):
        raise AssertionError()
    tag = reg["r9"]
    value = b""
    number = 0
    if tag == 0:
        number = reg["rcx"]
        value = b[reg["rdx"]:reg["rdx"]+reg["rsi"]]
    elif tag == 3:
        number = reg["r8"] & 255
    elif tag == 7:
        number = reg["r8"]
    elif tag in (2,4,5):
        value = b[reg["rcx"]:reg["rcx"]+reg["r10"]]
    else:
        raise ValueError(tag)
    print(index, hex(entry), tag, number, value.hex() or "-")
