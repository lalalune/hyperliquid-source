"""Static dataflow for the non-2 route, plus #115 table-driven reference."""
import hashlib
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 node115", digest, platform.python_version(), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for lo, hi in [(0x2d36860, 0x2d3764c), (0x2a80cb0, 0x2a8113f)]:
    data = elf[lo-4096:hi-4096]
    decoded = list(md.disasm(data, lo))
    assert sum(i.size for i in decoded) == len(data)
    print(hex(lo), hex(hi), hashlib.sha256(data).hexdigest())
    for i in decoded:
        ops[i.address] = i
        if (0x2d36a64 <= i.address < 0x2d36b2d or 0x2d36d3d <= i.address < 0x2d36e47
                or 0x2a80cb0 <= i.address < 0x2a8113f):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))

for pc, name, dest in [(0x2d36a84, "call", 0x22e5090), (0x2d36a96, "jne", 0x2d36c77),
                       (0x2d36b27, "jne", 0x2d36d3d), (0x2d36e42, "call", 0x2a80cb0),
                       (0x2a80ccf, "jae", 0x2a810f0), (0x2a80e59, "je", 0x2a80ea6),
                       (0x2a80e63, "jae", 0x2a810d5), (0x2a80f18, "jae", 0x2a810d5),
                       (0x2a80f25, "jae", 0x2a810d5), (0x2a80f46, "jb", 0x2a81100)]:
    assert ops[pc].mnemonic == name and ops[pc].operands[0].imm == dest


def provenance(shift):
    # Label each byte of the result by its offset, including opaque tail bytes.
    stack = {0x210+i: i for i in range(64)}
    regs = {}
    for pc, ins in ops.items():
        if not (0x2d36aac <= pc < 0x2d36b0c or 0x2d36e00 <= pc < 0x2d36e27):
            continue
        assert ins.mnemonic in ("movups", "movaps", "mov")
        dst, src = ins.operands
        assert dst.size == src.size
        if src.type == cs.CS_OP_MEM:
            assert ins.reg_name(src.mem.base) == "rsp" and not src.mem.index
            pos = src.mem.disp + (shift if pc == 0x2d36adc else 0)
            regs[dst.reg] = [stack.get(pos+j) for j in range(src.size)]
        else:
            assert ins.reg_name(dst.mem.base) == "rsp" and not dst.mem.index
            for j, value in enumerate(regs[src.reg]):
                stack[dst.mem.disp+j] = value
    return [stack[0x40+j] for j in range(40)]


mapping = provenance(0)
assert mapping == list(range(24, 64))
assert provenance(1) != mapping
print("RSI+16..55 from result offsets", mapping, "shifted copy rejected")
tables = []
for pc in (0x2a80e9a, 0x2a80f4f):
    i = ops[pc]
    assert i.mnemonic == "lea" and i.reg_name(i.operands[1].mem.base) == "rip"
    va = pc + i.size + i.disp
    raw = elf[va:va+2048]
    table = struct.unpack("<256d", raw)
    print(hex(va), hashlib.sha256(raw).hexdigest(), "index 25", table[25].hex())
    assert table[0] == 1 and all(y == x*10 for x, y in zip(table, table[1:]))
    assert sum(y != float(10**j) for j, y in enumerate(table)) == 195
    tables.append(table)


def bits(n):
    return struct.unpack("<Q", struct.pack("<d", n))[0]


rows, expected = [], []
for j in range(256):
    for size, wei in [(j, j), (0, j), (j, 255)]:
        for qty in (0, 1, 2**32-1, 2**53+1, 2**63, 2**64-1):
            p, q = 2**64-1-qty, qty ^ 1
            route = (1, 0, 255)[j % 3]
            rows.append((418, route, 1, 1, 0, size, wei, qty, p, q))
            a, b = tables[0][size], tables[1][wei-size]
            expected.append(f"{bits(qty/a)} {bits(p/b)} {bits(q/b)} {int(q != 0)} {route & 1}")
for prefix, result in [
    ((106, 0, 2, 2, 2, 1, 0), "skip"),
    ((418, 2, 2, 2, 2, 1, 0), "skip"),
    ((418, 0, 2**64-1, 1, 0, 0, 0), "pair"),
    ((418, 0, 1, 2, 0, 0, 0), "token"),
    ((418, 1, 1, 1, 2, 0, 0), "token"),
    ((418, 0, 1, 1, 0, 1, 0), "scale"),
]:
    rows.append(prefix + (0, 0, 0))
    expected.append(result)
run = subprocess.run([sys.argv[1]], input="".join(" ".join(map(str, r))+"\n" for r in rows),
                     text=True, capture_output=True, check=True)
actual = run.stdout.splitlines()
assert len(actual) == len(expected)
for row, got, want in zip(rows, actual, expected):
    assert got == want, (row, got, want)
print("matched", len(actual), "of", len(expected), "including", actual[-6:])
