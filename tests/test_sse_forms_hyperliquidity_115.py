"""Valid SSE forms the hyperliquidity ladder/seed models used to reject (#115).

F2 0F 10 /r MOVSD xmm1, xmm2/m64 (register form merges, m64 zeroes the
upper qword), 66 REX.W 0F 6E/7E MOVQ with an m64 operand, 66 0F 57 /r
XORPD xmm1, xmm2/m128 and 66 0F 76 /r PCMPEQD xmm1, xmm2/m128 are all
ordinary encodings; the models raised ToolError for every form except
the narrow ones occurring in the recovered bodies.
"""
import pathlib
import struct
import sys
import types

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hyperliquidity_ladder_115 as ladder  # noqa: E402
import hyperliquidity_seed_115 as seed  # noqa: E402

AT = 0x1000


def machine(module, modrm):
    m = module.Machine(types.SimpleNamespace(data=bytes([modrm])))
    m.set_reg(0, AT)  # rax, the memory base below
    return m


def run(m, two, *, rep=0, wide16=False, rex=0):
    insn = types.SimpleNamespace(modrm=0, rep=rep, wide16=wide16, rex=rex,
                                 va=0, size=4, off=0)
    m.two_byte(insn, (0x0F, two), 64, 0, 0)


def put_mem(m, data, at=AT):
    for i, b in enumerate(data):
        m.mem[at + i] = b


def get_mem(m, n=16, at=AT):
    return bytes(m.mem[at + i] for i in range(n))


# ModRM bytes: 0xCA = mod 3, reg 1, rm 2 (xmm1, xmm2);
# 0x18 = mod 0, reg 3, rm 0 (xmm3, [rax]); 0x08 = xmm1, [rax].
for module in (ladder, seed):
    # MOVSD xmm1, xmm2: low qword from xmm2, upper qword of xmm1 kept.
    m = machine(module, 0xCA)
    m.xmm[1] = struct.pack("<QQ", 0x1111, 0x2222)
    m.xmm[2] = struct.pack("<QQ", 0x3333, 0x4444)
    run(m, 0x10, rep=0xF2)
    assert m.xmm[1] == struct.pack("<QQ", 0x3333, 0x2222), module.__name__

    # MOVSD xmm1, [rax] still zeroes the upper qword.
    m = machine(module, 0x08)
    m.xmm[1] = struct.pack("<QQ", 0x1111, 0x2222)
    put_mem(m, struct.pack("<Q", 0x5555))
    run(m, 0x10, rep=0xF2)
    assert m.xmm[1] == struct.pack("<QQ", 0x5555, 0), module.__name__

    # MOVQ [rax], xmm3 stores the low qword.
    m = machine(module, 0x18)
    m.xmm[3] = struct.pack("<QQ", 0xDEADBEEFCAFEF00D, 0x9999)
    run(m, 0x7E, wide16=True, rex=8)
    assert get_mem(m, 8) == struct.pack("<Q", 0xDEADBEEFCAFEF00D), module.__name__

    # XORPD xmm1, xmm2 is a bitwise xor, not only a zeroing idiom.
    m = machine(module, 0xCA)
    m.xmm[1] = bytes(range(16))
    m.xmm[2] = bytes([0xFF] * 16)
    run(m, 0x57, wide16=True)
    assert m.xmm[1] == bytes(255 - i for i in range(16)), module.__name__

    # XORPD xmm1, [rax] likewise.
    m = machine(module, 0x08)
    m.xmm[1] = bytes([0x0F] * 16)
    put_mem(m, bytes([0xF0] * 16))
    run(m, 0x57, wide16=True)
    assert m.xmm[1] == bytes([0xFF] * 16), module.__name__

# MOVQ xmm3, [rax] loads the low qword and zeroes the upper (ladder).
m = machine(ladder, 0x18)
m.xmm[3] = struct.pack("<QQ", 0x1111, 0x2222)
put_mem(m, struct.pack("<Q", 0x0123456789ABCDEF))
run(m, 0x6E, wide16=True, rex=8)
assert m.xmm[3] == struct.pack("<QQ", 0x0123456789ABCDEF, 0)

# PCMPEQD xmm1, xmm2 / [rax]: per-dword equality lanes (seed).
m = machine(seed, 0xCA)
m.xmm[1] = struct.pack("<4I", 1, 2, 3, 4)
m.xmm[2] = struct.pack("<4I", 1, 9, 3, 9)
run(m, 0x76, wide16=True)
assert m.xmm[1] == struct.pack("<4I", 0xFFFFFFFF, 0, 0xFFFFFFFF, 0)

m = machine(seed, 0x08)
m.xmm[1] = struct.pack("<4I", 5, 6, 7, 8)
put_mem(m, struct.pack("<4I", 9, 6, 9, 8))
run(m, 0x76, wide16=True)
assert m.xmm[1] == struct.pack("<4I", 0, 0xFFFFFFFF, 0, 0xFFFFFFFF)

print("sse forms hyperliquidity ok")
