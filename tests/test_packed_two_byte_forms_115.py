"""Standalone checks for the packed/SSE two-byte forms modelled by
tools/token_decimal_scaling_115.py and tools/spot_deploy_charge_115.py.

The shared evaluator (decimal_scaled_u64) is stubbed with just the
operand/read/put/memory surface the two Machine.two_byte overrides use,
so the overrides run without the node #115 binary.
"""
import importlib.util
import struct
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ToolError(Exception):
    pass


class Done(Exception):
    pass


class BaseMachine:
    def operand(self, insn):
        modrm = self.image.data[insn.modrm]
        mod, rm = modrm >> 6, modrm & 7
        if mod == 3:
            return ("r", rm | ((insn.rex & 1) << 3))
        return ("m", rm | ((insn.rex & 1) << 3), None, 1, 0)

    def address(self, operand):
        return self.regs[operand[1]]

    def load(self, at, size):
        if any(at + i not in self.mem for i in range(size)):
            return None
        return int.from_bytes(bytes(self.mem[at + i] for i in range(size)), "little")

    def store(self, at, size, value):
        for i in range(size):
            self.mem[at + i] = (value >> (8 * i)) & 0xFF

    def read(self, operand, bits, rex=1):
        if operand[0] == "r":
            return self.regs[operand[1]] & ((1 << bits) - 1)
        return self.load(self.address(operand), bits // 8)

    def put(self, reg, bits, value, rex=1):
        self.regs[reg] = None if value is None else value & ((1 << bits) - 1)

    def two_byte(self, insn, key, bits, rexr, here):
        raise ToolError("not modelled")


cpu = types.ModuleType("decimal_scaled_u64")
cpu.ToolError, cpu.Done, cpu.Machine = ToolError, Done, BaseMachine
cpu.U64 = (1 << 64) - 1
cpu.STACK, cpu.INPUT, cpu.RETURN_MARK = 0x7000_0000, 0x7100_0000, 0x6000_0000
cpu.RAX, cpu.RCX, cpu.RDX, cpu.RSP, cpu.RSI, cpu.RDI, cpu.R8, cpu.R9 = range(8)
cpu.CALLER_SAVED = (0, 1, 2)
cpu.Image = object
sys.modules["decimal_scaled_u64"] = cpu


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


token = load_tool("token_decimal_scaling_115")
spot = load_tool("spot_deploy_charge_115")


class Insn:
    def __init__(self, modrm, wide16=False, rep=0, rex=0, prefixes=()):
        # Real byte layout prefixes + 0F + opcode + ModRM, so the
        # overrides can re-read prefix order from image.data.
        self.prefixes = prefixes or ((0x66,) if wide16 else (rep,) if rep else ())
        self.modrm = len(self.prefixes) + 2
        self.wide16 = 0x66 in self.prefixes
        self.rep = next((b for b in reversed(self.prefixes) if b in (0xF2, 0xF3)), 0)
        self.rex = rex
        self.va, self.off, self.size, self.key, self.target = 0, 0, self.modrm + 1, None, None
        self.byte = modrm


def machine(cls, modrm, prefixes=(), two=0):
    m = cls.__new__(cls)
    m.image = types.SimpleNamespace(data=bytes(prefixes) + bytes([0x0F, two, modrm]))
    m.xmm = [bytes(16) for _ in range(16)]
    m.regs = [0] * 16
    m.mem = {}
    m.flags = [False] * 5
    return m


def run(cls, two, modrm, wide16=False, rep=0, rex=0, setup=None, prefixes=()):
    insn = Insn(modrm, wide16, rep, rex, prefixes)
    m = machine(cls, modrm, insn.prefixes, two)
    if setup:
        setup(m)
    m.two_byte(insn, (0x0F, two), 64 if rex & 8 else 32, 0, 0)
    return m


def raises(fn):
    try:
        fn()
    except ToolError:
        return True
    return False


# token: 66 0F 57 xorpd / 66 0F EF pxor against a different register and memory
for two in (0x57, 0xEF):
    m = run(token.Machine, two, 0xCA, wide16=True,
            setup=lambda m: m.xmm.__setitem__(slice(1, 3), [bytes(range(16)), bytes([0xFF] * 16)]))
    assert m.xmm[1] == bytes(b ^ 0xFF for b in range(16)), two
    def mem_setup(m):
        m.xmm[1] = bytes(range(16)); m.regs[0] = 0x1000
        for i in range(16):
            m.mem[0x1000 + i] = 0x0F
    m = run(token.Machine, two, 0x08, wide16=True, setup=mem_setup)  # xmm1, [rax]
    assert m.xmm[1] == bytes(b ^ 0x0F for b in range(16)), two
    m = run(token.Machine, two, 0xC9, wide16=True,
            setup=lambda m: m.xmm.__setitem__(1, bytes(range(16))))
    assert m.xmm[1] == bytes(16), two  # same-register zeroing unchanged

# token: 0F 50 movmskps (dword signs) vs 66 0F 50 movmskpd (qword signs)
src = struct.pack("<4I", 0x80000000, 0x80000000, 1, 0xFFFFFFFF)
m = run(token.Machine, 0x50, 0xC2, setup=lambda m: m.xmm.__setitem__(2, src))
assert m.regs[0] == 0b1011, m.regs[0]
m = run(token.Machine, 0x50, 0xC2, wide16=True, setup=lambda m: m.xmm.__setitem__(2, src))
assert m.regs[0] == 0b11, m.regs[0]  # both qwords negative, unlike the dword mask
assert raises(lambda: run(token.Machine, 0x50, 0x00))  # memory source is #UD
assert raises(lambda: run(token.Machine, 0x50, 0xC2, rep=0xF3))  # F3 0F 50 is #UD

# spot: 66 0F 76 pcmpeqd against a different register and memory
def pcm_setup(m):
    m.xmm[1] = struct.pack("<4I", 1, 2, 3, 4)
    m.xmm[2] = struct.pack("<4I", 1, 9, 3, 9)
m = run(spot.Machine, 0x76, 0xCA, wide16=True, setup=pcm_setup)
assert m.xmm[1] == struct.pack("<4I", 0xFFFFFFFF, 0, 0xFFFFFFFF, 0)
def pcm_mem(m):
    pcm_setup(m); m.regs[0] = 0x2000
    for i, b in enumerate(m.xmm[2]):
        m.mem[0x2000 + i] = b
m = run(spot.Machine, 0x76, 0x08, wide16=True, setup=pcm_mem)
assert m.xmm[1] == struct.pack("<4I", 0xFFFFFFFF, 0, 0xFFFFFFFF, 0)
m = run(spot.Machine, 0x76, 0xC9, wide16=True, setup=pcm_setup)
assert m.xmm[1] == b"\xff" * 16  # same-register form unchanged

# spot: F2 0F 2A cvtsi2sd r/m32 vs F2 REX.W 0F 2A r/m64, high quadword kept
upper = bytes(range(8, 16))
def cvt_setup(value):
    def setup(m):
        m.xmm[1] = bytes(8) + upper
        m.regs[0] = value
    return setup
m = run(spot.Machine, 0x2A, 0xC8, rep=0xF2, setup=cvt_setup(0xFFFFFFFF))
assert m.xmm[1] == struct.pack("<d", -1.0) + upper  # 32-bit -1, not 4294967295.0
m = run(spot.Machine, 0x2A, 0xC8, rep=0xF2, rex=0x48, setup=cvt_setup((1 << 64) - 2))
assert m.xmm[1] == struct.pack("<d", -2.0) + upper

# spot: F2 0F 2C cvttsd2si r32 vs F2 REX.W 0F 2C r64
for rex, value, want in ((0, 3.9, 3), (0, -3.9, (-3) & 0xFFFFFFFF),
                         (0, 1e30, 0x80000000), (0, float("nan"), 0x80000000),
                         (0x48, 3.9, 3), (0x48, 1e30, 1 << 63)):
    m = run(spot.FloatMachine, 0x2C, 0xC2, rep=0xF2, rex=rex,
            setup=lambda m, v=value: m.xmm.__setitem__(2, struct.pack("<d", v) + bytes(8)))
    assert m.regs[0] == want, (rex, value, m.regs[0])

# prefix order: the last of 66/F2/F3 is the mandatory prefix
for two in (0x57, 0xEF):
    assert raises(lambda two=two: run(token.Machine, two, 0xCA, prefixes=(0x66, 0xF2)))  # 66 F2: #UD
    m = run(token.Machine, two, 0xC9, prefixes=(0xF2, 0x66),
            setup=lambda m: m.xmm.__setitem__(1, bytes(range(16))))
    assert m.xmm[1] == bytes(16), two  # F2 66: still xorpd/pxor
    def unaligned(m):
        m.xmm[1] = bytes(16); m.regs[0] = 0x1001
        for i in range(16):
            m.mem[0x1001 + i] = 0
    assert raises(lambda two=two: run(token.Machine, two, 0x08, wide16=True, setup=unaligned))
assert raises(lambda: run(spot.Machine, 0x76, 0xCA, prefixes=(0x66, 0xF2), setup=pcm_setup))
m = run(spot.Machine, 0x76, 0xCA, prefixes=(0xF2, 0x66), setup=pcm_setup)
assert m.xmm[1] == struct.pack("<4I", 0xFFFFFFFF, 0, 0xFFFFFFFF, 0)
def pcm_unaligned(m):
    pcm_setup(m); m.regs[0] = 0x2001
    for i in range(16):
        m.mem[0x2001 + i] = 0
assert raises(lambda: run(spot.Machine, 0x76, 0x08, wide16=True, setup=pcm_unaligned))
assert raises(lambda: run(spot.Machine, 0x2A, 0xC8, prefixes=(0xF2, 0x66), setup=cvt_setup(1)))
m = run(spot.Machine, 0x2A, 0xC8, prefixes=(0x66, 0xF2), setup=cvt_setup(0xFFFFFFFF))
assert m.xmm[1] == struct.pack("<d", -1.0) + upper  # 66 F2: still cvtsi2sd
assert raises(lambda: run(token.Machine, 0x50, 0xC2, prefixes=(0x66, 0xF3),
                          setup=lambda m: m.xmm.__setitem__(2, src)))

print("packed two-byte forms ok")
