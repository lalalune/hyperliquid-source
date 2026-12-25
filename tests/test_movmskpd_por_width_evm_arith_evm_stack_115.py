#!/usr/bin/env python3
"""MOVMSKPD sign bits and POR/MOVMSK prefix/source guards (node #115).

Intel SDM: 0F 50 is MOVMSKPS r32, xmm (sign bits of the four floats,
bits 31/63/95/127) and 66 0F 50 is MOVMSKPD r32, xmm (sign bits of
the two doubles, bits 63/127 only); F2/F3 as the mandatory prefix
(closest to the opcode) and a memory source are #UD.  66 0F EB is
POR xmm, xmm/m128 with a 16-byte-aligned memory operand; plain
0F EB is the 64-bit MMX form, which these evaluators do not model.
Both tools previously extracted four float sign bits for MOVMSKPD,
accepted F2/F3 and memory sources, and evaluated plain POR as a
128-bit xmm operation (the stack tool also loaded m128 unaligned).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_stack_memory_opcodes_115 as stack  # noqa: E402

# Float signs 1,0,1,1 -> movmskps 0b1101; double signs 0,1 -> pd 0b10.
XMM_A = (1 << 31) | (1 << 95) | (1 << 127)
# Float signs 0,1,0,0 -> movmskps 0b0010; double signs 1,0 -> pd 0b01.
XMM_B = 1 << 63


class _ArithImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def arith_run(code, xmm0=0, xmm1=0, rax=0):
    cls = arith.XMachine
    m = cls.__new__(cls)
    m.image = _ArithImage(code)
    m.cache, m.override, m.seen = {}, {}, set()
    m.regs, m.xmm, m.regions = [0] * 16, [0] * 16, []
    m.stubs, m.words, m.steps, m.writes = {}, {}, 0, 0
    m.stops, m.calls = set(), []
    m.xmm[0], m.xmm[1], m.regs[0] = xmm0, xmm1, rax
    m.cf = m.of = m.zf = m.sf = m.pf = False
    m.step(m.image.base)
    return m


class _StackCode:
    def __init__(self, code):
        self._code = bytes(code)

    def code(self, va, size):
        return (self._code + bytes(16))[:size]


def stack_run(code, xmm0=0, xmm1=0, rax=None, regs=None, mem_at=None, mem=b""):
    m = stack.Machine(_StackCode(code))
    if mem_at is not None:
        m.add_region(mem_at, 0x100)
        m.store(mem_at, len(mem), int.from_bytes(mem, "little"))
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    if rax is not None:
        m.regs[0] = rax
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.step(0x1000)
    return m


RUNNERS = (arith_run, stack_run)


class MovmskpdTest(unittest.TestCase):
    def test_movmskpd_extracts_double_signs_only(self):
        # 66 0f 50 c0  movmskpd eax, xmm0
        for run in RUNNERS:
            self.assertEqual(run(bytes.fromhex("660f50c0"), xmm0=XMM_A,
                                 rax=(1 << 64) - 1).regs[0], 0b10)
            self.assertEqual(run(bytes.fromhex("660f50c0"), xmm0=XMM_B).regs[0], 0b01)

    def test_movmskps_control(self):
        # 0f 50 c0  movmskps eax, xmm0
        for run in RUNNERS:
            self.assertEqual(run(bytes.fromhex("0f50c0"), xmm0=XMM_A).regs[0], 0b1101)
            self.assertEqual(run(bytes.fromhex("0f50c0"), xmm0=XMM_B).regs[0], 0b0010)

    def test_movmskpd_rex_w_zero_extends(self):
        # 66 48 0f 50 c0  movmskpd rax, xmm0
        for run in RUNNERS:
            m = run(bytes.fromhex("66480f50c0"), xmm0=XMM_A, rax=(1 << 64) - 1)
            self.assertEqual(m.regs[0], 0b10)

    def test_movmsk_memory_source_refused(self):
        # 66 0f 50 00 / 0f 50 00  movmskpd/ps eax, [rax] is #UD.
        for code in ("660f5000", "0f5000"):
            with self.assertRaises(arith.ToolError):
                arith_run(bytes.fromhex(code), xmm0=XMM_A, rax=0x2000)
            with self.assertRaises(stack.ToolError):
                stack_run(bytes.fromhex(code), xmm0=XMM_A, regs={0: 0x2000})

    def test_movmsk_f2_f3_mandatory_prefix_refused(self):
        for module in (arith, stack):
            for code in ("f30f50c0", "f20f50c0", "66f30f50c0", "66f20f50c0"):
                with self.assertRaises(module.ToolError, msg=code):
                    module.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
            # F3 before 66: 66 is closest to the opcode, so this is
            # movmskpd and still decodes.
            form = module.decode(bytes.fromhex("f3660f50c0") + b"\x90" * 8, 0x1000)
            self.assertEqual(form["op"], 0x0f50)


class PorTest(unittest.TestCase):
    def test_por_xmm_control(self):
        # 66 0f eb c1  por xmm0, xmm1
        for run in RUNNERS:
            m = run(bytes.fromhex("660febc1"), xmm0=0x0f0f, xmm1=0xf0f0 << 64)
            self.assertEqual(m.xmm[0], 0x0f0f | (0xf0f0 << 64))

    def test_por_without_66_refused(self):
        # 0f eb c1 is MMX por mm0, mm1 (64-bit), not por xmm0, xmm1;
        # 66 f3 0f eb c1 has F3 as the mandatory prefix.
        for module in (arith, stack):
            for code in ("0febc1", "f30febc1", "66f30febc1"):
                with self.assertRaises(module.ToolError, msg=code):
                    module.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
            form = module.decode(bytes.fromhex("f3660febc1") + b"\x90" * 8, 0x1000)
            self.assertEqual(form["op"], 0x0feb)

    def test_stack_por_m128_alignment(self):
        base = 0x2000_0000
        mem = (0x1234).to_bytes(16, "little")
        # 66 0f eb 00  por xmm0, [rax]
        m = stack_run(bytes.fromhex("660feb00"), xmm0=1, regs={0: base},
                      mem_at=base, mem=mem)
        self.assertEqual(m.xmm[0], 0x1235)
        with self.assertRaises(stack.ToolError):
            stack_run(bytes.fromhex("660feb00"), xmm0=1, regs={0: base + 1},
                      mem_at=base, mem=mem)


if __name__ == "__main__":
    unittest.main()
