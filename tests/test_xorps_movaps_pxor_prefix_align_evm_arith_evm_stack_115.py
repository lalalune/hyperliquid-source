#!/usr/bin/env python3
"""SSE logical/movaps mandatory-prefix and m128 alignment guards (#115).

Intel SDM: 0F 54/55/56/57 are ANDPS/ANDNPS/ORPS/XORPS and 66 0F
54/55/56/57 the PD forms; 0F 28/29 are MOVAPS and 66 0F 28/29
MOVAPD.  F2/F3 as the mandatory prefix (closest to the opcode) is
#UD for all of them, and the m128 forms fault on a misaligned
operand.  66 0F 6C is PUNPCKHQDQ xmm and 66 0F EF is PXOR xmm; the
plain encodings are the 64-bit MMX forms.  Both tools previously
evaluated the F2/F3 forms, the plain MMX forms (arith: punpckhqdq
and pxor; stack: pxor register form via the base evaluator) as
128-bit xmm operations, and loaded xorps/movaps m128 unaligned.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_stack_memory_opcodes_115 as stack  # noqa: E402


class _Code:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def arith_run(code, xmm0=0, xmm1=0, regs=None, mem_at=None, mem=b""):
    cls = arith.XMachine
    m = cls.__new__(cls)
    m.image = _Code(code)
    m.cache, m.override, m.seen = {}, {}, set()
    m.regs, m.xmm, m.regions = [0] * 16, [0] * 16, []
    m.stubs, m.words, m.steps, m.writes = {}, {}, 0, set()
    m.stops, m.calls = set(), []
    if mem_at is not None:
        m.add_region(mem_at, 0x100)
        m.store(mem_at, len(mem), int.from_bytes(mem, "little"))
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.cf = m.of = m.zf = m.sf = m.pf = False
    m.step(m.image.base)
    return m


def stack_run(code, xmm0=0, xmm1=0, regs=None, mem_at=None, mem=b""):
    m = stack.Machine(_Code(code))
    if mem_at is not None:
        m.add_region(mem_at, 0x100)
        m.store(mem_at, len(mem), int.from_bytes(mem, "little"))
    m.xmm[0], m.xmm[1] = xmm0, xmm1
    for r, v in (regs or {}).items():
        m.regs[r] = v
    m.step(0x1000)
    return m


RUNNERS = (arith_run, stack_run)
MEM = (0x1234).to_bytes(16, "little")
BASE = 0x2000_0000


class PrefixGuardTest(unittest.TestCase):
    def test_xorps_movaps_f2_f3_refused_both(self):
        for module in (arith, stack):
            for code in ("f30f57c1", "f20f57c1", "66f30f57c1",
                         "f30f28c1", "f20f29c1", "66f20f28c1"):
                with self.assertRaises(module.ToolError, msg=code):
                    module.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
            # F3 before 66: 66 is closest, so xorpd/movapd decode.
            for code in ("f3660f57c1", "f3660f28c1", "0f57c1", "660f57c1"):
                form = module.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
                self.assertIn(form["op"], (0x0f57, 0x0f28))

    def test_pxor_without_66_refused_both(self):
        for module in (arith, stack):
            for code in ("0fefc1", "f30fefc1", "66f30fefc1"):
                with self.assertRaises(module.ToolError, msg=code):
                    module.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
            form = module.decode(bytes.fromhex("f3660fefc1") + b"\x90" * 8, 0x1000)
            self.assertEqual(form["op"], 0x0fef)

    def test_arith_andps_family_and_punpckhqdq_prefixes(self):
        for code in ("f30f54c1", "f20f55c1", "66f30f56c1",
                     "0f6cc1", "f30f6cc1", "66f20f6cc1"):
            with self.assertRaises(arith.ToolError, msg=code):
                arith.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
        for code, op in (("0f54c1", 0x0f54), ("660f56c1", 0x0f56),
                         ("f3660f6cc1", 0x0f6c)):
            form = arith.decode(bytes.fromhex(code) + b"\x90" * 8, 0x1000)
            self.assertEqual(form["op"], op)


class AlignAndControlTest(unittest.TestCase):
    def test_xorps_movaps_m128_alignment_both(self):
        # 0f 57 00 xorps xmm0, [rax]; 0f 28 00 movaps xmm0, [rax]
        for run in RUNNERS:
            m = run(bytes.fromhex("0f5700"), xmm0=1, regs={0: BASE},
                    mem_at=BASE, mem=MEM)
            self.assertEqual(m.xmm[0], 0x1235)
            m = run(bytes.fromhex("660f2800"), xmm0=1, regs={0: BASE},
                    mem_at=BASE, mem=MEM)
            self.assertEqual(m.xmm[0], 0x1234)
            for code in ("0f5700", "660f5700", "0f2800", "660f2800"):
                with self.assertRaises((arith.ToolError, stack.ToolError), msg=code):
                    run(bytes.fromhex(code), xmm0=1, regs={0: BASE + 1},
                        mem_at=BASE, mem=MEM)

    def test_movaps_store_m128_alignment_both(self):
        # 0f 29 00 movaps [rax], xmm0; 66 0f 29 00 movapd store.
        for run in RUNNERS:
            m = run(bytes.fromhex("0f2900"), xmm0=0x1234, regs={0: BASE},
                    mem_at=BASE, mem=MEM)
            self.assertEqual(m.load(BASE, 16), 0x1234)
            for code in ("0f2900", "660f2900"):
                with self.assertRaises((arith.ToolError, stack.ToolError), msg=code):
                    run(bytes.fromhex(code), xmm0=0x1234, regs={0: BASE + 1},
                        mem_at=BASE, mem=MEM)

    def test_arith_aligned_m128_loads_misaligned(self):
        # andps/andnps/orps, punpckhqdq and pxor m128 loads fault too.
        for code in ("0f5400", "0f5500", "0f5600", "660f6c00", "660fef00"):
            with self.assertRaises(arith.ToolError, msg=code):
                arith_run(bytes.fromhex(code), xmm0=1, regs={0: BASE + 1},
                          mem_at=BASE, mem=MEM)
            m = arith_run(bytes.fromhex(code), xmm0=0xFFFF, regs={0: BASE},
                          mem_at=BASE, mem=MEM)

    def test_register_controls_both(self):
        for run in RUNNERS:
            m = run(bytes.fromhex("0f57c1"), xmm0=0x0f0f, xmm1=0xf0f0)
            self.assertEqual(m.xmm[0], 0xffff)
            m = run(bytes.fromhex("660fefc1"), xmm0=0x0f0f, xmm1=0xf0f0)
            self.assertEqual(m.xmm[0], 0xffff)
            m = run(bytes.fromhex("660f28c1"), xmm0=1, xmm1=0x1234)
            self.assertEqual(m.xmm[0], 0x1234)

    def test_arith_andps_punpckhqdq_controls(self):
        m = arith_run(bytes.fromhex("0f54c1"), xmm0=0x0ff0, xmm1=0x0f0f)
        self.assertEqual(m.xmm[0], 0x0f00)
        # 66 0f 6c c1 punpckhqdq xmm0, xmm1: high qwords interleave.
        m = arith_run(bytes.fromhex("660f6cc1"),
                      xmm0=(0xaaaa << 64) | 1, xmm1=(0xbbbb << 64) | 2)
        self.assertEqual(m.xmm[0], (0xbbbb << 64) | 0xaaaa)


if __name__ == "__main__":
    unittest.main()
