import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_arith_exp_bitwise115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class Xchg90RexBTests(unittest.TestCase):
    def make_machine(self, code, rax, r8):
        cls = getattr(target, "Machine", None) or getattr(target, "Patched")
        m = cls.__new__(cls)
        m.image = FakeImage(code)
        m.cache = {}
        m.icache = {}
        m.override = {}
        m.seen = set()
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.regions = []
        m.stubs = {}
        m.words = {}
        m.steps = 0
        m.writes = 0
        m.stops = set()
        m.calls = []
        m.regs[0] = rax
        m.regs[8] = r8
        m.zf = m.sf = m.cf = m.of = m.pf = False
        return m

    def test_rex_b_90_executes_xchg_r8_rax_and_plain_90_is_nop(self):
        # 41 90 = xchg r8d, eax (swaps low 32 bits and zero-extends both to 64 bits)
        m = self.make_machine(b"\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m.step(m.image.base)
        self.assertEqual(m.regs[0], 0x0000_0000_CCCC_DDDD)
        self.assertEqual(m.regs[8], 0x0000_0000_AAAA_BBBB)

        # 49 90 = xchg r8, rax (swaps full 64 bits)
        m2 = self.make_machine(b"\x49\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m2.step(m2.image.base)
        self.assertEqual(m2.regs[0], 0x3333_4444_CCCC_DDDD)
        self.assertEqual(m2.regs[8], 0x1111_2222_AAAA_BBBB)

        # 66 41 90 = xchg r8w, ax (swaps low 16 bits, preserves upper 48 bits)
        m3 = self.make_machine(b"\x66\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        m3.step(m3.image.base)
        self.assertEqual(m3.regs[0], 0x1111_2222_AAAA_DDDD)
        self.assertEqual(m3.regs[8], 0x3333_4444_CCCC_BBBB)

        # 90 and 48 90 remain true NOPs (do not clobber upper 32 bits of rax)
        m4 = self.make_machine(b"\x90\x48\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        nxt = m4.step(m4.image.base)
        m4.step(nxt)
        self.assertEqual(m4.regs[0], 0x1111_2222_AAAA_BBBB)
        self.assertEqual(m4.regs[8], 0x3333_4444_CCCC_DDDD)


if __name__ == "__main__":
    unittest.main()
