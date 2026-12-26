"""Regression: SHLD/SHRD count is masked to 5 bits even at 64-bit width.

Intel SDM SHLD/SHRD: the count is masked to 5 bits (0..31) regardless of
operand size, unlike SHL/SHR which mask to 6 bits in 64-bit mode.  A count
of 32 is therefore a no-op that preserves the destination and the flags,
and a count of 33 shifts by 1.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_arith_opcodes_115 as t  # noqa: E402

RAX, RDX = 0x1122334455667788, 0x8000000000000000


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


def run(code, rcx=0):
    cls = getattr(t, "Machine", None) or t.XMachine
    m = cls.__new__(cls)
    m.image = FakeImage(code)
    m.cache = {}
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
    m.regs[0] = RAX
    m.regs[1] = rcx
    m.regs[2] = RDX
    m.cf = m.of = m.zf = m.sf = m.pf = True
    m.step(m.image.base)
    return m


class ShldShrdCountMask(unittest.TestCase):
    def test_shld_imm32_is_noop(self):
        m = run(b"\x48\x0f\xa4\xd0\x20")  # shld rax, rdx, 32
        self.assertEqual(m.regs[0], RAX)
        self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_shrd_imm33_shifts_by_one(self):
        m = run(b"\x48\x0f\xac\xd0\x21")  # shrd rax, rdx, 33
        self.assertEqual(m.regs[0], (RAX >> 1) | ((RDX & 1) << 63))
        self.assertFalse(m.cf)
        self.assertFalse(m.sf)
        self.assertFalse(m.zf)

    def test_shrd_cl32_is_noop(self):
        m = run(b"\x48\x0f\xad\xd0", rcx=32)  # shrd rax, rdx, cl
        self.assertEqual(m.regs[0], RAX)
        self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)


if __name__ == "__main__":
    unittest.main()
