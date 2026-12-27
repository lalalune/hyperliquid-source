"""Regression: SHLD count is masked to 5 bits even at 64-bit width.

Intel SDM SHLD: the count is masked to 5 bits (0..31) regardless of
operand size.  CL=32 is a no-op preserving destination and flags;
CL=33 shifts by 1.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_log_opcodes_115 as t  # noqa: E402

RAX, RDX = 0x8000000000000001, 0x1122334455667788


def run(cl):
    code = bytes.fromhex("480fa5c2")  # shld rdx, rax, cl
    mach = t.Machine.__new__(t.Machine)
    mach.image = types.SimpleNamespace(code=lambda va, n: (code + b"\x90" * 32)[:n])
    mach.override = {}
    mach.cache = {}
    mach.regs = [RAX, cl, RDX] + [0] * 13
    mach.xmm = [0] * 16
    mach.regions = []
    mach.words = {}
    mach.zf = mach.sf = mach.cf = mach.pf = mach.of = True
    mach.step(0)
    return mach


class ShldCountMask(unittest.TestCase):
    def test_cl32_is_noop(self):
        mach = run(32)
        self.assertEqual(mach.regs[2], RDX)
        self.assertTrue(mach.cf and mach.zf and mach.sf and mach.of and mach.pf)

    def test_cl33_shifts_by_one(self):
        mach = run(33)
        self.assertEqual(mach.regs[2], ((RDX << 1) | (RAX >> 63)) & ((1 << 64) - 1))
        self.assertFalse(mach.cf)  # old rdx bit 63 = 0


if __name__ == "__main__":
    unittest.main()
