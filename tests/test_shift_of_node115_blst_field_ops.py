import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_blst_field_ops as target  # noqa: E402


class BlstFieldShiftOfTests(unittest.TestCase):
    def step_code(self, code, rax):
        m = target.Cpu.__new__(target.Cpu)
        m.code = bytes(code) + b"\x90" * 16
        m._cache = {}
        m.executed = set()
        m.steps = 0
        m.regs = [0] * 16
        m.regs[0] = rax
        m.rip = target.CODE_BASE
        m.cf = m.zf = m.sf = m.of = 0
        m.step()
        return m

    def test_1bit_shl_shr_sar_overflow_flag(self):
        m = self.step_code(b"\x48\xd1\xe0", 0x4000_0000_0000_0000)
        self.assertEqual((m.cf, m.of), (0, 1))
        self.assertTrue(m.cond(0))
        m = self.step_code(b"\x48\xd1\xe0", 0xC000_0000_0000_0000)
        self.assertEqual((m.cf, m.of), (1, 0))
        self.assertFalse(m.cond(0))
        m = self.step_code(b"\x48\xd1\xe0", 0x8000_0000_0000_0000)
        self.assertEqual((m.cf, m.of), (1, 1))
        m = self.step_code(b"\x48\xd1\xe8", 0x8000_0000_0000_0000)
        self.assertEqual((m.cf, m.of), (0, 1))
        self.assertTrue(m.cond(0))
        m = self.step_code(b"\x48\xd1\xe8", 0x7FFF_FFFF_FFFF_FFFF)
        self.assertEqual((m.cf, m.of), (1, 0))
        m = self.step_code(b"\x48\xd1\xf8", 0x8000_0000_0000_0001)
        self.assertEqual((m.cf, m.of), (1, 0))


if __name__ == "__main__":
    unittest.main()
