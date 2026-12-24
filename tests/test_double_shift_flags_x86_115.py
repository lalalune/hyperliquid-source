import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, dest, source, count, unsupported=("cf", "of", "sf", "zf", "pf")):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = dest
    machine.regs[x86_115.RSI] = source
    machine.unsupported_flags = set(unsupported)
    machine.step(x86_115.Insn(0, 4, op, ("r", x86_115.RBX), ("r", x86_115.RSI),
                              width=width, target=count))
    return machine


class X86DoubleShiftFlagTests(unittest.TestCase):
    def check(self, op, width, dest, source, count, result, cf, of=None):
        m = run(op, width, dest, source, count)
        self.assertEqual(m.regs[x86_115.RBX] & ((1 << (8 * width)) - 1), result)
        self.assertEqual(m.cf, cf)
        self.assertEqual(m.sf, bool(result & (1 << (8 * width - 1))))
        self.assertEqual(m.zf, result == 0)
        self.assertEqual(m.pf, bin(result & 0xFF).count("1") % 2 == 0)
        for flag in ("cf", "sf", "zf", "pf"):
            self.assertNotIn(flag, m.unsupported_flags)
        if of is not None:
            self.assertEqual(m.of, of)
            self.assertNotIn("of", m.unsupported_flags)

    def test_count_one_cf_of(self):
        self.check("shld", 4, 0x80000000, 0x80000000, 1, 0x00000001, True, True)
        self.check("shld", 8, 1 << 62, 0, 1, 1 << 63, False, True)
        self.check("shrd", 4, 0x00000001, 0x00000001, 1, 0x80000000, True, True)
        self.check("shrd", 8, 0, 1, 1, 1 << 63, False, True)

    def test_cf_above_count_one_of_undefined(self):
        self.check("shld", 4, 0x40000000, 0xFFFFFFFF, 2, 0x00000003, True)
        self.check("shrd", 4, 0x00000002, 0, 2, 0x00000000, True)
        self.check("shld", 8, 1, (1 << 64) - 1, 63, (1 << 64) - 1, False)
        m = run("shld", 4, 0x40000000, 0xFFFFFFFF, 2)
        self.assertIn("of", m.unsupported_flags)  # undefined above count 1

    def test_condition_reads_cf_after_double_shift(self):
        m = run("shld", 4, 0x80000000, 0, 1)
        self.assertTrue(m.condition(0x2))  # jc
        self.assertTrue(m.condition(0x0))  # jo

    def test_zero_count_preserves_flags_and_marking(self):
        m = run("shrd", 4, 0x12345678, 0xFFFFFFFF, 0)
        self.assertEqual(m.regs[x86_115.RBX] & 0xFFFFFFFF, 0x12345678)
        self.assertEqual(m.unsupported_flags, {"cf", "of", "sf", "zf", "pf"})


if __name__ == "__main__":
    unittest.main()
