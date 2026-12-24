import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, value, count, unsupported=("cf", "of", "sf", "zf", "pf")):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = value
    machine.unsupported_flags = set(unsupported)
    machine.step(x86_115.Insn(0, 3, op, ("r", x86_115.RBX), ("i", count), width=width))
    return machine


class X86ShiftFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None):
        m = run(op, width, value, count)
        self.assertEqual(m.regs[x86_115.RBX] & ((1 << (8 * width)) - 1), result)
        self.assertEqual(m.cf, cf)
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertNotIn("pf", m.unsupported_flags)
        self.assertEqual(m.pf, bin(result & 0xFF).count("1") % 2 == 0)
        if of is not None:
            self.assertEqual(m.of, of)
            self.assertNotIn("of", m.unsupported_flags)

    def test_count_one_cf_of(self):
        self.check("shl", 1, 0x81, 1, 0x02, True, True)   # OF = MSB(result) xor CF
        self.check("shl", 4, 0x40000000, 1, 0x80000000, False, True)
        self.check("shl", 8, 1 << 63, 1, 0, True, True)
        self.check("shr", 1, 0x81, 1, 0x40, True, True)   # OF = MSB(original)
        self.check("shr", 2, 0x0001, 1, 0x0000, True, False)
        self.check("sar", 1, 0x81, 1, 0xC0, True, False)  # OF = 0
        self.check("sar", 8, (1 << 64) - 2, 1, (1 << 64) - 1, False, False)

    def test_cf_above_count_one_of_undefined(self):
        for op, width, value, count, result, cf in (
            ("shl", 1, 0x40, 2, 0x00, True),
            ("shl", 1, 0xFF, 8, 0x00, True),    # last bit out is original bit 0
            ("shl", 1, 0xFF, 9, 0x00, False),   # shifted past the width
            ("shr", 1, 0x80, 8, 0x00, True),
            ("shr", 1, 0xFF, 9, 0x00, False),
            ("sar", 1, 0x80, 8, 0xFF, True),    # sign bit is last out
            ("sar", 2, 0x8000, 31, 0xFFFF, True),
            ("sar", 4, 0x7FFFFFFF, 31, 0x00000000, True),
        ):
            m = run(op, width, value, count)
            self.assertEqual(m.regs[x86_115.RBX] & ((1 << (8 * width)) - 1), result, (op, count))
            self.assertEqual(m.cf, cf, (op, count))
            self.assertNotIn("cf", m.unsupported_flags)
            self.assertIn("of", m.unsupported_flags)  # undefined above count 1

    def test_condition_reads_cf_and_of_after_shift(self):
        m = run("shl", 1, 0x81, 1)
        self.assertTrue(m.condition(0x2))  # jc
        self.assertTrue(m.condition(0x0))  # jo

    def test_zero_count_preserves_flags_and_marking(self):
        m = run("shr", 1, 0x81, 0)
        self.assertEqual(m.regs[x86_115.RBX] & 0xFF, 0x81)
        self.assertEqual(m.unsupported_flags, {"cf", "of", "sf", "zf", "pf"})


if __name__ == "__main__":
    unittest.main()
