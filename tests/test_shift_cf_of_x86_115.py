import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, value, count, cf=False, of=False, unsupported=()):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = value
    machine.cf, machine.of = cf, of
    machine.unsupported_flags = set(unsupported)
    machine.step(x86_115.Insn(0, 3, op, ("r", x86_115.RBX), ("i", count), width=width))
    return machine


class X86ShiftFlagTests(unittest.TestCase):
    """SHL/SHR/SAR with a nonzero masked count define CF as the last
    bit shifted out, and OF for a count of 1 (SHL: MSB(result) xor CF,
    SHR: MSB(original), SAR: 0). OF is undefined above 1 and AF is
    undefined for every nonzero count. A zero count leaves flags alone.
    """

    def check(self, op, width, value, count, result, cf, of=None):
        m = run(op, width, value, count, unsupported=("cf", "of"))
        mask = (1 << (8 * width)) - 1
        self.assertEqual(m.regs[x86_115.RBX] & mask, result)
        self.assertEqual(m.cf, cf)
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertIn("af", m.unsupported_flags)
        if of is None:
            self.assertIn("of", m.unsupported_flags)
        else:
            self.assertEqual(m.of, of)
            self.assertNotIn("of", m.unsupported_flags)
        return m

    def test_count_one_cf_and_of(self):
        self.check("shl", 8, 1 << 63, 1, 0, True, True)
        self.check("shl", 8, 1 << 62, 1, 1 << 63, False, True)
        self.check("shl", 1, 0x40, 1, 0x80, False, True)
        self.check("shr", 8, (1 << 63) | 1, 1, 1 << 62, True, True)
        self.check("shr", 4, 1, 1, 0, True, False)
        self.check("sar", 8, (1 << 63) | 1, 1, 0xC000000000000000, True, False)
        self.check("sar", 2, 0xFFFE, 1, 0xFFFF, False, False)

    def test_count_above_one_cf_defined_of_undefined(self):
        self.check("shl", 4, 0x80000000, 4, 0, False)
        self.check("shl", 1, 0xFF, 8, 0, True)
        self.check("shl", 1, 0xFF, 9, 0, False)
        self.check("shr", 4, 0x8, 4, 0, True)
        self.check("shr", 1, 0xFF, 8, 0, True)
        self.check("shr", 1, 0xFF, 9, 0, False)
        self.check("sar", 1, 0x80, 7, 0xFF, False)
        self.check("sar", 1, 0x80, 31, 0xFF, True)
        self.check("sar", 1, 0x7F, 31, 0, False)

    def test_condition_reads_cf_and_of_after_shift(self):
        m = run("shl", 8, 1 << 63, 1, unsupported=("cf", "of"))
        self.assertTrue(m.condition(0x2))  # jc
        self.assertTrue(m.condition(0x0))  # jo

    def test_zero_count_preserves_flags_and_marking(self):
        for count in (0, 32):
            m = run("shl", 4, 0x80000000, count, cf=True, of=True,
                    unsupported=("cf", "of"))
            self.assertTrue(m.cf and m.of)
            self.assertEqual(m.unsupported_flags, {"cf", "of"})


if __name__ == "__main__":
    unittest.main()
