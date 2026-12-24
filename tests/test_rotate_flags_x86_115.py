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


class X86RotateFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None):
        m = run(op, width, value, count, unsupported=("cf", "of"))
        mask = (1 << (8 * width)) - 1
        self.assertEqual(m.regs[x86_115.RBX] & mask, result)
        self.assertEqual(m.cf, cf)
        self.assertNotIn("cf", m.unsupported_flags)
        if of is not None:
            self.assertEqual(m.of, of)
            self.assertNotIn("of", m.unsupported_flags)

    def test_rol_ror_count_one(self):
        self.check("rol", 1, 0x81, 1, 0x03, True, True)
        self.check("rol", 4, 0x80000000, 1, 0x00000001, True, True)
        self.check("rol", 8, 1 << 63, 1, 1, True, True)
        self.check("ror", 1, 0x01, 1, 0x80, True, True)
        self.check("ror", 2, 0x0001, 1, 0x8000, True, True)
        self.check("ror", 8, 1, 1, 1 << 63, True, True)

    def test_full_turn_sets_cf_of_undefined_above_one(self):
        m = run("rol", 1, 0x81, 8, unsupported=("cf", "of"))
        self.assertEqual(m.regs[x86_115.RBX] & 0xFF, 0x81)
        self.assertTrue(m.cf)
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertIn("of", m.unsupported_flags)

    def test_condition_reads_cf_after_rotate(self):
        m = run("rol", 1, 0x81, 1, unsupported=("cf", "of"))
        self.assertTrue(m.condition(0x2))  # jc: cc 2 = below/carry
        self.assertTrue(m.condition(0x0))  # jo

    def test_zero_count_preserves_flags_and_marking(self):
        for count in (0, 32):
            m = run("ror", 1, 0x81, count, cf=True, of=True, unsupported=("cf", "of"))
            self.assertEqual(m.regs[x86_115.RBX] & 0xFF, 0x81)
            self.assertTrue(m.cf and m.of)
            self.assertEqual(m.unsupported_flags, {"cf", "of"})


if __name__ == "__main__":
    unittest.main()
