import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, value, count):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = value
    machine.unsupported_flags = {"cf", "of"}
    machine.step(x86_115.Insn(0, 3, op, ("r", x86_115.RBX), ("i", count), width=width))
    return machine


class X86RotateFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None):
        m = run(op, width, value, count)
        self.assertEqual(m.regs[x86_115.RBX] & ((1 << (8 * width)) - 1), result)
        self.assertEqual(m.cf, cf)
        self.assertNotIn("cf", m.unsupported_flags)
        if of is not None:
            self.assertEqual(m.of, of)
            self.assertNotIn("of", m.unsupported_flags)
        else:
            self.assertIn("of", m.unsupported_flags)  # undefined above count 1

    def test_count_one_cf_of(self):
        self.check("rol", 1, 0x81, 1, 0x03, True, True)    # OF = MSB(result) xor CF
        self.check("rol", 4, 0x40000000, 1, 0x80000000, False, True)
        self.check("ror", 1, 0x81, 1, 0xC0, True, False)   # OF = MSB xor second MSB
        self.check("ror", 2, 0x0001, 1, 0x8000, True, True)
        self.check("ror", 8, 2, 1, 1, False, False)

    def test_cf_above_count_one(self):
        self.check("rol", 1, 0x81, 8, 0x81, True)   # full turn: CF = LSB of result
        self.check("ror", 1, 0x81, 8, 0x81, True)   # full turn: CF = MSB of result
        self.check("rol", 2, 0x8001, 17, 0x0003, True)
        self.check("ror", 4, 0x00000001, 2, 0x40000000, False)

    def test_zero_count_preserves_marking(self):
        for op in ("rol", "ror"):
            m = run(op, 1, 0x81, 0)
            self.assertEqual(m.regs[x86_115.RBX] & 0xFF, 0x81)
            self.assertEqual(m.unsupported_flags, {"cf", "of"})

    def test_condition_reads_cf_after_rotate(self):
        self.assertTrue(run("rol", 1, 0x81, 1).condition(0x2))  # jc
        self.assertTrue(run("ror", 1, 0x01, 1).condition(0x2))  # jc


if __name__ == "__main__":
    unittest.main()
