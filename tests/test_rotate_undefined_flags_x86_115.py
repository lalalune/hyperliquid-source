import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, value, count):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = value
    # Every status flag starts modeled, so any flag the rotate leaves
    # undefined must show up in unsupported_flags afterwards.
    machine.cf = machine.of = False
    machine.sf = machine.zf = machine.pf = machine.af = True
    machine.unsupported_flags = set()
    machine.step(x86_115.Insn(0, 3, op, ("r", x86_115.RBX), ("i", count),
                              width=width))
    return machine


class RotateUndefinedFlagTests(unittest.TestCase):
    def test_rotates_poison_undefined_status_flags(self):
        # ROL/ROR/RCL/RCR define CF (and OF for a masked count of 1);
        # SF/ZF/AF/PF are undefined and must not stay readable as the
        # stale pre-instruction values.
        for op in ("rol", "ror", "rcl", "rcr"):
            for count in (1, 2):
                m = run(op, 4, 0x40000000, count)
                self.assertTrue(
                    {"sf", "zf", "pf", "af"} <= m.unsupported_flags,
                    (op, count, m.unsupported_flags))
                self.assertNotIn("cf", m.unsupported_flags, (op, count))
                if count == 1:
                    self.assertNotIn("of", m.unsupported_flags, (op, count))
                else:
                    self.assertIn("of", m.unsupported_flags, (op, count))

    def test_condition_refuses_stale_flags_after_rotate(self):
        m = run("rol", 4, 0x40000000, 2)  # rol eax, 2
        self.assertEqual(m.regs[x86_115.RBX] & 0xFFFFFFFF, 1)
        self.assertTrue(m.condition(0x2))  # jc still reads defined CF
        for cc in (0x4, 0x8, 0xA):  # je, js, jp read undefined flags
            with self.assertRaises(x86_115.Halt, msg=hex(cc)):
                m.condition(cc)

    def test_zero_masked_count_preserves_flags(self):
        # A masked count of 0 affects no flags at all.
        for op in ("rol", "ror", "rcl", "rcr"):
            for count in (0, 32):
                m = run(op, 1, 0x81, count)
                self.assertEqual(m.unsupported_flags, set(), (op, count))
                self.assertTrue(m.sf and m.zf and m.pf and m.af)


if __name__ == "__main__":
    unittest.main()
