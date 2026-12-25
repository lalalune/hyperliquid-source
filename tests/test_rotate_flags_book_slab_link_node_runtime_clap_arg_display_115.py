import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

TOOLS = (book_slab_link_115, node_runtime_clap_arg_display_115)


def run(tool, op, width, value, count, cf=False, of=False, sf=False, zf=False, pf=False, cl=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = value
    machine.cf, machine.of, machine.sf, machine.zf, machine.pf = cf, of, sf, zf, pf
    if cl:
        machine.regs[tool.RCX] = count
        operand = ("r", tool.RCX)
    else:
        operand = ("i", count)
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), operand, width=width))
    return machine


class RotateFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None, cl=False):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op=op, width=width, value=value, count=count):
                machine = run(tool, op, width, value, count, cl=cl)
                mask = (1 << (8 * width)) - 1
                self.assertEqual(machine.regs[tool.RBX] & mask, result)
                self.assertEqual(machine.cf, cf)
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_rol_count_one(self):
        self.check("rol", 1, 0x81, 1, 0x03, True, True)
        self.check("rol", 1, 0x40, 1, 0x80, False, True)
        self.check("rol", 2, 0x8001, 1, 0x0003, True, True)
        self.check("rol", 4, 0x80000000, 1, 0x00000001, True, True)
        self.check("rol", 8, 1 << 63, 1, 1, True, True)

    def test_ror_count_one(self):
        self.check("ror", 1, 0x01, 1, 0x80, True, True)
        self.check("ror", 1, 0x02, 1, 0x01, False, False)
        self.check("ror", 2, 0x0001, 1, 0x8000, True, True)
        self.check("ror", 4, 0x00000001, 1, 0x80000000, True, True)
        self.check("ror", 8, 1, 1, 1 << 63, True, True)

    def test_carry_above_one_and_mask(self):
        self.check("rol", 1, 0xC0, 2, 0x03, True)
        self.check("ror", 1, 0x01, 2, 0x40, False)
        # Mask is 31 (63 qword), not bits - 1: full turns still set CF.
        self.check("rol", 1, 0x81, 8, 0x81, True)
        self.check("ror", 1, 0x01, 8, 0x01, False)
        self.check("rol", 2, 0x8001, 16, 0x8001, True)
        self.check("rol", 4, 0x00000003, 33, 0x00000006, False)
        self.check("ror", 8, 1 << 63, 65, 1 << 62, False)

    def test_cl_form(self):
        self.check("rol", 1, 0xC0, 2, 0x03, True, cl=True)
        self.check("ror", 8, 1, 65, 1 << 63, True, True, cl=True)

    def test_zero_count_and_sf_zf_pf(self):
        for tool in TOOLS:
            for op in ("rol", "ror"):
                for count in (0, 32):
                    with self.subTest(tool=tool.__name__, op=op, count=count):
                        m = run(tool, op, 1, 0x81, count, cf=True, of=True, sf=True, zf=True, pf=True)
                        self.assertEqual(m.regs[tool.RBX] & 0xFF, 0x81)
                        self.assertTrue(m.cf and m.of and m.sf and m.zf and m.pf)
            m = run(tool, "ror", 1, 0x00, 1, sf=True, zf=False, pf=True)
            self.assertTrue(m.sf)
            self.assertFalse(m.zf)
            self.assertTrue(m.pf)


if __name__ == "__main__":
    unittest.main()
