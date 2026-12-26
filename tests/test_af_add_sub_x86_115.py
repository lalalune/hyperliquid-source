import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def machine():
    m = x86_115.Machine(None)
    m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
    m.unsupported_flags = {"cf", "of", "zf", "sf", "pf", "af"}
    return m


def step(m, op, a=("r", x86_115.RBX), b=("i", 0), width=1):
    m.step(x86_115.Insn(0, 1, op, a, b, width=width))
    return m


class AfAddSubTests(unittest.TestCase):
    """AF is defined for add/adc/sub/sbb/cmp/inc/dec/neg (and the
    cmps/scas/cmpxchg/xadd paths through add_sub): carry or borrow
    out of bit 3. LAHF/PUSHF after such an op must read the modeled
    AF instead of halting on a poisoned flag."""

    def check(self, op, left, right, af, width=1, cf=False):
        m = machine()
        m.regs[x86_115.RBX] = left
        m.cf = cf
        if op in ("inc", "dec", "adc", "sbb"):
            # inc/dec preserve and adc/sbb consume CF: concrete CF input.
            m.unsupported_flags.discard("cf")
        if op in ("inc", "dec", "neg"):
            step(m, op, width=width)
        else:
            step(m, op, b=("i", right), width=width)
        self.assertEqual(m.af, af, (op, hex(left), hex(right)))
        self.assertNotIn("af", m.unsupported_flags)
        step(m, "lahf")
        self.assertEqual(bool(m.regs[x86_115.RAX] >> 8 & 0x10), af)
        step(m, "pushf", width=8)
        pushed = m.memory.read(m.regs[x86_115.RSP], 8)
        self.assertEqual(bool(pushed & 0x10), af)
        return m

    def test_add_af(self):
        self.check("add", 0x0F, 0x01, True)
        self.check("add", 0x0E, 0x01, False)
        self.check("add", 0xFF, 0x01, True)
        self.check("add", 0x10, 0x10, False)

    def test_sub_cmp_af(self):
        self.check("sub", 0x10, 0x01, True)
        self.check("sub", 0x11, 0x01, False)
        self.check("cmp", 0x00, 0x01, True)

    def test_adc_sbb_af_includes_carry(self):
        self.check("adc", 0x0F, 0x00, True, cf=True)
        self.check("adc", 0x0F, 0x00, False, cf=False)
        self.check("sbb", 0x10, 0x00, True, cf=True)
        self.check("sbb", 0x10, 0x00, False, cf=False)

    def test_inc_dec_neg_af(self):
        self.check("inc", 0x0F, 0, True)
        self.check("inc", 0x10, 0, False)
        self.check("dec", 0x10, 0, True)
        self.check("dec", 0x11, 0, False)
        self.check("neg", 0x01, 0, True)
        self.check("neg", 0x00, 0, False)

    def test_wider_widths_af_is_bit3(self):
        self.check("add", 0x000F, 0x0001, True, width=2)
        self.check("add", 0x00F0, 0x0010, False, width=2)
        self.check("sub", 0x1000, 0x0001, True, width=4)
        self.check("add", 0x0F, 0x01, True, width=8)

    def test_logic_af_still_undefined(self):
        m = machine()
        m.regs[x86_115.RBX] = 0xFF
        step(m, "and", b=("i", 0x0F))
        self.assertIn("af", m.unsupported_flags)
        with self.assertRaises(x86_115.Halt):
            step(m, "lahf")


if __name__ == "__main__":
    unittest.main()
