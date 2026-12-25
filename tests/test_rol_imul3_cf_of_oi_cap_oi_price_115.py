"""rol count>width and imul3 CF/OF for oi_cap_predicate/oi_price_gate (#115)."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAP = load("oi_cap_predicate_115")
PRICE = load("oi_price_gate_115")


def machine(module):
    m = module.Machine.__new__(module.Machine)
    m.regs = [0] * 16
    m.cf = m.of = None  # sentinel: handler must set them
    m.zf = m.sf = m.pf = False
    return m


class RolCountTest(unittest.TestCase):
    def rol(self, value, count, width):
        m = machine(CAP)
        m.regs[CAP.RAX] = value
        m.regs[CAP.RCX] = count
        m.step(CAP.Insn(0, 1, "rol", ("r", CAP.RAX), ("r", CAP.RCX), width))
        return m

    def test_count_above_width_rotates_modulo_width(self):
        # Byte rol by 9 == rol by 1; count is masked to 5 bits, not to width.
        m = self.rol(0x81, 9, 1)
        self.assertEqual(m.regs[CAP.RAX] & 0xFF, 0x03)
        self.assertIs(m.cf, True)
        m = self.rol(0x8001, 17, 2)
        self.assertEqual(m.regs[CAP.RAX] & 0xFFFF, 0x0003)
        self.assertIs(m.cf, True)

    def test_full_turn_keeps_value_and_sets_cf_from_lsb(self):
        m = self.rol(0x81, 8, 1)
        self.assertEqual(m.regs[CAP.RAX] & 0xFF, 0x81)
        self.assertIs(m.cf, True)
        m = self.rol(0x80, 16, 2)
        self.assertEqual(m.regs[CAP.RAX] & 0xFFFF, 0x0080)
        self.assertIs(m.cf, False)

    def test_count_one_of(self):
        m = self.rol(0x40, 1, 1)
        self.assertEqual(m.regs[CAP.RAX] & 0xFF, 0x80)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, True)


class Imul3FlagsTest(unittest.TestCase):
    def imul3(self, module, left, target, width=4):
        m = machine(module)
        m.regs[module.RBX] = left
        m.step(module.Insn(0, 1, "imul3", ("r", module.RAX), ("r", module.RBX), width, target=target))
        return m

    def check(self, module):
        m = self.imul3(module, 0x40000000, 4)  # signed overflow
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 0)
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)
        m = self.imul3(module, 3, -2)
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 0xFFFFFFFA)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0xFFFFFFFF, -1)  # -1 * -1 fits signed
        self.assertEqual(m.regs[module.RAX] & 0xFFFFFFFF, 1)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0x80000000, 1)  # INT_MIN fits
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        m = self.imul3(module, 0x80000000, -1)  # INT_MIN * -1 overflows
        self.assertIs(m.cf, True)
        self.assertIs(m.of, True)

    def test_oi_cap_predicate(self):
        self.check(CAP)

    def test_oi_price_gate(self):
        self.check(PRICE)


if __name__ == "__main__":
    unittest.main()
