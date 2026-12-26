import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (qty_map_entry_115, quantities_price_map_115)


class Memory:
    def __init__(self, value=0):
        self.value = value

    def read(self, address, size):
        return self.value

    def write(self, address, size, value):
        self.value = value


def machine(module):
    m = module.Machine.__new__(module.Machine)
    m.regs = [0] * 16
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = m.df = False
    m.memory = Memory()
    m.regs[module.RSP] = 0x1000
    return m


def row(op, width=8):
    return types.SimpleNamespace(op=op, width=width, va=0, next=0)


class AfDfFlagTests(unittest.TestCase):
    def test_add_sub_sets_af_on_nibble_carry_and_borrow(self):
        for module in MODULES:
            m = machine(module)
            # Carry out of bit 3 sets AF; no nibble carry clears it.
            self.assertEqual(m.add_sub(0x0F, 0x01, 0, 4, False), 0x10)
            self.assertTrue(m.af)
            self.assertEqual(m.add_sub(0x0E, 0x01, 0, 4, False), 0x0F)
            self.assertFalse(m.af)
            # Borrow into bit 3 sets AF; the ADC carry input counts too.
            self.assertEqual(m.add_sub(0x10, 0x01, 0, 4, True), 0x0F)
            self.assertTrue(m.af)
            self.assertEqual(m.add_sub(0x0F, 0x00, 1, 4, False), 0x10)
            self.assertTrue(m.af)
            self.assertEqual(m.add_sub(0x10, 0x00, 1, 4, True), 0x0F)
            self.assertTrue(m.af)

    def test_pushf_reports_af_and_df(self):
        for module in MODULES:
            m = machine(module)
            m.add_sub(0x0F, 0x01, 0, 4, False)
            m.df = True
            m.step(row("pushf"))
            self.assertTrue(m.memory.value >> 4 & 1)
            self.assertTrue(m.memory.value >> 10 & 1)

    def test_popf_loads_af_and_df_and_pushf_round_trips(self):
        for module in MODULES:
            m = machine(module)
            m.memory.value = (1 << 10) | (1 << 4)
            m.step(row("popf"))
            self.assertTrue(m.af)
            self.assertTrue(m.df)
            m.step(row("pushf"))
            self.assertTrue(m.memory.value >> 4 & 1)
            self.assertTrue(m.memory.value >> 10 & 1)
            m.memory.value = 0
            m.step(row("popf"))
            self.assertFalse(m.af)
            self.assertFalse(m.df)


if __name__ == "__main__":
    unittest.main()
