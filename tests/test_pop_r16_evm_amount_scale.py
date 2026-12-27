import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as evm  # noqa: E402


def machine():
    m = evm.Machine.__new__(evm.Machine)
    m.img, m.slots, m.code, m.seen = None, {}, {}, set()
    m.reset()
    return m


class PopR16Tests(unittest.TestCase):
    def test_pop_r16_moves_rsp_by_two_and_preserves_upper(self):
        m = machine()
        rsp = evm.RAM_BASE + 0x8000
        m.regs[0] = 0xAAAAAAAAAAAAAAAA
        m.known[0] = evm.MASK
        m.regs[evm.RSP] = rsp
        m.store(rsp, 2, 0x1234)
        m.i_pop([("r", 0, 2)])  # pop ax
        self.assertEqual(m.regs[evm.RSP], rsp + 2)
        self.assertEqual(m.regs[0], 0xAAAAAAAAAAAA1234)

    def test_pop_sp_r16_loaded_value_wins(self):
        m = machine()
        rsp = evm.RAM_BASE + 0x8000
        m.regs[evm.RSP] = rsp
        m.store(rsp, 2, 0x1234)
        m.i_pop([("r", evm.RSP, 2)])  # pop sp
        self.assertEqual(m.regs[evm.RSP], (rsp & ~0xFFFF) | 0x1234)

    def test_pop_r64_unchanged(self):
        m = machine()
        rsp = evm.RAM_BASE + 0x8000
        m.regs[evm.RSP] = rsp
        m.store(rsp, 8, 0x1122334455667788)
        m.i_pop([("r", 0, 8)])  # pop rax
        self.assertEqual(m.regs[evm.RSP], rsp + 8)
        self.assertEqual(m.regs[0], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
