import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def machine(value=0x1122334455667788):
    m = mod.Machine([], None, {})
    m.pc = 0
    m.setreg(mod.RSP, mod.STACK_TOP)
    m.store(mod.STACK_TOP, 8, value)
    return m


class PopRspTests(unittest.TestCase):
    def test_pop_rsp_ends_with_popped_value(self):
        m = machine()
        m.i_pop((("r", mod.RSP, 8),))
        self.assertEqual(m.regs[mod.RSP], 0x1122334455667788)
        self.assertEqual(m.known[mod.RSP], mod.MASK)

    def test_pop_other_register_still_advances_rsp(self):
        m = machine()
        m.i_pop((("r", mod.RAX, 8),))
        self.assertEqual(m.regs[mod.RAX], 0x1122334455667788)
        self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP + 8)


if __name__ == "__main__":
    unittest.main()
