import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402


def machine(rsp):
    m = mod.Machine([], None, {})
    m.pc = 0
    m.setreg(mod.RSP, rsp)
    return m


class PopOutsideRamTests(unittest.TestCase):
    def test_pop_below_ram_refused(self):
        # rsp under the modeled RAM (e.g. poisoned/unset state reaching a
        # pop): the base handler indexes valid[lo+i] raw and dies with
        # IndexError instead of refusing with Unmodelled like
        # load/store/i_push do outside RAM.
        for rsp in (0, mod.RAM_BASE - 8, mod.RAM_BASE - 1):
            m = machine(rsp)
            with self.assertRaises(mod.Unmodelled):
                m.i_pop((("r", mod.RAX, 8),))

    def test_pop_above_ram_refused(self):
        for rsp in (mod.RAM_BASE + mod.RAM_SIZE - 4,
                    mod.RAM_BASE + mod.RAM_SIZE):
            m = machine(rsp)
            with self.assertRaises(mod.Unmodelled):
                m.i_pop((("r", mod.RAX, 8),))

    def test_pop_inside_ram_unchanged(self):
        m = machine(mod.STACK_TOP)
        m.store(mod.STACK_TOP, 8, 0x1122334455667788)
        m.i_pop((("r", mod.RAX, 8),))
        self.assertEqual(m.regs[mod.RAX], 0x1122334455667788)
        self.assertEqual(m.known[mod.RAX], mod.MASK)
        self.assertEqual(m.regs[mod.RSP], mod.STACK_TOP + 8)


if __name__ == "__main__":
    unittest.main()
