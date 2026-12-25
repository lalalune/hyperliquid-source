import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as mod  # noqa: E402

TOP = mod.RAM_BASE + 0xF000


def machine(ops):
    m = mod.Machine([(0x1000, "ret", ops, 0x1003)], None, {})
    m.setreg(mod.RSP, TOP)
    m.store(TOP, 8, mod.RET_MAGIC)
    return m


class RetImm16Tests(unittest.TestCase):
    def test_ret_imm16_releases_argument_bytes(self):
        # C2 10 00: pop the return address, then rsp += 0x10.
        m = machine((("i", 0x10),))
        self.assertEqual(m.run(0x1000), mod.RET_MAGIC)
        self.assertEqual(m.regs[mod.RSP], TOP + 8 + 0x10)

    def test_ret_imm16_max(self):
        m = machine((("i", 0xFFFF),))
        self.assertEqual(m.run(0x1000), mod.RET_MAGIC)
        self.assertEqual(m.regs[mod.RSP], TOP + 8 + 0xFFFF)

    def test_plain_ret_unchanged(self):
        # C3: no immediate, only the return-address slot is popped.
        m = machine(())
        self.assertEqual(m.run(0x1000), mod.RET_MAGIC)
        self.assertEqual(m.regs[mod.RSP], TOP + 8)


if __name__ == "__main__":
    unittest.main()
