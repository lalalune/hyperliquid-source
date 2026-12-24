import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x86  # noqa: E402


def step(op, a, b, width, regs):
    machine = x86.Machine(None)
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.step(x86.Insn(0x1000, 4, op, a, b, width))
    return machine


class BtrTests(unittest.TestCase):
    def test_btr_clears_the_bit_it_reports_in_cf(self):
        # btr rax, rcx with rax=0b1010, rcx=1: CF=1 and bit 1 cleared.
        machine = step("btr", ("r", x86.RAX), ("r", x86.RCX), 8,
                       {x86.RAX: 0b1010, x86.RCX: 1})
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[x86.RAX], 0b1000)
        self.assertNotIn("cf", machine.unsupported_flags)

    def test_btr_of_clear_bit_keeps_value_and_clears_cf(self):
        machine = step("btr", ("r", x86.RAX), ("r", x86.RCX), 8,
                       {x86.RAX: 0b1000, x86.RCX: 1})
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[x86.RAX], 0b1000)

    def test_btr_32bit_masks_index_and_zero_extends(self):
        # Bit index is masked to 5 bits at width 4; the 32-bit write
        # zero-extends, like the bts sibling.
        machine = step("btr", ("r", x86.RAX), ("r", x86.RCX), 4,
                       {x86.RAX: 0xFFFFFFFF0000000A, x86.RCX: 33})
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[x86.RAX], 0b1000)

    def test_btr_memory_destination(self):
        machine = x86.Machine(None)
        addr = x86.HEAP_BASE + 0x40
        machine.memory.write(addr, 8, 0b1110)
        machine.regs[x86.RBX] = addr
        machine.regs[x86.RCX] = 2
        machine.step(x86.Insn(0x1000, 4, "btr",
                              ("m", x86.RBX, None, 1, 0, False), ("r", x86.RCX), 8))
        self.assertTrue(machine.cf)
        self.assertEqual(machine.memory.read(addr, 8), 0b1010)

    def test_bt_register_form_reports_without_clearing(self):
        # 0F A3 is BT, not BTR: CF reports the bit, destination unchanged.
        machine = step("btreg", ("r", x86.RAX), ("r", x86.RCX), 8,
                       {x86.RAX: 0b1010, x86.RCX: 1})
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[x86.RAX], 0b1010)

if __name__ == "__main__":
    unittest.main()
