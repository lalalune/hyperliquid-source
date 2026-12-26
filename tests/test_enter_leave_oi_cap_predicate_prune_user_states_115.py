import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import prune_user_states_115  # noqa: E402

MODULES = (oi_cap_predicate_115, prune_user_states_115)
RSP, RBP = 4, 5
BASE = 0x8000


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self):
        self.data = bytearray(0x1000)

    def read(self, addr, count):
        at = addr & 0xFFF
        return int.from_bytes(self.data[at:at + count], "little")

    def write(self, addr, count, value):
        at = addr & 0xFFF
        self.data[at:at + count] = (value & ((1 << (8 * count)) - 1)).to_bytes(
            count, "little")


def run(module, hex_bytes, rsp, rbp, seed=()):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[RSP], machine.regs[RBP] = rsp, rbp
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    for addr, width, value in seed:
        machine.memory.write(addr, width, value)
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(decode(module, hex_bytes))
    return machine


class EnterLeaveTests(unittest.TestCase):
    def test_decode(self):
        for module in MODULES:
            row = decode(module, "c8100000")
            self.assertEqual((row.op, row.size, row.width, row.a, row.target),
                             ("enter", 4, 8, ("i", 0x10), 0))
            # The nesting level is masked to five bits.
            self.assertEqual(decode(module, "c8000022").target, 2)
            row = decode(module, "66c8100000")
            self.assertEqual((row.op, row.size, row.width), ("enter", 5, 2))
            row = decode(module, "c9")
            self.assertEqual((row.op, row.size, row.width), ("leave", 1, 8))
            row = decode(module, "66c9")
            self.assertEqual((row.op, row.size, row.width), ("leave", 2, 2))
            # REX.W wins over 66h, as for PUSH/POP in these tools.
            self.assertEqual(decode(module, "6648c9").width, 8)
            # Sibling frame instructions still decode.
            self.assertEqual(decode(module, "55").op, "push")
            self.assertEqual(decode(module, "5d").op, "pop")
            self.assertEqual(decode(module, "c3").op, "ret")

    def test_enter_level0_and_leave(self):
        for module in MODULES:
            machine = run(module, "c8100000", BASE + 0xA0,
                          0x1122334455667788)
            self.assertEqual(machine.regs[RBP], BASE + 0x98)
            self.assertEqual(machine.regs[RSP], BASE + 0x88)
            self.assertEqual(machine.memory.read(BASE + 0x98, 8),
                             0x1122334455667788)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)
            # LEAVE unwinds exactly that frame.
            machine.step(decode(module, "c9"))
            self.assertEqual(machine.regs[RSP], BASE + 0xA0)
            self.assertEqual(machine.regs[RBP], 0x1122334455667788)

    def test_enter_level2_display_pointers(self):
        for module in MODULES:
            machine = run(module, "c8100002", BASE + 0xA0, BASE + 0x80,
                          seed=[(BASE + 0x78, 8, 0xCAFEBABE12345678)])
            self.assertEqual(machine.regs[RBP], BASE + 0x98)
            self.assertEqual(machine.regs[RSP], BASE + 0x78)
            self.assertEqual(machine.memory.read(BASE + 0x98, 8), BASE + 0x80)
            self.assertEqual(machine.memory.read(BASE + 0x90, 8),
                             0xCAFEBABE12345678)
            self.assertEqual(machine.memory.read(BASE + 0x88, 8), BASE + 0x98)

    def test_leave16_preserves_upper_bits(self):
        for module in MODULES:
            machine = run(module, "66c9", BASE + 0x9999, BASE + 0x50,
                          seed=[(BASE + 0x50, 2, 0x0011)])
            self.assertEqual(machine.regs[RSP], 0x18052)
            self.assertEqual(machine.regs[RBP], (BASE & ~0xFFFF) | 0x0011)


if __name__ == "__main__":
    unittest.main()
