import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115 as mod  # noqa: E402


def dec(raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(raw))
    return machine


class ShldShrdCmpxchgTests(unittest.TestCase):
    def test_shld_by_cl(self):
        ins = dec([0x0F, 0xA5, 0xD0])  # shld eax, edx, cl
        self.assertEqual((ins.op, ins.width, ins.size), ("shld", 4, 3))
        machine = run([0x0F, 0xA5, 0xD0],
                      {0: 0x80000000, 2: 0xFFFFFFFF, 1: 1})
        self.assertEqual(machine.regs[0], 0x00000001)
        self.assertTrue(machine.cf)

    def test_shrd_imm8(self):
        ins = dec([0x0F, 0xAC, 0xD0, 0x01])  # shrd eax, edx, 1
        self.assertEqual((ins.op, ins.width, ins.size), ("shrd", 4, 4))
        machine = run([0x0F, 0xAC, 0xD0, 0x01],
                      {0: 0x00000001, 2: 0x00000001})
        self.assertEqual(machine.regs[0], 0x80000000)
        self.assertTrue(machine.cf)

    def test_cmpxchg_equal_and_unequal(self):
        ins = dec([0x0F, 0xB1, 0xD1])  # cmpxchg ecx, edx
        self.assertEqual((ins.op, ins.width, ins.size), ("cmpxchg", 4, 3))
        machine = run([0x0F, 0xB1, 0xD1], {0: 5, 1: 5, 2: 9})
        self.assertEqual((machine.regs[1], machine.zf), (9, True))
        machine = run([0x0F, 0xB1, 0xD1], {0: 5, 1: 7, 2: 9})
        self.assertEqual((machine.regs[0], machine.regs[1], machine.zf),
                         (7, 7, False))

    def test_cmpxchg_byte_preserves_upper_bits(self):
        ins = dec([0x0F, 0xB0, 0xD1])  # cmpxchg cl, dl
        self.assertEqual((ins.op, ins.width), ("cmpxchg", 1))
        machine = run([0x0F, 0xB0, 0xD1],
                      {0: 0x11223344556677AA, 1: 0x99AABBCCDDEEFFAA,
                       2: 0x00000000000000BB})
        self.assertEqual(machine.regs[1], 0x99AABBCCDDEEFFBB)
        self.assertTrue(machine.zf)

    def test_existing_forms_unchanged(self):
        self.assertEqual(dec([0x0F, 0xA4, 0xD0, 0x01]).op, "shld")
        self.assertEqual(dec([0x0F, 0xAD, 0xD0]).op, "shrd")
        machine = run([0x0F, 0xA4, 0xD0, 0x01],
                      {0: 0x80000000, 2: 0xFFFFFFFF})
        self.assertEqual(machine.regs[0], 0x00000001)


if __name__ == "__main__":
    unittest.main()
