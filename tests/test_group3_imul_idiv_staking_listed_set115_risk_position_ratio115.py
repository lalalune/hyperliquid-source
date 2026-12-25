import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_listed_set115  # noqa: E402
import risk_position_ratio115  # noqa: E402

MODS = (staking_listed_set115, risk_position_ratio115)
RAX, RCX, RDX = 0, 1, 2


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class Group3ImulIdivTests(unittest.TestCase):
    def test_idiv_32bit_truncates_toward_zero(self):
        for mod in MODS:
            ins = dec(mod, [0xF7, 0xF9])  # idiv ecx
            self.assertEqual((ins.op, ins.a, ins.width), ("idiv", ("r", RCX), 4))
            m = run(mod, [0xF7, 0xF9],
                    {RAX: (-100) & 0xFFFFFFFF, RDX: 0xFFFFFFFF, RCX: 7})
            self.assertEqual(m.regs[RAX], (-14) & 0xFFFFFFFF)
            self.assertEqual(m.regs[RDX], (-2) & 0xFFFFFFFF)

    def test_idiv_byte_and_64bit(self):
        for mod in MODS:
            m = run(mod, [0xF6, 0xF9],  # idiv cl; AX = -100
                    {RAX: 0x112233445566FF9C, RCX: 7, RDX: 0xAABB})
            self.assertEqual(m.regs[RAX] & 0xFFFF, 0xFEF2)  # AH=-2, AL=-14
            self.assertEqual(m.regs[RAX] >> 16, 0x112233445566)
            self.assertEqual(m.regs[RDX], 0xAABB)
            m = run(mod, [0x48, 0xF7, 0xF9],  # idiv rcx
                    {RAX: (-100) & (1 << 64) - 1, RDX: (1 << 64) - 1, RCX: 7})
            self.assertEqual(m.regs[RAX], (-14) & (1 << 64) - 1)
            self.assertEqual(m.regs[RDX], (-2) & (1 << 64) - 1)

    def test_idiv_overflow_and_zero_halt(self):
        for mod in MODS:
            with self.assertRaises(mod.Halt):
                run(mod, [0xF7, 0xF9], {RAX: 0, RDX: 0, RCX: 0})
            with self.assertRaises(mod.Halt):  # quotient 2**31 does not fit i32
                run(mod, [0xF7, 0xF9], {RAX: 0, RDX: 1, RCX: 1})

    def test_imul1_forms(self):
        for mod in MODS:
            ins = dec(mod, [0xF7, 0xE9])  # imul ecx
            self.assertEqual((ins.op, ins.a, ins.width), ("imul1", ("r", RCX), 4))
            m = run(mod, [0xF7, 0xE9], {RAX: (-6) & 0xFFFFFFFF, RCX: 7})
            self.assertEqual(m.regs[RAX], (-42) & 0xFFFFFFFF)
            self.assertEqual(m.regs[RDX], 0xFFFFFFFF)
            self.assertFalse(m.cf)
            m = run(mod, [0xF6, 0xE9],  # imul cl; AL = -6
                    {RAX: 0x11223344556677FA, RCX: 7, RDX: 0xAABB})
            self.assertEqual(m.regs[RAX] & 0xFFFF, 0xFFD6)  # AX = -42
            self.assertEqual(m.regs[RAX] >> 16, 0x112233445566)
            self.assertEqual(m.regs[RDX], 0xAABB)


if __name__ == "__main__":
    unittest.main()
