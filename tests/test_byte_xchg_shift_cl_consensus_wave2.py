import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_round_floor_115  # noqa: E402
import consensus_block_batch_115  # noqa: E402

MODS = (consensus_round_floor_115, consensus_block_batch_115)


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, regs):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class ByteXchgShiftClTests(unittest.TestCase):
    def test_xchg_byte_swaps_low_bytes_only(self):
        for mod in MODS:
            ins = dec(mod, [0x86, 0xC1])  # xchg cl, al
            self.assertEqual((ins.op, ins.a, ins.b, ins.width, ins.size),
                             ("xchg", ("r", 1), ("r", 0), 1, 2))
            machine = run(mod, [0x86, 0xC1],
                          {0: 0x11223344556677AA, 1: 0x99AABBCCDDEEFFBB})
            self.assertEqual(machine.regs[0], 0x11223344556677BB)
            self.assertEqual(machine.regs[1], 0x99AABBCCDDEEFFAA)

    def test_xchg_byte_rex_extended_register(self):
        for mod in MODS:
            ins = dec(mod, [0x41, 0x86, 0xC1])  # xchg r9b, al
            self.assertEqual((ins.op, ins.a, ins.b, ins.width, ins.size),
                             ("xchg", ("r", 9), ("r", 0), 1, 3))
            machine = run(mod, [0x41, 0x86, 0xC1],
                          {0: 0x11223344556677AA, 9: 0x99AABBCCDDEEFFBB})
            self.assertEqual(machine.regs[0], 0x11223344556677BB)
            self.assertEqual(machine.regs[9], 0x99AABBCCDDEEFFAA)

    def test_shift_byte_by_cl(self):
        cases = [
            ([0xD2, 0xE0], 0x81, 1, 0x02, True),    # shl al, cl
            ([0xD2, 0xE8], 0x03, 1, 0x01, True),    # shr al, cl
            ([0xD2, 0xF8], 0x80, 7, 0xFF, False),   # sar al, cl
            ([0xD2, 0xC0], 0x81, 0x21, 0x03, True),  # rol al, cl (count & 31)
            ([0xD2, 0xC8], 0x81, 1, 0xC0, True),    # ror al, cl
        ]
        for mod in MODS:
            for raw, value, count, expected, cf in cases:
                ins = dec(mod, raw)
                self.assertEqual((ins.width, ins.size), (1, 2))
                machine = run(mod, raw,
                              {0: 0x1122334455667700 | value, 1: count})
                self.assertEqual(machine.regs[0],
                                 0x1122334455667700 | expected)
                self.assertEqual(machine.cf, cf)

    def test_wider_forms_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x87, 0xC1])  # xchg ecx, eax
            self.assertEqual((ins.op, ins.width), ("xchg", 4))
            machine = run(mod, [0x87, 0xC1],
                          {0: 0x11223344556677AA, 1: 0x99AABBCCDDEEFFBB})
            self.assertEqual(machine.regs[0], 0xDDEEFFBB)
            self.assertEqual(machine.regs[1], 0x556677AA)
            ins = dec(mod, [0xD3, 0xE0])  # shl eax, cl
            self.assertEqual((ins.op, ins.width), ("shl", 4))
            machine = run(mod, [0xD3, 0xE0], {0: 0x80000001, 1: 1})
            self.assertEqual(machine.regs[0], 0x00000002)
            self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()
