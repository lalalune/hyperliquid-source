import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_distribution_115  # noqa: E402
import ledger_maps_115  # noqa: E402

MODS = (fees_credit_distribution_115, ledger_maps_115)


def dec(mod, raw):
    return mod.decode_one(bytes(raw) + bytes([0x90] * 16), 0, 0x1000)


class Imm16Tests(unittest.TestCase):
    def test_imul_imm16(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0x69, 0xC3, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.width, ins.ops[-1]),
                             ("imul", 5, 16, ("i", 0x1234)))
            ins = dec(mod, [0x66, 0x69, 0xC3, 0x00, 0x80])
            self.assertEqual((ins.size, ins.ops[-1]), (5, ("i", -0x8000)))

    def test_group1_and_mov_rm_imm16(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0x81, 0xC3, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.ops[-1]), ("add", 5, ("i", 0x1234)))
            ins = dec(mod, [0x66, 0xC7, 0xC3, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.ops[-1]), ("mov", 5, ("i", 0x1234)))

    def test_mov_r_imm16(self):
        for mod in MODS:
            ins = dec(mod, [0x66, 0xB8, 0x34, 0x12])
            self.assertEqual((ins.op, ins.size, ins.width, ins.ops),
                             ("mov", 4, 16, (("r", 0, 16), ("i", 0x1234))))
            ins = dec(mod, [0x66, 0xB8, 0x00, 0x80])
            self.assertEqual((ins.size, ins.ops[-1]), (4, ("i", 0x8000)))

    def test_imm32_controls_unchanged(self):
        for mod in MODS:
            ins = dec(mod, [0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((ins.size, ins.width, ins.ops[-1]), (6, 32, ("i", 0x12345678)))
            ins = dec(mod, [0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((ins.size, ins.width, ins.ops[-1]), (8, 64, ("i", 0x12345678)))
            ins = dec(mod, [0xB8, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((ins.size, ins.ops[-1]), (5, ("i", 0x12345678)))
            ins = dec(mod, [0x66, 0x48, 0xB8, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
            self.assertEqual((ins.size, ins.width, ins.ops[-1]), (11, 64, ("i", 0x12345678)))


if __name__ == "__main__":
    unittest.main()
