import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_account_extcodecopy115  # noqa: E402
import evm_block_header_vec_115  # noqa: E402

MODS = (re11_storage_account_extcodecopy115, evm_block_header_vec_115)


def dec(mod, raw):
    return mod.decode(bytes(raw) + bytes(16), 0)


class Imm16Tests(unittest.TestCase):
    def test_imul_and_test_imm16(self):
        for mod in MODS:
            row = dec(mod, [0x66, 0x69, 0xC3, 0x34, 0x12])
            self.assertEqual((row["size"], row["len"], row["imm"]), (16, 5, 0x1234))
            row = dec(mod, [0x66, 0x69, 0xC3, 0xFF, 0xFF])
            self.assertEqual((row["len"], row["imm"]), (5, -1))
            row = dec(mod, [0x66, 0xF7, 0xC3, 0x34, 0x12])
            self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_accumulator_and_mov_imm16(self):
        for mod in MODS:
            row = dec(mod, [0x66, 0x3D, 0x34, 0x12])
            self.assertEqual((row["len"], row["imm"]), (4, 0x1234))
            row = dec(mod, [0x66, 0xB8, 0x34, 0x12])
            self.assertEqual((row["len"], row["imm"]), (4, 0x1234))

    def test_group1_and_mov_rm_imm16(self):
        for mod in MODS:
            row = dec(mod, [0x66, 0x81, 0xC3, 0x34, 0x12])
            self.assertEqual((row["len"], row["imm"]), (5, 0x1234))
            row = dec(mod, [0x66, 0xC7, 0xC3, 0x34, 0x12])
            self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_imm32_controls_unchanged(self):
        for mod in MODS:
            row = dec(mod, [0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((row["size"], row["len"], row["imm"]), (32, 6, 0x12345678))
            row = dec(mod, [0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
            self.assertEqual((row["size"], row["len"], row["imm"]), (64, 8, 0x12345678))
            row = dec(mod, [0x48, 0xB8] + [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
            self.assertEqual((row["len"], row["imm"]), (10, 0x12345678))


if __name__ == "__main__":
    unittest.main()
