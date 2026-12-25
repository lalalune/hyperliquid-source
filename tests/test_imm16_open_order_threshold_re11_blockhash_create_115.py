import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import open_order_threshold_115  # noqa: E402
import re11_blockhash_create115  # noqa: E402


def dec_one(raw):
    return open_order_threshold_115.decode_one(bytes(raw) + bytes(16), 0, 0)


def dec(raw):
    return re11_blockhash_create115.decode(bytes(raw) + bytes(16), 0)


class Imm16Tests(unittest.TestCase):
    def test_imul_and_test_imm16(self):
        row = dec_one([0x66, 0x69, 0xC3, 0x34, 0x12])
        self.assertEqual((row.width, row.size, row.ops[-1]), (16, 5, ("i", 0x1234)))
        row = dec_one([0x66, 0x69, 0xC3, 0xFF, 0xFF])
        self.assertEqual((row.size, row.ops[-1]), (5, ("i", -1)))
        row = dec_one([0x66, 0xF7, 0xC3, 0x34, 0x12])
        self.assertEqual((row.size, row.ops[-1]), (5, ("i", 0x1234)))
        row = dec([0x66, 0x69, 0xC3, 0x34, 0x12])
        self.assertEqual((row["size"], row["len"], row["imm"]), (16, 5, 0x1234))
        row = dec([0x66, 0x69, 0xC3, 0xFF, 0xFF])
        self.assertEqual((row["len"], row["imm"]), (5, -1))
        row = dec([0x66, 0xF7, 0xC3, 0x34, 0x12])
        self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_accumulator_and_mov_imm16(self):
        # Already correct in open_order_threshold; wrong in re11_blockhash_create.
        row = dec_one([0x66, 0x3D, 0x34, 0x12])
        self.assertEqual((row.size, row.ops[-1]), (4, ("i", 0x1234)))
        row = dec_one([0x66, 0xB8, 0x34, 0x12])
        self.assertEqual((row.size, row.ops[-1]), (4, ("i", 0x1234)))
        row = dec([0x66, 0x3D, 0x34, 0x12])
        self.assertEqual((row["len"], row["imm"]), (4, 0x1234))
        row = dec([0x66, 0xB8, 0x34, 0x12])
        self.assertEqual((row["len"], row["imm"]), (4, 0x1234))

    def test_group1_and_mov_rm_imm16(self):
        # Already correct in open_order_threshold; wrong in re11_blockhash_create.
        row = dec_one([0x66, 0x81, 0xC3, 0x34, 0x12])
        self.assertEqual((row.size, row.ops[-1]), (5, ("i", 0x1234)))
        row = dec_one([0x66, 0xC7, 0xC3, 0x34, 0x12])
        self.assertEqual((row.size, row.ops[-1]), (5, ("i", 0x1234)))
        row = dec([0x66, 0x81, 0xC3, 0x34, 0x12])
        self.assertEqual((row["len"], row["imm"]), (5, 0x1234))
        row = dec([0x66, 0xC7, 0xC3, 0x34, 0x12])
        self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_imm32_controls_unchanged(self):
        row = dec_one([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row.width, row.size, row.ops[-1]), (32, 6, ("i", 0x12345678)))
        row = dec_one([0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row.width, row.size, row.ops[-1]), (64, 8, ("i", 0x12345678)))
        row = dec_one([0x48, 0xB8] + [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
        self.assertEqual((row.size, row.ops[-1]), (10, ("i", 0x12345678)))
        row = dec([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row["size"], row["len"], row["imm"]), (32, 6, 0x12345678))
        row = dec([0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
        self.assertEqual((row["size"], row["len"], row["imm"]), (64, 8, 0x12345678))
        row = dec([0x48, 0xB8] + [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
        self.assertEqual((row["len"], row["imm"]), (10, 0x12345678))


if __name__ == "__main__":
    unittest.main()
