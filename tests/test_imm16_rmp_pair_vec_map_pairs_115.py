import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rmp_pair_vec_115  # noqa: E402
import rmp_map_pairs_115  # noqa: E402

TOOLS = (rmp_pair_vec_115, rmp_map_pairs_115,)
ACC = {'rmp_pair_vec_115': 5, 'rmp_map_pairs_115': 5}


def dec(tool, raw):
    return tool.decode(bytes(raw) + bytes(16), 0)


class Imm16Tests(unittest.TestCase):
    def test_imul_and_test_imm16(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = dec(tool, [0x66, 0x69, 0xC3, 0x34, 0x12])
                self.assertEqual((row["size"], row["len"], row["imm"]), (16, 5, 0x1234))
                row = dec(tool, [0x66, 0x69, 0xC3, 0xFF, 0xFF])
                self.assertEqual((row["len"], row["imm"]), (5, -1))
                row = dec(tool, [0x66, 0xF7, 0xC3, 0x34, 0x12])
                self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_accumulator_and_mov_imm16(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = dec(tool, [0x66, ACC[tool.__name__], 0x34, 0x12])
                self.assertEqual((row["len"], row["imm"]), (4, 0x1234))
                row = dec(tool, [0x66, 0xB8, 0x34, 0x12])
                self.assertEqual((row["len"], row["imm"]), (4, 0x1234))

    def test_group1_and_mov_rm_imm16(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = dec(tool, [0x66, 0x81, 0xC3, 0x34, 0x12])
                self.assertEqual((row["len"], row["imm"]), (5, 0x1234))
                row = dec(tool, [0x66, 0xC7, 0xC3, 0x34, 0x12])
                self.assertEqual((row["len"], row["imm"]), (5, 0x1234))

    def test_mov_imm16_keeps_the_upper_register_bits(self):
        for tool in TOOLS:
            for raw, want in (([0x66, 0xB8, 0x34, 0x12], 0xAAAAAAAAAAAA1234),
                              ([0xB8, 0x34, 0x12, 0, 0], 0x1234)):
                with self.subTest(tool=tool.__name__, raw=raw):
                    machine = tool.Machine(None)
                    machine.regs[0] = 0xAAAAAAAAAAAAAAAA
                    machine.cache[0] = dec(tool, raw)
                    machine.step(0)
                    self.assertEqual(machine.regs[0], want)

    def test_imm32_controls_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = dec(tool, [0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
                self.assertEqual((row["size"], row["len"], row["imm"]), (32, 6, 0x12345678))
                row = dec(tool, [0x66, 0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12])
                self.assertEqual((row["size"], row["len"], row["imm"]), (64, 8, 0x12345678))
                row = dec(tool, [0x48, 0xB8] + [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0])
                self.assertEqual((row["len"], row["imm"]), (10, 0x12345678))


if __name__ == "__main__":
    unittest.main()
