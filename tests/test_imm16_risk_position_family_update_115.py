import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_family115  # noqa: E402
import risk_position_update115  # noqa: E402

TOOLS = (risk_position_family115, risk_position_update115)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class Imm16Tests(unittest.TestCase):
    def test_imul_imm16_with_opsize_prefix(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x66, 0x69, 0xC3, 0x34, 0x12]), 0)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 ("imul3", 2, 5, 0x1234))
                row = tool.decode(window([0x66, 0x69, 0xC3, 0xFF, 0xFF]), 0)
                self.assertEqual((row.size, row.target), (5, -1))

    def test_test_imm16_with_opsize_prefix(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x66, 0xF7, 0xC3, 0x34, 0x12]), 0)
                self.assertEqual((row.op, row.width, row.size, row.b),
                                 ("test", 2, 5, ("i", 0x1234)))

    def test_imm32_controls_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(
                    window([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12]), 0)
                self.assertEqual((row.width, row.size, row.target),
                                 (4, 6, 0x12345678))
                row = tool.decode(
                    window([0x48, 0x69, 0xC3, 0x78, 0x56, 0x34, 0x12]), 0)
                self.assertEqual((row.width, row.size, row.target),
                                 (8, 7, 0x12345678))
                row = tool.decode(
                    window([0xF7, 0xC3, 0x78, 0x56, 0x34, 0x12]), 0)
                self.assertEqual((row.width, row.size, row.b),
                                 (4, 6, ("i", 0x12345678)))


if __name__ == "__main__":
    unittest.main()
