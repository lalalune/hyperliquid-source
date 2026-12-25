"""imul r, [rip+disp32], imm32 addresses from the end of the instruction, after the immediate."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import node115_ring_ranges as mod  # noqa: E402


START = 0x1000


class ImulRipTarget(unittest.TestCase):
    def one(self, code):
        rows = mod.decode(bytes.fromhex(code), START)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_target_counts_the_trailing_immediate(self):
        row = self.one("48690d1000000003000000")       # imul rcx, [rip+0x10], 3 (11 bytes)
        self.assertEqual(row["rip_target"], START + 11 + 0x10)
        self.assertEqual((row["size"], row["immediate"]), (11, 3))

    def test_negative_displacement(self):
        self.assertEqual(self.one("690df0ffffff98010000")["rip_target"], START + 10 - 0x10)

    def test_rip_forms_without_immediate_unchanged(self):
        self.assertEqual(self.one("488b0510000000")["rip_target"], START + 7 + 0x10)
        self.assertEqual(self.one("488d0510000000")["rip_target"], START + 7 + 0x10)

    def test_register_imul_unchanged(self):
        row = self.one("4869c998010000")                 # imul rcx, rcx, 408
        self.assertEqual(row["operands"], ["rcx", "rcx", "408"])
        self.assertNotIn("rip_target", row)


if __name__ == "__main__":
    unittest.main()
