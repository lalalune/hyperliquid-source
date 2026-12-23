"""Exact address and length checks on the live leaf_rebalance verifier."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_leaf_rebalance as verifier  # noqa: E402

DATA = bytes(range(256)) * 64

# Same ELF section tuple and address delta used for the leaf FDE.
SECTIONS = {".text": (".text", 1, 0x1000, 0, len(DATA), 0)}


class MappedOffsetTests(unittest.TestCase):
    def offset(self, va, size, delta=0x1000):
        return verifier._mapped_offset(SECTIONS, va, size, delta, "leaf FDE")

    def test_exact_address_and_size(self):
        for va, size in [(True, 4), (float(0x1010), 4), ("0x1010", 4),
                         (0x1010, True), (0x1010, 4.0), (0x1010, None),
                         (0x1010, -4), (0x1010, 0)]:
            with self.subTest(va=va, size=size):
                with self.assertRaisesRegex(ValueError, "exact int"):
                    self.offset(va, size)

    def test_section_boundaries_and_delta(self):
        end = 0x1000 + len(DATA)
        for va, size, delta in [(0x500, 4, 0x1000), (end - 2, 16, 0x1000),
                                (end, 1, 0x1000), (0x1010, 4, 0x2000)]:
            with self.subTest(va=va, size=size, delta=delta):
                with self.assertRaisesRegex(ValueError, "no section"):
                    self.offset(va, size, delta)
        for va, offset in [(0x1000, 0), (0x1010, 16), (end - 4, len(DATA) - 4)]:
            self.assertEqual(self.offset(va, 4), offset)


if __name__ == "__main__":
    unittest.main()
