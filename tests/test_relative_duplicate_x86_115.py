import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def image(rows):
    img = x86_115.Image.__new__(x86_115.Image)
    img.relative_map = None
    img.relocations = lambda: iter(rows)
    return img


class RelativeDuplicateTests(unittest.TestCase):
    """Image.relative() built its map with a dict comprehension,
    so a second RELATIVE relocation for a slot silently shadowed
    the first addend instead of refusing the ambiguous image."""

    def test_duplicate_slot_refused(self):
        img = image([(0x1000, 8, 0x1111, 0), (0x1000, 8, 0x2222, 0)])
        with self.assertRaises(x86_115.EvidenceError):
            img.relative()
        # A refused map is not cached as a partial result.
        with self.assertRaises(x86_115.EvidenceError):
            img.relative()

    def test_distinct_slots_and_other_types_unchanged(self):
        img = image([(0x1000, 8, 0x1111, 0), (0x1008, 8, 0x2222, 0),
                     (0x1000, 6, 0x3333, 1)])
        self.assertEqual(img.relative(), {0x1000: 0x1111, 0x1008: 0x2222})
        self.assertEqual(img.relative(), {0x1000: 0x1111, 0x1008: 0x2222})


if __name__ == "__main__":
    unittest.main()
