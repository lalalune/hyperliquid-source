import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import node115_ring_ranges
import tc_parallel_abort115

DATA = bytes(i % 256 for i in range(1024))
SECTIONS = [{"type": 1, "address": 0x1000, "size": 1024, "offset": 0}]


class NegativeReadTest(unittest.TestCase):
    def images(self):
        ring = node115_ring_ranges.Image.__new__(node115_ring_ranges.Image)
        ring.data = DATA
        ring.sections = [dict(s) for s in SECTIONS]
        elf = tc_parallel_abort115.Elf.__new__(tc_parallel_abort115.Elf)
        elf.data = DATA
        elf.sections = [dict(s) for s in SECTIONS]
        return ring, elf

    def test_negative_and_bool_refused(self):
        for image in self.images():
            with self.assertRaises(ValueError):
                image.read(0x1064, -924)
            with self.assertRaises(ValueError):
                image.read(-1, 1)
            with self.assertRaises(ValueError):
                image.read(0x1000, True)

    def test_non_negative_unchanged(self):
        for image in self.images():
            self.assertEqual(image.read(0x1000, 4), DATA[:4])
            self.assertEqual(image.read(0x1000, 0), b"")


if __name__ == "__main__":
    unittest.main()
