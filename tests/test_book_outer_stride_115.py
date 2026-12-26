"""Book reader cleanup and independent row-size witnesses."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-node115-book-outer-drops")
spec = spec_from_file_location("book_stride", PACKET / "stride.py")
stride = module_from_spec(spec)
spec.loader.exec_module(stride)


class BookStride(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = stride.load()

    def test_replay(self):
        self.assertEqual(stride.evidence(self.image) + "\n", (PACKET / "stride.log").read_text())

    def test_distinct_sizes_and_bindings(self):
        image = self.image
        self.addCleanup(setattr, image, "data", image.data)
        image.data = bytearray(image.data)
        for address in (0x1da01a9, 0x1da01b8, 0x1da01d6, 0x1f747ab, 0x1f748ac,
                        0x1f72864, 0x26775ee, 0x26776e9, 0x267770c, 0x43bce7e):
            with self.subTest(at=hex(address)):
                index = image._offset(".text", address)
                image.data[index] ^= 1
                try:
                    with self.assertRaises(ValueError):
                        stride.evidence(image)
                finally:
                    image.data[index] ^= 1

    def test_opposite_cleanup(self):
        sites = self.image.frame(stride.READER)["sites"]
        index = next(i for i, row in enumerate(sites) if row[0] == 0x1248)
        old = sites[index]
        sites[index] = old[:2] + (0x328c, old[3])
        try:
            with self.assertRaisesRegex(ValueError, "LSDA"):
                stride.evidence(self.image)
        finally:
            sites[index] = old
