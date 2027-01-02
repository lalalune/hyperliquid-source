"""Static replay and local edits after the whole-file identity check."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-node115-book-entry-visitors")
spec = spec_from_file_location("book_asset", PACKET / "asset.py")
asset = module_from_spec(spec)
spec.loader.exec_module(asset)


class BookAsset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = asset.load()

    def test_replay(self):
        self.assertEqual(asset.report(self.image) + "\n", (PACKET / "asset.log").read_text(encoding='utf-8'))

    def test_controls(self):
        image = self.image
        original = image.data
        image.data = bytearray(original)
        self.addCleanup(setattr, image, "data", original)
        for row in asset.BOOKS:
            book, table, _, thunk, name, _ = row
            for section, at in [(".rodata", table + 16), (".rodata", name), (".text", thunk + 8),
                                (".text", book + 0x7f9), (".text", book + 0x1e2c),
                                (".text", book + 0x216c), (".text", book + 0x2d30)]:
                with self.subTest(va=hex(at)):
                    index = image._offset(section, at)
                    image.data[index] ^= 1
                    try:
                        with self.assertRaises(ValueError):
                            asset.check_book(image, row)
                    finally:
                        image.data[index] ^= 1

    def test_common_path_controls(self):
        for at in (0x17d076b, 0x17d0878, 0x14b7bac, 0x14b7d10):
            with self.subTest(va=hex(at)):
                image = self.image
                original = image.data
                index = image._offset(".text", at)
                image.data = bytearray(original)
                image.data[index] ^= 1
                try:
                    with self.assertRaises(ValueError):
                        asset.check_common(image)
                finally:
                    image.data = original
