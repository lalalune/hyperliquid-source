"""Replay the nested row evidence and challenge storage assumptions."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-node115-l1map-tagged-rows")
spec = spec_from_file_location("nested_layout", PACKET / "layout.py")
layout = module_from_spec(spec)
spec.loader.exec_module(layout)


class NestedRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = layout.load()

    def test_replay(self):
        actual = layout.verify(self.image) + "\n"
        self.assertEqual(actual, (PACKET / "layout.log").read_text(encoding='utf-8'))

    def test_local_controls(self):
        image = self.image
        self.addCleanup(setattr, image, "data", image.data)
        image.data = bytearray(image.data)
        for va, xor in [
            (0x924d21, 1), (0x9254dd, 1), (0x4a5f57f, 1), (0x59805c1, 1),
            (0x596deab, 1), (0x4dba9ef, 0x10), (0x4dba2b1, 4),
            (0x455b81f, 1), (0x2a89b86, 1), (0x2a89b8b, 8),
            (0x2a89c53, 1), (0x2a89d71, 8), (0x2a89d92, 1),
            (0x2a89da1, 1), (0x2a89db0, 1),
        ]:
            with self.subTest(address=hex(va)):
                index = image._offset(".rodata" if va < 0x1000000 else ".text", va)
                image.data[index] ^= xor
                try:
                    with self.assertRaises(ValueError):
                        layout.verify(image)
                finally:
                    image.data[index] ^= xor
