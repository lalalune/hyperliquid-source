"""Shapes.has must key its memo on the holes as well as size and digest."""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKETS = ("RE-004-i3913-fees-transport-compiled-instances",
           "RE-011-i3917-bridge-compiled-instances")


def load(packet):
    path = ROOT / "research/work-items" / packet / "capture.py"
    spec = importlib.util.spec_from_file_location("capture_" + packet[:6].replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class Image:
    by_size = {8: (0x1000,)}

    def read(self, address, size):
        return b"\x01\x01\x01\x01\x00\x00\x00\x00"[:size]


class ShapesMemoKey(unittest.TestCase):
    def test_same_digest_different_holes_are_not_the_same_shape(self):
        for packet in PACKETS:
            with self.subTest(packet=packet):
                capture = load(packet)
                # Both compiled bodies mask to eight zero bytes, under different holes.
                sha = capture.digest(b"\x09\x09\x09\x09\x00\x00\x00\x00", [(0, 4)])
                self.assertEqual(sha, capture.digest(b"\x00\x00\x00\x00\x07\x07\x07\x07", [(4, 8)]))
                shapes = capture.Shapes(Image())
                # #115 body masked at (0, 4) is all zero; masked at (4, 8) it is not.
                self.assertTrue(shapes.has(8, [(0, 4)], sha))
                self.assertFalse(shapes.has(8, [(4, 8)], sha))
                shapes = capture.Shapes(Image())
                self.assertFalse(shapes.has(8, [(4, 8)], sha))
                self.assertTrue(shapes.has(8, [(0, 4)], sha))


if __name__ == "__main__":
    unittest.main()
