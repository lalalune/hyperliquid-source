"""Exact qword-address / byte-count controls for keepalive_source115.

Addresses in the #115 image are qwords and read lengths are byte
counts. Before this fix, Image.read(va, -1) silently returned b'',
read(va, True) aliased a 1-byte read, and float/str addresses or
sizes crashed with a raw TypeError from slicing/comparison instead
of EvidenceError.
"""
from pathlib import Path
import sys
sys.dont_write_bytecode = True
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import keepalive_source115 as k


def synthetic_image():
    im = k.Image.__new__(k.Image)
    im.data = bytes(range(256))
    im.secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                'size': 0x100, 'offset': 0}]
    im.fdes = [(0x1000, 0x1100)]
    return im


class ExactAddress(unittest.TestCase):
    def setUp(self):
        self.im = synthetic_image()

    def test_genuine_reads_unchanged(self):
        self.assertEqual(self.im.read(0x1000, 4), bytes([0, 1, 2, 3]))
        self.assertEqual(self.im.offset(0x1010), 16)
        self.assertEqual(self.im.fde_of(0x1001), (0x1000, 0x1100))

    def test_wrong_width_and_type_refused(self):
        for va, size in [(0x1000, -1), (0x1000, True), (0x1000, 1.0),
                         (float(0x1000), 1), (True, 1), (-1, 1),
                         (1 << 64, 1), (0x1000, '1')]:
            with self.subTest(va=va, size=size):
                with self.assertRaises(k.EvidenceError):
                    self.im.read(va, size)
        for va in [True, float(0x1000), -1, 1 << 64, 'x']:
            with self.subTest(va=va):
                with self.assertRaises(k.EvidenceError):
                    self.im.fde_of(va)


if __name__ == '__main__':
    unittest.main()
