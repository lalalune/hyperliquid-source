"""RE-010 #3917: saved comparison of the third Bridge2 MessagePack reader pair."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3917-bridge2-third-reader'


class ThirdBridge2Reader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = list(sys.path)
        spec = importlib.util.spec_from_file_location('bridge2_third_reader', PACKET / 'census.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sys.path[:] = saved
        cls.census = module.census
        cls.doc = cls.census.verify()

    def test_windows(self):
        self.assertEqual([(w['start'], w['end'], w['component'], w['dependency']) for w in self.doc['windows']],
                         [(0x2f84690, 0x2f85665, 'bridge', None), (0x30f5f90, 0x30fab79, 'bridge', None)])

    def test_reader_calls_the_sequence_visitor(self):
        site = 0x30f5f90 + 0x762
        raw = self.census.Target().read(site, 5)
        self.assertEqual(raw[0], 0xe8)
        self.assertEqual(site + 5 + struct.unpack('<i', raw[1:])[0], 0x2f84690)


if __name__ == '__main__':
    unittest.main()
