"""RE-010 #3917: saved comparison of the Bridge2 JSON reader and of the tracker readers it calls."""
import importlib.util
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3917-bridge2-json-reader'


class Bridge2JsonReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        saved = list(sys.path)
        spec = importlib.util.spec_from_file_location('bridge2_json_reader', PACKET / 'census.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        sys.path[:] = saved
        cls.census = module.census
        cls.doc = cls.census.verify()
        cls.target = cls.census.Target()

    def call(self, site):
        raw = self.target.read(site, 5)
        self.assertEqual(raw[0], 0xe8)
        return site + 5 + struct.unpack('<i', raw[1:])[0]

    def test_windows(self):
        self.assertEqual([(w['start'], w['end'], w['component'], w['dependency']) for w in self.doc['windows']],
                         [(0x40b5b20, 0x40b9ccc, 'bridge', None)])

    def test_reader_calls_the_tracker_readers(self):
        for offset, callee in ((0xc06, 0x3f80c30), (0x10a1, 0x3f80c30), (0xb79, 0x3f83c50), (0xe3b, 0x3f84de0)):
            self.assertEqual(self.call(0x40b5b20 + offset), callee)
        # The two signature trackers keep the plain derived reader, matched by an earlier packet.
        self.assertEqual({self.call(0x40b5b20 + o) for o in (0xdae, 0x9c0)}, {0x40f88e0, 0x3fe4f20})


if __name__ == '__main__':
    unittest.main()
