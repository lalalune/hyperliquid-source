"""RE-004 #3913. Neither an operand change nor a same-shape twin is a match."""
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-a-rate-map'


class RateMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(sys, 'path', [str(PACKET), *sys.path]), patch.dict(sys.modules):
            sys.modules.pop('rebuild', None)
            cls.api = runpy.run_path(str(PACKET / 'verify.py'))
        cls.body, cls.literal, cls.helper = cls.api['saved']()
        cls.read = staticmethod(cls.api['target_data']())

    def test_packet(self):
        with patch.object(sys, 'argv', ['verify.py']):
            self.api['main']()

    def test_every_single_bit_change(self):
        target = self.read(self.api['START'], 96)
        for i in range(8 * len(target)):
            altered = bytearray(target)
            altered[i // 8] ^= 1 << (i % 8)
            with self.assertRaises(ValueError):
                self.api['compare'](self.body, altered, self.literal)

    def test_wrong_binding_or_extent(self):
        target = self.read(self.api['START'], 96)
        for args in [(self.body, self.read(0x27667a0, 96), self.literal, 0x27667a0),
                     (self.body, target[:-1], self.literal),
                     (self.body, target, b'FeeRateMapSerDe'),
                     (self.body[:11] + b'X' + self.body[12:], target, self.literal)]:
            with self.assertRaises(ValueError):
                self.api['compare'](*args)
        with self.assertRaisesRegex(ValueError, 'dependency body'):
            self.api['analyze'](self.body, self.literal, self.helper[:-1])
