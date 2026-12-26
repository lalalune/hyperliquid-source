"""Regression: header_bytes array16 limit must fit the 16-bit width."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_result_digest115 as m

SCHEMA = {'array_small_limit_exclusive': 16, 'array_small_base': 0x90,
          'array16_limit_exclusive': 65536, 'array16_marker': 0xdc,
          'array32_marker': 0xdd}


class HeaderBytesWidthTest(unittest.TestCase):
    def test_array16_limit_past_u16_rejected(self):
        # A limit of 2**32 lets value 70000 into the 2-byte arm, where
        # value.to_bytes(2, 'big') raised a raw OverflowError.
        bad = dict(SCHEMA, array16_limit_exclusive=1 << 32)
        with self.assertRaises(ValueError):
            m.header_bytes(70000, bad)

    def test_array16_limit_just_past_u16_rejected(self):
        bad = dict(SCHEMA, array16_limit_exclusive=65537)
        with self.assertRaises(ValueError):
            m.header_bytes(65536, bad)

    def test_boundary_values_unchanged(self):
        self.assertEqual(m.header_bytes(15, SCHEMA), b'\x9f')
        self.assertEqual(m.header_bytes(16, SCHEMA).hex(), 'dc0010')
        self.assertEqual(m.header_bytes(65535, SCHEMA).hex(), 'dcffff')
        self.assertEqual(m.header_bytes(65536, SCHEMA).hex(), 'dd00010000')


if __name__ == '__main__':
    unittest.main()
