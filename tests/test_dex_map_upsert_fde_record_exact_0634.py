"""Retained fde.tsv must match exactly, not as a subset (RE-009-node115-dex-map-upsert)."""
import importlib.util
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-dex-map-upsert'
# Stub the tools import; the FDE derivation itself is stubbed below.
sys.modules.setdefault('fde_extents', types.SimpleNamespace(fde_extents=lambda data: (None, [], None)))
spec = importlib.util.spec_from_file_location('dex_map_upsert_verify_0634', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

ROWS = [
    {'start': 0x4DD59A0, 'end': 0x4DD6145, 'section': '.text'},
    {'start': 0x57ED5E0, 'end': 0x57ED70A, 'section': '.text'},
    {'start': 0x57FC670, 'end': 0x57FC932, 'section': '.text'},
]
TEXT = ('start_va\tend_va\tsize\tsection\n'
        '0x4dd59a0\t0x4dd6145\t1957\t.text\n'
        '0x57ed5e0\t0x57ed70a\t298\t.text\n'
        '0x57fc670\t0x57fc932\t706\t.text\n')


class FdeRecordExact(unittest.TestCase):
    def test_extra_retained_row_rejected(self):
        packet.fde_extents = lambda data: (None, ROWS, None)
        packet.check_fde_rows(b'', retained=TEXT)
        # An extra bogus row used to pass the subset check.
        with self.assertRaises(ValueError):
            packet.check_fde_rows(b'', retained=TEXT + '0x1\t0x2\t1\t.text\n')


if __name__ == '__main__':
    unittest.main()
