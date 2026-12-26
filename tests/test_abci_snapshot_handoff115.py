"""Regression: read_relocations must check .rela.dyn type and bounds."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import abci_snapshot_handoff115 as probe


def section(**overrides):
    row = {'name': '.rela.dyn', 'type': 4, 'flags': 2,
           'address': 0x1000, 'offset': 0, 'size': 24}
    row.update(overrides)
    return [row]


class ReadRelocationsValidationTest(unittest.TestCase):
    def test_wrong_section_type_rejected(self):
        # SHT_PROGBITS (1) named .rela.dyn is not a RELA table; sibling
        # extractors require type 4 (SHT_RELA) by identity, not by name.
        with self.assertRaises(ValueError):
            probe.read_relocations(bytes(24), section(type=1))

    def test_table_past_end_of_file_rejected(self):
        # Previously this silently returned [] for a truncated table.
        with self.assertRaises(ValueError):
            probe.read_relocations(bytes(24), section(offset=100))

    def test_partial_record_at_eof_rejected_as_value_error(self):
        # Previously struct.iter_unpack raised a raw struct.error.
        with self.assertRaises(ValueError):
            probe.read_relocations(bytes(24), section(offset=10))

    def test_valid_table_unchanged(self):
        data = struct.pack('<QQq', 0x2000, 8, 0x3000)
        self.assertEqual(probe.read_relocations(data, section()),
                         [(0x2000, 8, 0x3000)])


if __name__ == '__main__':
    unittest.main()
