import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import fde_gap_classes as g


def island(start, end):
    return {'start': start, 'end': end, 'gap_start': start, 'starts': {start: 'endbr64'}}


class RelocationAllocTests(unittest.TestCase):
    ISLANDS = [island(0x2000, 0x2010)]

    def test_non_allocated_rela_section_is_not_a_loader_relocation(self):
        # A RELATIVE addend in a non-allocated SHT_RELA section (e.g. a
        # debug/eh_frame relocation table) is never applied by the loader,
        # so it must not credit the island as entered, nor claim the slot
        # for duplicate-slot / slot-read resolution.
        table = struct.pack('<QQq', 0x5000, 8, 0x2000)
        secs = [{'name': '.rela.debug_info', 'type': g.SHT_RELA, 'flags': 0,
                 'address': 0, 'offset': 0, 'size': len(table)}]
        self.assertEqual(g.relocation_references(table, secs, self.ISLANDS), [])

    def test_allocated_rela_still_credited_and_wins_over_non_allocated_same_slot(self):
        table = (struct.pack('<QQq', 0x5000, 8, 0x2000)
                 + struct.pack('<QQq', 0x5000, 37, 0x2004))
        secs = [{'name': '.rela.debug_info', 'type': g.SHT_RELA, 'flags': 0,
                 'address': 0, 'offset': 0, 'size': 24},
                {'name': '.rela.dyn', 'type': g.SHT_RELA, 'flags': g.SHF_ALLOC,
                 'address': 0, 'offset': 24, 'size': 24}]
        found = g.relocation_references(table, secs, self.ISLANDS)
        self.assertEqual([(r['source'], r['target'], r['kind'], r['text']) for r in found],
                         [(0x5000, 0x2004, 'irelative', '.rela.dyn')])


if __name__ == '__main__':
    unittest.main()
