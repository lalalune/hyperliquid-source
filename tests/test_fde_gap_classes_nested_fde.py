from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import fde_gap_classes as g


class NestedFdeValidateTests(unittest.TestCase):
    def test_source_in_outer_fde_past_nested_fde_end_is_confirmed(self):
        # fde_extents returns nested/overlapping extents in start order.
        # A call at 0x1080 is inside the outer FDE (0x1000..0x1100) even
        # though the last FDE starting before it, the nested
        # 0x1020..0x1030, has already ended; it must validate against a
        # decode from the outer FDE start, not report
        # outside_fde_and_islands / source_not_confirmed.
        islands = [{'start': 0x2000, 'end': 0x2010, 'gap_start': 0x2000,
                    'starts': {0x2000: 'endbr64', 0x2004: 'ret'}}]
        ordered = [{'start': 0x1000, 'end': 0x1100},
                   {'start': 0x1020, 'end': 0x1030}]
        refs = [{'source': 0x1080, 'target': 0x2000, 'kind': 'call',
                 'text': 'call 2000', 'island': 0x2000},
                {'source': 0x1025, 'target': 0x2000, 'kind': 'call',
                 'text': 'call 2000', 'island': 0x2000},
                {'source': 0x1200, 'target': 0x2000, 'kind': 'call',
                 'text': 'call 2000', 'island': 0x2000}]
        decodes = []

        def fake_decode(binary, start, end, objdump='objdump'):
            decodes.append((start, end))
            return [{'va': va, 'raw': b'\xe8\0\0\0\0', 'text': 'call 2000'}
                    for va in (0x1025, 0x1080) if start <= va < end]

        with patch.object(g, 'decode', fake_decode):
            g.validate(None, refs, ordered, islands, [])
        self.assertEqual(
            [(r['container'], r['validated'], r['role']) for r in refs],
            [('fde:0x1000', True, 'entry'),
             ('fde:0x1020', True, 'entry'),
             ('outside_fde_and_islands', False, 'source_not_confirmed')])
        self.assertEqual(sorted(decodes), [(0x1000, 0x1100), (0x1020, 0x1030)])


if __name__ == '__main__':
    unittest.main()
