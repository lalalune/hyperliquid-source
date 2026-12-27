import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import tablecache_tombstone_consumers_115 as packet


def frag(start, end, seq):
    return packet.Fragment(start, end, [seq], [b'key-%d' % seq])


class OverlappingFragmentTests(unittest.TestCase):
    def test_disjoint_fragments_still_work(self):
        it = packet.FragmentedTombstoneIterator(
            [frag(0, 10, 5), frag(10, 20, 9)], read_seq=100)
        self.assertEqual(it.max_covering_seqnum(15)[0], 9)
        self.assertEqual(it.max_covering_seqnum(5)[0], 5)
        self.assertEqual(it.max_covering_seqnum(25), (0, None, None))

    def test_overlapping_fragments_raise(self):
        # First-wins reported 5 as the max covering seqnum even
        # though the second covering fragment holds 9.
        it = packet.FragmentedTombstoneIterator(
            [frag(0, 20, 5), frag(10, 30, 9)], read_seq=100)
        with self.assertRaises(ValueError):
            it.max_covering_seqnum(15)

    def test_empty_fragment_does_not_overlap(self):
        it = packet.FragmentedTombstoneIterator(
            [frag(0, 20, 5), packet.Fragment(10, 10, [], [])],
            read_seq=100)
        self.assertEqual(it.max_covering_seqnum(10)[0], 5)


if __name__ == '__main__':
    unittest.main()
