"""Replay and controls for RE-008-node115-container-instances."""
import unittest
from pathlib import Path

from test_alt_state_decoders_115 import Packet

ROOT = Path(__file__).resolve().parents[1]


class ContainerInstances(Packet, unittest.TestCase):
    packet = ROOT / 'research/work-items/RE-008-node115-container-instances'
    unsafe_crates = {'l', 'b'}      # the inherited thread-local and allocator shims

    def test_first_party_rows_name_their_record(self):
        # Record types only fix layouts here, so no row may claim a domain component.
        self.assertEqual({w['component'] for w in self.doc['windows']}, {'foundation'})
        self.assertEqual({w['dependency'] for w in self.doc['windows']}, {'vendored-crates'})

    def test_leg_map_is_two_newtypes(self):
        src = (self.packet / 'harness/l/src/exch.rs').read_text()
        base = (ROOT / 'research/work-items/RE-008-fam-a-order-decoders/state/l/src/exch.rs').read_text()
        self.assertIn('pub struct LegMap<T>(pub EnumMap<T>);', src)
        self.assertNotIn('EnumMap', base)
        rows = [w for w in self.doc['windows'] if 'deserialize_newtype_struct::<<fam_a_decode::exch::LegMap' in w['symbol']]
        self.assertEqual([w['start'] for w in rows], [0x17e6120, 0x17f0d00, 0x47c2fe0, 0x47ce680])


# The imported mixin must not run again from this module.
del Packet

if __name__ == '__main__':
    unittest.main()
