"""Replay for RE-008-p09-untriggered-enum-readers (UntriggeredOrder rmp enum readers in node #115)."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_alt_state_decoders_115 import Packet  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-008-p09-untriggered-enum-readers'


class UntriggeredEnumReaders(Packet, unittest.TestCase):
    packet = PACKET
    unsafe_crates = {'b'}

    def test_first_party_rows_name_their_record(self):
        '''deserialize_enum is rmp_serde code instantiated for the derived visitor: a dependency.'''
        self.assertEqual({(w['component'], w['dependency']) for w in self.doc['windows']},
                         {('foundation', 'vendored-crates')})

    def test_only_selected_functions_are_windows(self):
        select = json.loads((self.packet / 'plan.json').read_text())['select']
        wanted = {int(a, 16) for rows in select.values() for a in rows}
        self.assertEqual(wanted, {w['start'] for w in self.doc['windows']})
        for w in self.doc['windows']:
            self.assertIn('deserialize_enum', w['symbol'])
            self.assertIn('UntriggeredOrder', w['symbol'])

    def test_variant_order(self):
        '''The one source change: Trigger is variant 0 (tag s), TrailingStop variant 1 (tag t).'''
        text = (self.packet / 'harness/l/src/book.rs').read_text()
        self.assertIn('#[serde(rename = "s")] Trigger(TriggerOrder<M>), #[serde(rename = "t")] TrailingStop(TrailingStopOrder<M>)', text)


if __name__ == '__main__':
    unittest.main()
