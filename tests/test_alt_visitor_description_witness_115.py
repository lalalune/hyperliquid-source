"""Replay the outside-witness placement of Serde visitor descriptions on node #115."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-007-alt-visitor-description-witness'
sys.path.insert(0, str(ROOT / 'tools'))
import importlib.util  # noqa: E402

SPEC = importlib.util.spec_from_file_location('alt_visitor_witness', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class VisitorDescriptionWitness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = REBUILD.Image()
        cls.document = json.loads((PACKET / 'comparison.json').read_text())
        cls.placed = (PACKET / 'placed.bin').read_bytes()

    def test_linked_bodies_equal_the_target_and_reverse(self):
        self.assertEqual(len(self.document['records']), 311)
        for row in self.document['records']:
            body = self.placed[row['offset']:row['offset'] + 25]
            self.assertEqual(body, self.image.body(row['start'], row['end']), row['id'])
            unlinked = body[:14] + bytes(4) + body[18:]
            self.assertEqual(REBUILD.digest(unlinked), row['unlinked_sha256'])
            self.assertEqual(REBUILD.place(unlinked, row['start'], row['destination']), body)

    def test_prediction_does_not_read_the_placed_operands(self):
        """Destroying every operand in the target must leave all predictions unchanged."""
        starts = {r['start']: len(r['name']) for r in self.document['records']}
        expected = {r['start']: r['destination'] for r in self.document['records']}
        original = self.image.text
        damaged = bytearray(original)
        for start in starts:
            struct.pack_into('<I', damaged, start - self.image.text_va + REBUILD.FIELD, 0x7fffffff)
        try:
            self.image.text = bytes(damaged)
            plan = REBUILD.predict(self.image, starts)
        finally:
            self.image.text = original
        self.assertEqual({k: v.get('destination') for k, v in plan.items()}, expected)

    def test_wrong_length_or_lost_witness_yields_no_prediction(self):
        row = self.document['records'][0]
        plan = REBUILD.predict(self.image, {row['start']: len(row['name']) + 1})
        self.assertEqual(plan[row['start']]['status'], 'no-witness')
        slot = row['vtable'] + 24
        saved = self.image.relative.pop(slot)
        try:
            plan = REBUILD.predict(self.image, {row['start']: len(row['name'])})
        finally:
            self.image.relative[slot] = saved
        self.assertNotIn(row['vtable'], [p.get('vtable') for p in plan.values()])

    def test_refuted_prediction_stays_recorded(self):
        self.assertEqual([r['id'] for r in self.document['refuted_predictions']],
                         ['node115-fp-dbg-w1-exchange-4d9c060'])
        self.assertEqual(self.document['summary']['all_components_total'],
                         {'confirmed': 714, 'no-witness': 793, 'refuted': 1, 'repeated-literal': 140})


if __name__ == '__main__':
    unittest.main()
