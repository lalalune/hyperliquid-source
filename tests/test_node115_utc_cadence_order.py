"""RE-012. Offline controls for the #115 UTC gate at 0x154ce40."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-utc-cadence-order'
spec = importlib.util.spec_from_file_location('utc_cadence_gate', PACKET / 'gate.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


class UtcGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.windows = g.Node(), g.registry()
        cls.saved = json.loads((PACKET/'records.json').read_bytes())
        cls.record, = cls.saved['records']
        cls.body = (PACKET/'unlinked-code.bin').read_bytes()
        cls.target = cls.node.read(g.START, g.SIZE)

    def image(self, body=None, places=None):
        r = self.record
        return g.place(body or self.body, g.START, r['source_relocations'], places or r['placements'])

    def test_complete_image(self):
        self.assertEqual(g.check(self.node, self.windows),
                         dict(bytes=416, unlinked=392, linked=416, fields=6))

    def test_gate_is_not_a_predictor(self):
        self.assertNotIn(g.START, {w['start'] for w in self.windows})

    def test_shifted_operands_fail(self):
        for i, (address, basis) in enumerate(self.record['placements']):
            for step in (-8, 4, 8):
                moved = list(self.record['placements'])
                moved[i] = (address+step, basis)
                self.assertNotEqual(self.image(places=moved), self.target)

    def test_exchanged_operands_fail(self):
        places = self.record['placements']
        for i in range(len(places)):
            for j in range(i):
                swapped = list(places)
                swapped[i], swapped[j] = swapped[j], swapped[i]
                self.assertNotEqual(self.image(places=swapped), self.target)

    def test_one_bit_changes_fail(self):
        fields = {i for r in self.record['source_relocations'] for i in range(r['offset'], r['offset']+4)}
        for i in set(range(g.SIZE)) - fields:
            bad = bytearray(self.body)
            bad[i] ^= 1
            self.assertNotEqual(self.image(body=bytes(bad)), self.target)

    def test_changed_callee_or_literal_is_not_placed(self):
        for i, r in enumerate(self.record['source_relocations']):
            rel = [dict(x) for x in self.record['source_relocations']]
            key = 'callee' if r['role'] == 'function' else 'data'
            data = bytearray.fromhex(r[key])
            data[0] ^= 1
            rel[i][key] = data.hex()
            with self.assertRaises(ValueError):
                g.predict(self.node, self.windows, rel)

    def test_source_controls(self):
        forms = {c['form']: (c['size'], c['differing']) for c in self.saved['controls']}
        self.assertEqual(forms.pop('same'), (416, 0))
        self.assertEqual(len(forms), 5)
        for size, differing in forms.values():
            self.assertTrue(size != 416 or differing)


if __name__ == '__main__':
    unittest.main()
