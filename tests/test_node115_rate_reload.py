"""RE-012. Offline controls for the #115 multiplier reload at 0x57d32a0."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-rate-reload'
spec = importlib.util.spec_from_file_location('rate_reload_gate', PACKET / 'gate.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


class RateReload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.windows = g.Node(), g.registry()
        cls.peers = g.Peers(cls.node)
        cls.saved = json.loads((PACKET/'records.json').read_bytes())
        cls.record, = cls.saved['records']
        cls.body = (PACKET/'unlinked-code.bin').read_bytes()
        cls.target = cls.node.read(g.START, g.SIZE)

    def image(self, body=None, places=None):
        r = self.record
        return g.place(body or self.body, g.START, r['source_relocations'], places or r['placements'])

    def predict(self, relocations, windows=None, peers=None):
        return g.predict(self.node, windows or self.windows, relocations, peers or self.peers)

    def test_complete_image(self):
        self.assertEqual(g.check(self.node, self.windows, self.peers),
                         dict(bytes=598, unlinked=534, linked=598, fields=20))

    def test_reload_is_not_a_predictor(self):
        self.assertNotIn(g.START, {w['start'] for w in self.windows})
        at = g.START-self.peers.lo
        self.assertEqual(self.peers.text[at:at+g.SIZE], bytes(g.SIZE))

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
                if places[i][0] != places[j][0]:
                    swapped = list(places)
                    swapped[i], swapped[j] = swapped[j], swapped[i]
                    self.assertNotEqual(self.image(places=swapped), self.target)

    def test_one_bit_changes_fail(self):
        fields = {i for r in self.record['source_relocations'] for i in range(r['offset'], r['offset']+4)}
        for i in set(range(g.SIZE)) - fields:
            bad = bytearray(self.body)
            bad[i] ^= 1
            self.assertNotEqual(self.image(body=bytes(bad)), self.target)

    def test_changed_callee_or_data_is_not_placed(self):
        changed = 0
        for i, r in enumerate(self.record['source_relocations']):
            key = next((k for k in ('callee', 'data') if k in r), None)
            if key is None or g.NAMED in r['symbol']:
                continue
            rel = [dict(x) for x in self.record['source_relocations']]
            data = bytearray.fromhex(r[key])
            data[0] ^= 1
            rel[i][key] = data.hex()
            with self.assertRaises(ValueError):
                self.predict(rel)
            changed += 1
        self.assertEqual(changed, 11)

    def test_missing_registrations_are_not_placed(self):
        named = [w for w in self.windows if g.NAMED in w['label']]
        getter = [w for w in self.windows if w['start'] == g.GETTER]
        self.assertEqual((len(named), len(getter)), (1, 1))
        for gone in (named, getter):
            with self.assertRaises(ValueError):
                self.predict(self.record['source_relocations'], [w for w in self.windows if w not in gone])

    def test_loader_is_the_only_reader_of_the_field(self):
        loader = g.loader(self.peers)
        family = self.peers.users(g.FAILURE, g.CALL)
        self.assertIn(loader, family)
        self.assertEqual(len(family), 11)
        # Every other loader has a caller. This one had only the erased reload.
        self.assertEqual([f for f in family if not self.peers.users(f, g.CALL)], [loader])

    def test_source_controls(self):
        forms = {c['form']: (c['size'], c['differing']) for c in self.saved['controls']}
        self.assertEqual((forms.pop('same'), forms.pop('error_by_ref')), ((598, 0), (598, 0)))
        self.assertEqual(len(forms), 5)
        for size, differing in forms.values():
            self.assertTrue(size != 598 or differing)


if __name__ == '__main__':
    unittest.main()
