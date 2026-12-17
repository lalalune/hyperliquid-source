"""RE-012. Offline controls for the placed #115 timed attempt 0x47849c0 and sampler 0x1562120."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-timed-attempt-placement'
spec = importlib.util.spec_from_file_location('timed_attempt_placement_gate', PACKET / 'gate.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


class TimedAttemptPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.windows = g.Node(), g.registry()
        cls.peers = {n: g.Peers(cls.node, n) for n in g.WINDOWS}
        cls.saved = json.loads((PACKET/'records.json').read_bytes())
        cls.records = {r['name']: r for r in cls.saved['records']}
        raw = (PACKET/'unlinked-code.bin').read_bytes()
        cls.body = {n: raw[r['offset']:r['offset']+g.WINDOWS[n][1]] for n, r in cls.records.items()}
        cls.target = {n: cls.node.read(*g.WINDOWS[n]) for n in g.WINDOWS}

    def image(self, name, body=None, places=None):
        r = self.records[name]
        return g.image(body or self.body[name], g.WINDOWS[name][0], r['source_relocations'], places or r['placements'])

    def predict(self, name, relocations=None, windows=None):
        return g.predict(self.node, g.outside(windows or self.windows, name),
                         relocations or self.records[name]['source_relocations'], self.peers[name])

    def test_complete_images(self):
        self.assertEqual(g.check(self.node, self.windows, self.peers),
                         dict(bytes=1294, unlinked=1110, linked=1294, fields=46))

    def test_window_is_not_a_predictor(self):
        for name, (start, size) in g.WINDOWS.items():
            self.assertNotIn(start, {w['start'] for w in g.outside(self.windows, name)})
            at = start-self.peers[name].lo
            self.assertEqual(self.peers[name].text[at:at+size], bytes(size))

    def test_shifted_operands_fail(self):
        for name, r in self.records.items():
            for i, (address, basis) in enumerate(r['placements']):
                for step in (-8, 4, 8):
                    moved = list(r['placements'])
                    moved[i] = (address+step, basis)
                    self.assertNotEqual(self.image(name, places=moved), self.target[name])

    def test_one_bit_changes_fail(self):
        for name, r in self.records.items():
            fields = {i for x in r['source_relocations'] for i in range(x['offset'], x['offset']+4)}
            for i in set(range(len(self.body[name]))) - fields:
                bad = bytearray(self.body[name])
                bad[i] ^= 1
                self.assertNotEqual(self.image(name, body=bytes(bad)), self.target[name])

    def test_changed_callee_or_data_is_not_placed(self):
        for name, r in self.records.items():
            for i, x in enumerate(r['source_relocations']):
                key = next((k for k in ('callee', 'data', 'tail') if k in x), None)
                if key is None:
                    self.assertIn(x['role'], ('unwind', 'insert', 'clock', 'lock', 'gate',
                                              'thread_local', 'counter', 'location'))
                    continue
                rel = [dict(y) for y in r['source_relocations']]
                data = bytearray.fromhex(x[key])
                data[0] ^= 1
                rel[i][key] = data.hex()
                with self.assertRaises(ValueError):
                    self.predict(name, rel)

    def test_missing_registrations_are_not_placed(self):
        for name, gone in (('attempt', lambda w: g.NAMED in w['label']),
                           ('attempt', lambda w: w['start'] == g.INSERT[0]),
                           ('attempt', lambda w: g.GATE in str(w['evidence'])),
                           ('sampler', lambda w: '4fork12fork_handler' in w['label'])):
            left = [w for w in self.windows if not gone(w)]
            self.assertLess(len(left), len(self.windows))
            with self.assertRaises(ValueError):
                self.predict(name, windows=left)

    def test_equal_drops_are_told_apart_by_order_only(self):
        rel = self.records['attempt']['source_relocations']
        rows = [r for r in rel if r['role'] in g.ORDER]
        self.assertEqual(sorted(r['role'] for r in rows), sorted(g.ORDER))
        self.assertEqual(rows[0]['callee'], rows[1]['callee'])
        self.assertEqual(len(g.drops(self.node, self.windows, self.peers['attempt'], rows[0])), 2)
        swap = dict(zip(g.ORDER, g.ORDER[::-1]))
        places = self.predict('attempt', [dict(r, role=swap.get(r['role'], r['role'])) for r in rel])
        self.assertNotEqual(self.image('attempt', places=places), self.target['attempt'])

    def test_equal_panic_bodies_are_told_apart_by_callers(self):
        r = next(r for r in self.records['sampler']['source_relocations'] if r['role'] == 'failure')
        self.assertGreater(len(g.bodies(self.node, self.windows, r)), 1)


if __name__ == '__main__':
    unittest.main()
