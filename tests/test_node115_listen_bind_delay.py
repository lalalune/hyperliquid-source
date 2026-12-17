"""RE-012. Offline controls for the three #115 listener delay polls."""
import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-listen-bind-delay'
spec = importlib.util.spec_from_file_location('listen_bind_delay_placement', PACKET / 'placement.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class DelayPolls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.windows = p.Node(), p.registry()
        cls.saved = json.loads((PACKET/'records.json').read_bytes())
        cls.raw = (PACKET/'unlinked-code.bin').read_bytes()

    def each(self):
        for r in self.saved['records']:
            n = r['end']-r['start']
            yield r, self.raw[r['offset']:r['offset']+n], self.node.read(r['start'], n)

    def test_complete_images(self):
        totals = p.check(self.node, self.windows)
        self.assertEqual(totals, dict(bytes=2694, unlinked=2425, linked=2694, fields=75, placed=75))

    def test_measured_bodies_are_not_predictors(self):
        self.assertFalse({w['start'] for w in self.windows} & set(p.POLLS))

    def test_shifted_operands_fail(self):
        for r, body, target in self.each():
            for i, (address, basis) in enumerate(r['placements']):
                moved = list(r['placements'])
                moved[i] = (address+8, basis)
                self.assertNotEqual(p.place(body, r['start'], r['source_relocations'], moved), target)

    def test_one_bit_changes_fail(self):
        for r, body, target in self.each():
            fields = {i for m in r['source_relocations'] for i in range(m['offset'], m['offset']+4)}
            for i in set(range(len(body))) - fields:
                bad = bytearray(body)
                bad[i] ^= 1
                self.assertNotEqual(p.place(bad, r['start'], r['source_relocations'], r['placements']), target)

    def test_other_compilation_units_fail(self):
        # The same source body occurs twice. Exchanging the predictions of
        # one role between the units must never reproduce either copy.
        a, b = (x for x in self.each() if len(x[1]) == 955)
        self.assertEqual(a[1], b[1])
        changed = 0
        for (r, body, target), (other, _, _) in ((a, b), (b, a)):
            for i, (mine, its) in enumerate(zip(r['placements'], other['placements'], strict=True)):
                if mine != its:
                    swapped = list(r['placements'])
                    swapped[i] = its
                    self.assertNotEqual(p.place(body, r['start'], r['source_relocations'], swapped), target)
                    changed += 1
        self.assertEqual(changed, 24)

    def test_location_copies(self):
        # Ten copies of each first-party record exist, only one per unit fits.
        for line, column in ((75, 5), (74, 57), (63, 46)):
            copies = self.node.locations(p.LU, line, column)
            self.assertEqual(len(copies), 10)
            chosen = {min(copies, key=lambda c: abs(self.node.neighbourhood(c)-s)) for s in p.POLLS}
            self.assertEqual(len(chosen), 3)


if __name__ == '__main__':
    unittest.main()
