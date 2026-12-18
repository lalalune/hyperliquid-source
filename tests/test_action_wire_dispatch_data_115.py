"""RE-005 #3912. Action serializer data placement and its remaining call masks."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-action-dispatch-data'
sys.path.insert(0, str(HERE))
import dispatch_data as data


class ActionDispatcherData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = data.model.load_image(data.NODE, data.SHA)
        cls.report, cls.archive, cls.text = data.analyze(cls.image)
        cls.rows = cls.report['records']

    def test_regenerate_from_unlinked_sections(self):
        for path, expected in data.render(self.report, self.archive, self.text).items():
            self.assertEqual(data.sha((HERE/path).read_bytes()), data.sha(expected.encode()), path)
        self.assertEqual((len(self.rows), len(self.archive)), (11, 112264))
        self.assertEqual(len(self.text.splitlines())-1, 4092)
        self.assertEqual(sum(r['placed'] for r in self.rows), 2741)
        self.assertEqual(sum(r['shifted_rejected'] for r in self.rows), 4092)
        self.assertEqual(sum(r['before']['raw_equal_bytes'] for r in self.rows), 97931)
        self.assertEqual(sum(r['after']['raw_equal_bytes'] for r in self.rows), 108872)
        self.assertEqual(sum(len(r['relocations']) for r in self.rows), 999)
        self.assertEqual([r['pool'] for r in self.rows], [0]*4+[1]*3+[2]*4)

    def test_only_call_masks_survive(self):
        history = ROOT/'research/work-items/RE-005-i3912-action-compiler-windows/historical.json'
        live = {w['start']: w for w in json.loads(history.read_bytes())}
        for i, row in enumerate(self.rows):
            window = live[row['start']]
            base = 'research/work-items/RE-005-i3912-action-'
            chain = ['rmp-fields', 'rmp-calls', 'enum-calls', 'dispatch-calls', 'dispatch-data']
            for step, earlier in zip(chain, chain[1:]):
                if window['evidence'] == f'{base}{step}/comparison.json':
                    window = window['prior_candidate']
                    self.assertEqual(window['evidence'], f'{base}{earlier}/comparison.json')
            old = window['prior_candidate']
            for key in ('start', 'end', 'id', 'target', 'component', 'source_kind', 'target_body_sha256'):
                self.assertEqual(window[key], old[key])
            self.assertEqual(window['source']['body_sha256'], row['source_body_sha256'])
            self.assertEqual(old['source']['body_sha256'], row['prior_sha256'])
            self.assertEqual(window['relocations']['pointer'], ['records', i, 'relocations'])
            self.assertEqual(ROOT/window['relocations']['path'], HERE/'comparison.json')
            self.assertTrue(all(f['kind'] == 4 for f in row['relocations']))
            self.assertTrue(row['after']['relocation_qualified'])
            self.assertFalse(row['after']['raw_equal'])
            self.assertEqual(row['after']['relocation_bytes'], 4*len(row['relocations']))

    def test_each_jump_table_must_reach_the_right_arm(self):
        for row in self.rows:
            start, table, arms = row['start'], row['table'], row['arm_offsets']
            self.assertEqual(len(set(arms)), 92)
            pos = self.image.offset(table)
            raw = self.image.blob[pos:pos+4*92]
            layouts = {start: (None, arms, None)}
            self.assertEqual(data.find_tables(table, raw, layouts), {start: table})
            for i in range(92):
                bad = bytearray(raw)
                bad[i*4] ^= 1
                with self.assertRaisesRegex(ValueError, 'no complete table'):
                    data.find_tables(table, bad, layouts)
            with self.assertRaisesRegex(ValueError, 'no complete table'):
                data.find_tables(table, raw[:-1], layouts)

    def test_missing_and_ambiguous_strings(self):
        with self.assertRaisesRegex(ValueError, 'ambiguous span'):
            data.tightest({'a': [0, 100], 'b': [4, 104]})
        with self.assertRaisesRegex(ValueError, 'ambiguous constant'):
            data.tightest({'a': [0], 'b': [4, 8], 'c': [16]})
        with self.assertRaisesRegex(ValueError, 'ambiguous family'):
            data.nearest([10, 20, 50], 15)
        section = self.image.named['.rodata']
        pos = section['offset']
        raw = bytearray(self.image.blob[pos:pos+section['size']])
        for run in self.report['pools']['runs'].values():
            index = run['starts'][1]-section['address']
            raw[index] ^= 1
            with self.assertRaisesRegex(ValueError, 'string run count'):
                data.pools(section['address'], raw, data.schema())
            raw[index] ^= 1

    def test_bad_placements_and_non_field_corruption(self):
        names = data.schema()
        inputs, order = data.compiler_inputs(names)
        prior = data.previous(inputs)
        section = self.image.named['.rodata']
        pos = section['offset']
        rodata = self.image.blob[pos:pos+section['size']]
        predictions, _ = data.predict(section['address'], rodata, names, inputs, order)
        for start, placement in predictions.items():
            addresses = placement['addresses'].copy()
            off = next(iter(addresses))
            role, addr = addresses[off]
            addresses[off] = (role, addr+8)
            with self.assertRaisesRegex(ValueError, 'data reference mismatch'):
                data.verify_one(self.image, start, *inputs[start], prior[start],
                                dict(placement, addresses=addresses))
            old, fields = prior[start]
            wrong = bytes([old[0]^1])+old[1:]
            with self.assertRaisesRegex(ValueError, 'prior candidate'):
                data.verify_one(self.image, start, *inputs[start], (wrong, fields), placement)


if __name__ == '__main__':
    unittest.main()
