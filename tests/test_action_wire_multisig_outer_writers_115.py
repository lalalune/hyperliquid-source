"""RE-005 #3912. Independent linkage of both inline MultiSig writers."""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-multisig-outer-writers'
sys.path.insert(0, str(HERE))
import outer_writers as outer


class OuterWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = outer.model.load_image(outer.TARGET, outer.SHA)
        cls.specs = json.loads((HERE / 'compiler.json').read_bytes())
        cls.sources = {k: bytes.fromhex((HERE / (k+'.hex')).read_text(encoding='utf-8')) for k in outer.ROUTES}
        cls.report, cls.encoded = outer.analyze(cls.node, cls.specs, cls.sources)

    def test_complete_extents_and_relocations(self):
        self.assertEqual(self.encoded, bytes.fromhex((HERE / 'placed.hex').read_text(encoding='utf-8')))
        self.assertEqual(len(self.encoded), 1482)
        self.assertEqual(outer.render(self.report), (HERE / 'comparison.json').read_text(encoding='utf-8'))
        self.assertEqual(len({v['symbol'] for v in self.specs.values()}), 2)
        for kind, size, raw, count in [('collection', 754, 672, 24), ('sequence', 728, 653, 23)]:
            row = self.report['records'][kind]
            fields = self.specs[kind]['fields']
            self.assertEqual(len(fields), count)
            self.assertEqual(row['rejected_shifts'], [f['offset'] for f in fields])
            self.assertEqual(row['before']['raw_equal_bytes'], raw)
            self.assertEqual(row['before']['equal_non_relocation_bytes'], size-4*count)
            self.assertEqual(row['after']['raw_equal_bytes'], size)
            self.assertEqual(row['after']['relocation_bytes'], 0)
            self.assertEqual(len(row['anchors']['loop_sites']), 3)
            self.assertEqual(list(row['anchors']['tags']), ['Action', 'MultiSig', 'type', 'multiSig'])

    def test_wrong_address_helpers(self):
        for kind, row in self.report['records'].items():
            refs = row['anchors']['address_references']
            roles = row['anchors']['bindings']
            self.assertEqual(len(refs), 3)
            self.assertEqual([s for s in refs if not refs[s]], [roles['H160']])
            for candidate in refs:
                if candidate != roles['H160']:
                    wrong = dict(roles, H160=candidate)
                    result = outer.place(kind, self.specs[kind], self.sources[kind], wrong)
                    self.assertNotEqual(result, outer.extent(self.node, row['start']))

    def test_invalid_source_and_caller(self):
        for kind, row in self.report['records'].items():
            facts = row['anchors']
            source = self.sources[kind]
            spec = self.specs[kind]
            with self.assertRaisesRegex(ValueError, 'Rust section'):
                outer.place(kind, spec, source[:-1], facts['bindings'])
            bad = dict(spec, fields=[dict(f) for f in spec['fields']])
            bad['fields'][0]['addend'] += 8
            with self.assertRaisesRegex(ValueError, 'source edge'):
                outer.place(kind, bad, source, facts['bindings'])
            dispatch = facts['bindings']['Action']
            pc = facts['dispatch_site']-dispatch
            action = bytearray(outer.extent(self.node, dispatch))
            for i in range(4):
                off = pc-97+21*i+17
                action[off] ^= 1
                with self.assertRaisesRegex(ValueError, 'tag value'):
                    outer.caller_tags(self.node, action, dispatch, pc)
                action[off] ^= 1


if __name__ == '__main__':
    unittest.main()
