"""RE-009 #3923, abstraction writer reproducibility and relocation controls."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-high-exchange-abstraction'
SPEC = importlib.util.spec_from_file_location('abstraction', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class ExchangeAbstraction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.q.Image(v.q.TARGET.read_bytes(), True)
        cls.result = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def test_registered_functions(self):
        rows = self.result['records']
        self.assertEqual(self.result['target_sha256'], v.q.SHA)
        self.assertEqual(self.result['bodies_sha256'], v.q.sha(self.blob))
        self.assertEqual([r['start'] for r in rows], list(v.SIZES))
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_text(encoding='utf-8'))
        for r in rows:
            a = r['start']
            self.assertEqual(self.node.fdes[a], r['fde'])
            offset = r['source_offset']
            src = self.blob[offset:offset+r['bytes']]
            if a in v.FIELDS:
                w, = [w for w in shard['windows'] if w['start'] == a]
                self.assertEqual(w['end'], self.node.fdes[a]['end'])
                orig = w
                while orig['source']['body_sha256'] != v.q.sha(src) and 'prior_candidate' in orig:
                    orig = orig['prior_candidate']
                self.assertEqual(orig['source']['body_sha256'], v.q.sha(src))
                self.assertEqual(w['target_body_sha256'], v.q.sha(self.node.body(a)))
                jump, = [x for x in r['relocations'] if x['role'] == v.ENUM]
                target, = [value for value in rows if value['start'] == v.FIELDS[a]]
                self.assertEqual(jump['compiled_destination'], target['compiled_va'])
                self.assertEqual(jump['target_destination'], target['start'])
            else:
                field = r['relocations'][0]
                self.assertEqual(v.dispatch(self.node, a, field['target_destination'], a, False),
                                 field['target_table'])
                self.assertEqual(''.join(i['tag'] for i in field['compiled_table']), 'eizup')
            self.assertEqual(v.check(r, src, self.node.body(a))['equal_non_relocation_bytes'],
                             len(src)-4*len(v.SITES[a]))
            for role, addr in v.SITES[a]:
                if isinstance(role, bytes):
                    self.assertEqual(self.node.read('.rodata', addr, len(role)), role)

    def test_tables_reject_changes(self):
        for row in self.result['records'][2:]:
            a, off = row['start'], row['source_offset']
            src = self.blob[off:off+row['bytes']]
            for side in ['compiled_table', 'target_table']:
                for i in range(5):
                    bad = deepcopy(row)
                    table = bad['relocations'][0][side]
                    table[i], table[i-1] = table[i-1], table[i]
                    with self.assertRaises(ValueError):
                        v.check(bad, src, self.node.body(a))
                    bad = deepcopy(row)
                    bad['relocations'][0][side][i]['displacement'] ^= 1
                    with self.assertRaises(ValueError):
                        v.check(bad, src, self.node.body(a))

    def test_corruption(self):
        v.controls(self.result, self.blob, self.node)
        for row in self.result['records']:
            a, off = row['start'], row['source_offset']
            src = self.blob[off:off+row['bytes']]
            for i, field in enumerate(row['relocations']):
                keys = ['type', 'addend', 'offset', 'width']
                for key in keys:
                    bad = deepcopy(row)
                    bad['relocations'][i][key] ^= 1
                    with self.assertRaises(ValueError):
                        v.check(bad, src, self.node.body(a))
            with self.assertRaises(ValueError):
                v.check(row, src, self.node.body(a)[:-1])
