"""RE-009 #3923, vpv writer reproducibility and relocation controls."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-high-exchange-versions'
SPEC = importlib.util.spec_from_file_location('versions', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class ExchangeVersions(unittest.TestCase):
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
        self.assertEqual(v.relative(self.node.data, v.SLOT), v.FORMATTER)
        for r in rows:
            a = r['start']
            w, = [w for w in shard['windows'] if w['start'] == a]
            self.assertEqual(self.node.fdes[a], r['fde'])
            self.assertEqual(w['end'], self.node.fdes[a]['end'])
            offset = r['source_offset']
            src = self.blob[offset:offset+r['bytes']]
            orig = w
            while orig['source']['body_sha256'] != v.q.sha(src) and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['body_sha256'], v.q.sha(src))
            self.assertEqual(w['target_body_sha256'], v.q.sha(self.node.body(a)))
            self.assertEqual(v.check(r, src, self.node.body(a))['equal_non_relocation_bytes'],
                             len(src)-4*len(v.SITES[a]))
            for role, addr in v.SITES[a]:
                if isinstance(role, bytes):
                    self.assertEqual(self.node.read('.rodata', addr, len(role)), role)
        for row in rows[1:]:
            self.assertIn(row['start'], self.node.calls(0x52845b0))
            self.assertIn(row['compiled_va'], rows[0]['pair']['calls'])

    def test_corruption(self):
        v.controls(self.result, self.blob, self.node)
        for row in self.result['records']:
            a, off = row['start'], row['source_offset']
            src = self.blob[off:off+row['bytes']]
            for i, field in enumerate(row['relocations']):
                keys = ['type', 'addend', 'offset', 'width']
                if field['type'] == 9:
                    keys.extend(['compiled_pointee', 'target_pointee'])
                for key in keys:
                    bad = deepcopy(row)
                    bad['relocations'][i][key] ^= 1
                    with self.assertRaises(ValueError):
                        v.check(bad, src, self.node.body(a))
            with self.assertRaises(ValueError):
                v.check(row, src, self.node.body(a)[:-1])
