"""Static checks for the reserve_accumulators chain of #3923."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-009-node115-abci-high-reserve-accumulators'
spec = importlib.util.spec_from_file_location('reserves', P / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Reserves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.Image(v.TARGET.read_bytes(), True)
        cls.data = json.loads((P / 'records.json').read_bytes())
        cls.rows = {r['start']: r for r in cls.data['records']}
        cls.blob = (P / 'bodies.bin').read_bytes()

    def pair(self, row):
        off = row['source_offset']
        return self.blob[off:off+row['bytes']], self.node.body(row['start'])

    def test_tail_and_full_extents(self):
        v.caller(self.node)
        self.assertEqual(self.data['target_sha256'], v.SHA)
        self.assertEqual(self.data['bodies_sha256'], v.sha(self.blob))
        self.assertEqual(set(self.rows), set(v.TYPES))
        self.assertEqual(len(self.blob), 3340)
        self.assertEqual(sum(len(r['relocations']) for r in self.rows.values()), 67)
        for a, row in self.rows.items():
            src, dst = self.pair(row)
            self.assertEqual(self.node.fdes[a], row['fde'])
            self.assertEqual(row['target_body_sha256'], v.sha(dst))
            self.assertEqual(row['source_body_sha256'], v.sha(src))
            for k, value in v.q.validate(row, src, dst).items():
                self.assertEqual(row[k], value)

    def test_nested_writer_bindings(self):
        for outer, inner in [(v.RESERVE, v.EMA), (v.BUFFERED, v.EMA_BUF)]:
            row = self.rows[outer]
            r, = [r for r in row['relocations'] if r['target_destination'] == inner]
            self.assertEqual(r['compiled_destination'], self.rows[inner]['compiled_va'])
            src, dst = self.pair(row)
            for k in ('type', 'width', 'addend', 'compiled_destination', 'target_destination'):
                bad = copy.deepcopy(row)
                bad['relocations'][row['relocations'].index(r)][k] ^= 1
                with self.assertRaises(ValueError):
                    v.q.validate(bad, src, dst)

    def test_corruption(self):
        v.q.controls(self.data['records'], self.blob, self.node)
        for row in self.rows.values():
            src, dst = self.pair(row)
            with self.assertRaises(ValueError):
                v.q.validate(row, src[:-1], dst)
