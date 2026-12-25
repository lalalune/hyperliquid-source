"""Offline checks for #3923 upper state map and value writers."""
import copy
import sys
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-high-state-maps'
spec = importlib.util.spec_from_file_location('state_maps', PACKET / 'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import unfilled  # noqa: E402


class StateMaps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.Image(v.TARGET.read_bytes(), True)
        cls.data = json.loads((PACKET / 'records.json').read_bytes())
        cls.rows = {r['start']: r for r in cls.data['records']}
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def pair(self, row):
        off = row['source_offset']
        return self.blob[off:off+row['bytes']], self.node.body(row['start'])

    def test_registered_fdes(self):
        self.assertEqual(self.data['target_sha256'], v.SHA)
        self.assertEqual(set(self.rows), set(v.SIZES))
        self.assertEqual(v.sha(self.blob), self.data['bodies_sha256'])
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_bytes())
        windows = {w['start']: unfilled(w) for w in shard['windows'] if w['start'] in self.rows}
        for a, row in self.rows.items():
            src, dst = self.pair(row)
            self.assertEqual(self.node.fdes[a], row['fde'])
            self.assertEqual(row['target_body_sha256'], v.sha(dst))
            self.assertEqual(row['source_body_sha256'], v.sha(src))
            self.assertEqual(windows[a]['end'], row['end'])
            self.assertEqual(windows[a]['source']['body_sha256'], v.sha(src))
            self.assertEqual(list(v.operands(self.node, a)),
                             [(r['offset'], r['type'], r['target_destination'])
                              for r in row['relocations']])
            for k, value in v.validate(row, src, dst).items():
                self.assertEqual(row[k], value)
        self.assertEqual(len(self.blob), 3376)
        self.assertEqual(sum(len(r['relocations']) for r in self.rows.values()), 47)

    def test_masked_redirects(self):
        v.controls(self.data['records'], self.blob, self.node)

    def test_corrupt_relocation_records_and_short_body(self):
        for row in self.rows.values():
            src, dst = self.pair(row)
            for key in ('type', 'width', 'offset', 'addend', 'compiled_destination',
                        'target_destination', 'symbol_value'):
                bad = copy.deepcopy(row)
                bad['relocations'][0][key] ^= 1
                with self.assertRaises(ValueError):
                    v.validate(bad, src, dst)
            with self.assertRaises(ValueError):
                v.validate(row, src[:-1], dst)
            bad = copy.deepcopy(row)
            bad['relocations'].pop()
            with self.assertRaises(ValueError):
                v.validate(bad, src, dst)

    def test_same_size_different_row_strides(self):
        src, _ = self.pair(self.rows[v.REFERRAL])
        genesis, _ = self.pair(self.rows[v.GENESIS])
        self.assertEqual([i for i in range(216) if src[i] != genesis[i]], [124, 135, 146])
        self.assertEqual((src[124], genesis[124]), (4, 5))
