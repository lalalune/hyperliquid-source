"""Static controls for RE-009 #3923, no Cargo cache or captured execution."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-high-quorum-time'
SPEC = importlib.util.spec_from_file_location('quorum_time', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class QuorumTime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.Image(v.TARGET.read_bytes(), True)
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.rows = {r['start']: r for r in json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))['records']}

    def pair(self, a):
        row = self.rows[a]
        off = row['source_offset']
        return self.blob[off:off+row['bytes']], self.node.body(a)

    def test_registered_fdes(self):
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_text(encoding='utf-8'))
        windows = {w['start']: w for w in shard['windows']}
        self.assertEqual(self.rows.keys(), v.SITES.keys())
        for a, r in self.rows.items():
            src, dst = self.pair(a)
            self.assertEqual(self.node.fdes[a], r['fde'])
            self.assertEqual(v.sha(src), r['source_body_sha256'])
            self.assertEqual(v.sha(dst), r['target_body_sha256'])
            orig = windows[a]
            while orig['source']['body_sha256'] != v.sha(src) and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['body_sha256'], v.sha(src))
            self.assertEqual(v.validate(r, src, dst)['raw_equal_bytes'], r['raw_equal_bytes'])
            self.assertEqual(v.controls(r, src, dst), 2 * len(dst))

    def test_same_size_wrong_time_helper(self):
        r = self.rows[v.DIRECT]
        src, dst = self.pair(v.DIRECT)
        for side in ('compiled', 'target'):
            with self.subTest(side=side):
                off = r['relocations'][-1]['offset']
                other = self.rows[v.BUFFER]['relocations'][1][side + '_destination']
                base = r['compiled_va'] if side == 'compiled' else v.DIRECT
                changed = bytearray(src if side == 'compiled' else dst)
                changed[off:off+4] = (other-base-off-4).to_bytes(4, 'little', signed=True)
                pair = (changed, dst) if side == 'compiled' else (src, changed)
                self.assertTrue(v.compare(*pair, r['relocations'])['relocation_qualified'])
                with self.assertRaisesRegex(ValueError, 'destination mismatch'):
                    v.validate(r, *pair)

    def test_wrong_kind_extent_or_missing_field(self):
        for a, r in self.rows.items():
            src, dst = self.pair(a)
            with self.assertRaises(ValueError):
                v.validate(r, src[:-1], dst)
            for i in range(len(r['relocations'])):
                bad = deepcopy(r)
                bad['relocations'][i]['type'] ^= 6
                with self.assertRaises(ValueError):
                    v.validate(bad, src, dst)
                bad['relocations'].pop(i)
                with self.assertRaises(ValueError):
                    v.validate(bad, src, dst)
