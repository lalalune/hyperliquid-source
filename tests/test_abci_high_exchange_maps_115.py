"""RE-009 #3923, direct replay of Exchange field and scheduled-cancel writers."""
from copy import deepcopy
import importlib.util
import json
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-node115-abci-high-exchange-maps'
SPEC = importlib.util.spec_from_file_location('exchange_maps', PACKET / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import unfilled  # noqa: E402


class ExchangeMaps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.q.Image(v.q.TARGET.read_bytes(), True)
        cls.result = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        cls.blob = (PACKET / 'bodies.bin').read_bytes()

    def test_strict_bindings(self):
        rows = self.result['records']
        self.assertEqual([r['start'] for r in rows], list(v.SIZES))
        shard = json.loads((ROOT / 'research/byte-windows/fp-abci.json').read_text(encoding='utf-8'))
        for r in rows:
            a = r['start']
            w, = [unfilled(w) for w in shard['windows'] if w['start'] == a]
            self.assertEqual(self.node.fdes[a], r['fde'])
            if a in v.FIELDS:
                _, key, literal, seq = v.FIELDS[a]
                self.assertEqual(self.node.read('.rodata', literal, len(key)), key)
                self.assertEqual(self.node.calls(seq), r['sequence']['target_calls'])
            else:
                self.assertIn(a, self.node.calls(v.FIELDS[v.SCHEDULED][3]))
            offset = r['source_offset']
            src = self.blob[offset:offset+r['bytes']]
            self.assertEqual(w['source']['body_sha256'], v.q.sha(src))
            self.assertEqual(w['target_body_sha256'], v.q.sha(self.node.body(a)))
            self.assertEqual(v.check(r, src, self.node.body(a))['equal_non_relocation_bytes'], len(src)-4*len(v.SITES[a]))
            self.assertEqual(r['fde']['end'] - a, len(src))
        for key in ('target_destination', 'compiled_destination'):
            self.assertNotEqual(rows[0]['relocations'][2][key], rows[1]['relocations'][2][key])

    def test_mutations(self):
        v.controls(self.result, self.blob, self.node)
        for row in self.result['records']:
            a, off = row['start'], row['source_offset']
            src = self.blob[off:off+row['bytes']]
            for i in range(len(row['relocations'])):
                for key in ('type', 'addend', 'offset'):
                    bad = deepcopy(row)
                    bad['relocations'][i][key] ^= 1
                    with self.assertRaises(ValueError):
                        v.check(bad, src, self.node.body(a))
            with self.assertRaises(ValueError):
                v.check(row, src, self.node.body(a)[:-1])
