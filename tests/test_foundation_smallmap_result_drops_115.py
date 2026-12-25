"""Recheck the node 115 Result<SmallMap<K, V>, serde_json::Error> drop windows against the captured bytes."""
from hashlib import sha256
import csv
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from packet_files import as_registered

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-smallmap-result-drops'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def load_build():
    import os
    cwd = os.getcwd(); os.chdir(ROOT)
    try:
        spec = importlib.util.spec_from_file_location('smallmap_drops_build', HERE / 'build.py')
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    finally:
        os.chdir(cwd)
    return mod


class SmallMapResultDrops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = load_build()
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = cls.build.Image(data)
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in as_registered(reg['windows'], HERE.name)}
        cls.pinned = reg['evidence_sha256']
        rows = csv.DictReader(open(ROOT / 'work/index/node-115-fde.tsv'), delimiter=chr(9))
        cls.fdes = {int(r['start_va'], 16): int(r['end_va'], 16) for r in rows if r['section'] == '.text'}

    def body(self, b):
        return self.blob[b['offset']:b['offset'] + b['length']]

    def test_pins(self):
        self.assertEqual(self.sha, TARGET)
        self.assertFalse(self.doc['captured_binary_executed'])
        for name in ('windows.json', 'bodies.bin'):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies:
            self.assertEqual(sha256(self.body(b)).hexdigest(), b['body_sha256'])

    def test_records(self):
        by_off = {b['offset']: b for b in self.bodies}
        callees = {(b['symbol'], b['build'], b['body_sha256']): b for b in self.bodies if b['role'] == 'callee'}
        fx = self.doc['fixed_destinations']
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        self.assertEqual(sum(r['end'] - r['start'] for r in self.doc['records']), self.doc['summary']['bytes'])
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component'], w['dependency']), (r['start'], r['end'], 'foundation', 'rust-core'))
            self.assertEqual(self.fdes[r['start']], r['end'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            b = by_off[r['source_offset']]
            self.assertEqual((b['role'], b['symbol'], b['build']), ('drop', r['body'], r['build']))
            src = self.body(b)
            target = self.img.rd(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            res = compare(src, target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r['relocations'])['relocation_qualified'])
            fixed = {}
            for d in r['relocation_destinations']:
                if d['role'] == 'callee':
                    va = int(d['fde_start'], 16)
                    self.assertEqual(self.fdes[va] - va, d['fde_length'])
                    c = callees[(d['callee_symbol'], r['build'], d['callee_body_sha256'])]
                    ct = self.img.rd(va, d['fde_length'])
                    if d['callee_criterion'] == 'relocation-qualified':
                        self.assertTrue(compare(self.body(c), ct, c['relocations'])['relocation_qualified'])
                    else:
                        self.assertEqual(d['callee_criterion'], 'instruction-multiset')
                        self.assertEqual(self.build.multiset(self.body(c)), self.build.multiset(ct))
                else:
                    fixed.setdefault(d['role'], set()).add(d['slot'])
            self.assertEqual({k: sorted(v) for k, v in fixed.items()}, fx[r['build']])

    def test_multiset_discriminates_layouts(self):
        canon = 0x2474870
        n = self.fdes[canon] - canon
        target = self.build.multiset(self.img.rd(canon, n))
        same = {b['symbol'] for b in self.bodies if b['role'] == 'callee' and b['length'] == n and '8BTreeMap' in b['symbol']}
        hits = {s for s in same if self.build.multiset(self.body(next(b for b in self.bodies if b['symbol'] == s))) == target}
        self.assertTrue(hits)
        self.assertLess(len(hits), len(same) // 4)

    def test_no_overlap_and_controls(self):
        mine = [w for w in self.reg.values() if w['id'].startswith(self.build.PREFIX)]
        self.assertEqual(len(mine), len(self.doc['records']))
        others = [w for w in self.reg.values() if w['target'] == 'node115' and not w['id'].startswith(self.build.PREFIX)]
        for w in mine:
            self.assertFalse([o['id'] for o in others if o['start'] < w['end'] and w['start'] < o['end']])
        for c in self.doc['already_registered_controls']:
            self.assertIsNone(c['id'])
            self.assertTrue(all(x in self.reg for x in c['registered_by']))


if __name__ == '__main__':
    unittest.main()
