"""Recheck the node 115 drop_in_place::<Vec<(A, B)>> windows and their element-drop callees against the captured bytes."""
from hashlib import sha256
import csv
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from packet_files import as_registered

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-pair-vec-drop-variants'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def load_build():
    cwd = os.getcwd(); os.chdir(ROOT)
    try:
        spec = importlib.util.spec_from_file_location('pairvec_build', HERE / 'build.py')
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    finally:
        os.chdir(cwd)
    return mod


class PairVecDropVariants(unittest.TestCase):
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
        self.assertEqual(len(self.bodies), 2 * len(self.build.LAYOUTS))
        binding = json.loads((ROOT / self.doc['fixed_destinations_from']).read_text())['fixed_destinations']
        self.assertEqual(binding, self.doc['fixed_destinations'])

    def test_records(self):
        by_off = {b['offset']: b for b in self.bodies}
        fx = self.doc['fixed_destinations']
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        self.assertEqual(sum(r['end'] - r['start'] for r in self.doc['records']), self.doc['summary']['bytes'])
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component'], w['dependency']), (r['start'], r['end'], 'foundation', 'rust-core'))
            self.assertEqual(self.fdes[r['start']], r['end'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            b = by_off[r['source_offset']]
            self.assertEqual((b['kind'], b['symbol']), ('vec_drop', r['body']))
            src = self.body(b); target = self.img.rd(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            res = compare(src, target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            for other in self.bodies:
                if other['kind'] == 'vec_drop' and other['length'] == b['length'] and self.body(other) != src:
                    self.assertFalse(compare(self.body(other), target, other['relocations'])['relocation_qualified'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r['relocations'])['relocation_qualified'])
            dests = [self.build.resolve(self.img, r['start'], rel) for rel in b['relocations']]
            self.assertEqual(dests, r['relocation_destinations'])
            fixed, per = self.build.summarize(dests)
            self.assertTrue(all(v == [fx[k]] for k, v in fixed.items()))
            e = by_off[r['element_drop']['source_offset']]
            self.assertEqual((e['kind'], self.build.layout(e['symbol'])), ('elem_drop', self.build.layout(b['symbol'])))
            ev = int(per['elem_drop'][0], 16)
            self.assertEqual(self.fdes[ev] - ev, e['length'])
            self.assertTrue(compare(self.body(e), self.img.rd(ev, e['length']), e['relocations'])['relocation_qualified'])
            efixed, eper = self.build.summarize([self.build.resolve(self.img, ev, rel) for rel in e['relocations']])
            self.assertEqual(eper, {'a_drop': per['a_drop'], 'b_drop': per['b_drop']})
            self.assertTrue(all(v == [fx[k]] for k, v in efixed.items()))
            for k in ('a_drop', 'b_drop'):
                self.assertIn(int(per[k][0], 16), self.fdes)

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
