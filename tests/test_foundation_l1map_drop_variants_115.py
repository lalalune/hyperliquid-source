"""Recheck the node 115 (prefix, L1Map<K, V>) drop-glue layout variants against the captured bytes."""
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

HERE = ROOT / 'research/work-items/RE-001-node115-foundation-l1map-drop-variants'
ELF = ROOT / 'artifacts/node/115/hl-node'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

spec = importlib.util.spec_from_file_location('l1mapdrop_build', HERE / 'build.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class L1MapDropVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.Image(data)
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.bodies = json.loads((HERE / 'bodies.json').read_text())['bodies']
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w['id']: w for w in as_registered(reg['windows'], HERE.name)}
        cls.pinned = reg['evidence_sha256']
        rows = csv.DictReader(open(ROOT / 'work/index/node-115-fde.tsv'), delimiter=chr(9))
        cls.fdes = {int(r['start_va'], 16): int(r['end_va'], 16) for r in rows if r['section'] == '.text'}

    def test_pins(self):
        self.assertEqual(self.sha, TARGET)
        self.assertFalse(self.doc['captured_binary_executed'])
        for name in ('windows.json', 'bodies.bin'):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies:
            self.assertEqual(sha256(self.blob[b['offset']:b['offset'] + b['length']]).hexdigest(), b['body_sha256'])
        self.assertEqual(len(self.bodies), len(build.PAIRS) * len(build.PREFIXES) + len(build.VALUE_PADS))

    def test_recompare_destinations_and_negative_control(self):
        bodies = {b['symbol']: b for b in self.bodies}
        fx = self.doc['fixed_destinations']
        self.assertEqual(len(self.doc['records']), self.doc['summary']['windows'])
        for i, r in enumerate(self.doc['records']):
            w = self.reg[r['id']]
            self.assertEqual((w['start'], w['end'], w['component'], w['dependency']), (r['start'], r['end'], 'foundation', 'rust-core'))
            self.assertEqual(self.fdes[r['start']], r['end'])
            self.assertEqual(w['relocations']['pointer'], ['records', i, 'relocations'])
            b = bodies[r['body']]
            src = self.blob[b['offset']:b['offset'] + b['length']]
            target = self.img.rd(r['start'], r['end'] - r['start'])
            self.assertEqual(sha256(target).hexdigest(), w['target_body_sha256'])
            res = compare(src, target, r['relocations'])
            self.assertTrue(res['relocation_qualified'], r['id'])
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            for other in self.bodies:
                if other is not b and other['length'] == b['length'] and not compare(self.blob[other['offset']:other['offset'] + other['length']], src, other['relocations'])['relocation_qualified']:
                    osrc = self.blob[other['offset']:other['offset'] + other['length']]
                    self.assertFalse(compare(osrc, target, other['relocations'])['relocation_qualified'])
            masks = {x['offset'] + k for x in r['relocations'] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r['relocations'])['relocation_qualified'])
            dests = [build.resolve(self.img, r['start'], rel, set(self.fdes)) for rel in b['relocations']]
            self.assertEqual(dests, r['relocation_destinations'])
            self.assertEqual(build.fixed(dests), fx[str(r['end'] - r['start'])] if str(r['end'] - r['start']) in fx else fx[str(171)])
            self.assertTrue(all(d.get('fde_start', True) for d in dests))
            for k in build.PER_TYPE:
                self.assertLessEqual(len({d['va'] for d in dests if d['role'] == k}), 1)

    def test_no_overlap_and_controls(self):
        mine = [w for w in self.reg.values() if w['id'].startswith(build.PREFIX)]
        self.assertEqual(len(mine), len(self.doc['records']))
        others = [w for w in self.reg.values() if w['target'] == 'node115' and not w['id'].startswith(build.PREFIX)]
        for w in mine:
            self.assertFalse([o['id'] for o in others if o['start'] < w['end'] and w['start'] < o['end']])
        for c in self.doc['already_registered_controls']:
            self.assertIsNone(c['id'])
            self.assertTrue(all(x in self.reg for x in c['registered_by']))


if __name__ == '__main__':
    unittest.main()
