"""Compiler-free #115 controls for validator-vote and nested outcome drops."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-high-vote-drop'
spec = importlib.util.spec_from_file_location('wire_high_drop', PACKET/'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
from elf_index import sections


class VoteDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_text())
        cls.bodies = (PACKET/'bodies.bin').read_bytes()
        cls.node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        cls.sections = {s['name']: s for s in sections(cls.node)}
        cls.frames = {f['start']: f for f in v.eh_frame_records(cls.node)[1]
                      if f['start'] >= v.FLOOR}

    def at(self, va, length, section='.text'):
        sec = self.sections[section]
        self.assertTrue(sec['address'] <= va <= sec['address']+sec['size']-length)
        offset = sec['offset']+va-sec['address']
        return self.node[offset:offset+length]

    def test_bounds_and_bytes(self):
        self.assertEqual(v.sha(self.node), v.SHA)
        self.assertEqual(self.doc['target_sha256'], v.SHA)
        self.assertEqual(len(self.bodies), 3*82+1013)
        seen = set()
        for row in self.doc['records']:
            a, end, i = row['start'], row['end'], row['source_offset']
            self.assertEqual(self.frames[a]['end'], end)
            self.assertFalse(seen.intersection(range(a,end)))
            seen.update(range(a,end))
            x, y = self.bodies[i:i+end-a], self.at(a,end-a)
            self.assertEqual(v.sha(x), row['source_body_sha256'])
            self.assertEqual(v.sha(y), row['target_body_sha256'])
            self.assertEqual(v.equal_code(x,y,row['relocations']),row['comparison'])
            with self.assertRaises(ValueError):
                v.equal_code(x,bytes([y[0]^1])+y[1:],row['relocations'])
        self.assertEqual(len(seen),1505)
        self.assertEqual(len(self.doc['records']),7)

    def test_both_operand_views(self):
        expected = {a: t for cases in v.CASES.values() for a,_,t in cases}
        for row in self.doc['records']:
            a, end, i = row['start'], row['end'], row['source_offset']
            x, y = self.bodies[i:i+end-a], self.at(a,end-a)
            links = row['destinations']
            self.assertEqual(len(links),len(row['relocations']))
            for r, link in zip(row['relocations'],links):
                o = r['offset']
                self.assertEqual(v.dest(x,row['source_va'],o),link['compiled'])
                self.assertEqual(v.dest(y,a,o),link['target'])
                if 'cases' in link:
                    p = link['target']
                    data = self.at(p,4*len(link['cases']),'.rodata')
                    self.assertEqual([p+d-a for d, in struct.iter_unpack('<i',data)],link['cases'])
            if a in expected:
                v.check_fields(y,row['relocations'])
                self.assertEqual(links[0]['cases'], [55,76,55,55,55,77])
                self.assertEqual(links[1]['target_relative'],0x635de30)
                self.assertEqual(links[2]['target'],expected.pop(a))
                with self.assertRaises(ValueError):
                    v.check_fields(x,row['relocations'][::-1])
                with self.assertRaises(ValueError):
                    v.check_fields(x[:-1],row['relocations'])
        self.assertFalse(expected)

    def test_rejected_copies(self):
        self.assertEqual([len(r['differences']) for r in self.doc['rejected']], [407,208])
        self.assertTrue(all(len(item['controls']) == 11 for item in self.doc['checks'].values()))
        self.assertFalse({0x5957250,0x5b256f0} & {r['start'] for r in self.doc['records']})
