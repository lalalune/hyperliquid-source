"""Offline Oracle entry cleanup and GOT controls on Linux #115."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-005-node115-wire-high-oracle-drop'
spec = importlib.util.spec_from_file_location('wire_high_oracle', P/'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class OracleDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((P/'records.json').read_text())
        cls.src = (P/'bodies.bin').read_bytes()
        data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        if m.v.sha(data) != m.v.SHA or cls.doc['target_sha256'] != m.v.SHA:
            raise ValueError('wrong node')
        cls.node = m.v.Image(data, True)

    def test_entry_and_caller(self):
        self.assertEqual([r['start'] for r in self.doc['records']], [0x57a88f0])
        for r in self.doc['records']:
            a = r['start']
            body = self.node.body(a)
            self.assertEqual(a+53, r['end'])
            self.assertEqual(m.v.sha(body), r['target_body_sha256'])
            self.assertEqual(m.v.sha(self.src), r['source_body_sha256'])
            self.assertEqual(self.node.unwind(a), r['unwind'])
            self.assertEqual(m.v.equal_code(self.src, body, r['relocations']), r['comparison'])
            self.assertEqual(r['comparison']['equal_non_relocation_bytes'], 45)
            self.assertEqual(len(r['rejected']), 8)
            m.oracle_fields(body, r['relocations'])
            m.oracle_fields(self.src, r['relocations'])
            for caller, site in r['callers']:
                code = self.node.body(caller)
                self.assertEqual(code[site-caller], 0xe8)
                self.assertEqual(m.v.dest(code, caller, site-caller+1), a)

    def test_got_and_controls(self):
        for r in self.doc['records']:
            a = r['start']
            body = self.node.body(a)
            fields = r['relocations']
            self.assertEqual(len(r['destinations']), 2)
            for f, link in zip(fields, r['destinations']):
                o = f['offset']
                self.assertEqual(m.v.dest(self.src, r['source_va'], o), link['compiled'])
                self.assertEqual(link['compiled_relative'], f['value'])
                self.assertEqual(m.v.dest(body, a, o), 0x64df4a0)
                self.assertEqual(self.node.got[link['target']], 0x635de30)
            with self.assertRaises(ValueError):
                m.oracle_fields(body[:-1], fields)
            with self.assertRaises(ValueError):
                m.oracle_fields(body, [dict(fields[0], kind=4), fields[1]])
            with self.assertRaises(ValueError):
                m.oracle_fields(body, [fields[0], dict(fields[1], symbol='free')])
            for o in (6, 27):
                with self.assertRaises(ValueError):
                    m.oracle_fields(body[:o] + bytes([body[o]^1]) + body[o+1:], fields)

    def test_oracle_context(self):
        self.assertEqual(m.context(self.node), self.doc['context'])
        for item in self.doc['context']['identifiers']:
            with self.subTest(field=item['name']):
                slot = item['slot']
                old = self.node.got[slot]
                try:
                    other = 2 if item['name'] == 'm' else 1
                    self.node.got[slot] = self.doc['context']['identifiers'][other]['address']
                    with self.assertRaises(ValueError):
                        m.context(self.node)
                finally:
                    self.node.got[slot] = old
