"""Static controls for the HIP-3 backstop mode visitor on #115."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-005-node115-wire-high-hip3-mode'
spec = importlib.util.spec_from_file_location('wire_high_mode', P/'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Hip3Mode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((P/'records.json').read_text())
        cls.row, = cls.doc['records']
        cls.src = (P/'bodies.bin').read_bytes()
        data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        if m.v.sha(data) != m.v.SHA or cls.doc['target_sha256'] != m.v.SHA:
            raise ValueError('wrong target')
        cls.node = m.v.Image(data, True)
        cls.body = cls.node.body(m.VISITOR)

    def test_variant_seed(self):
        r = self.row
        self.assertIn('Hip3BackstopLiquidatorMode', r['symbol'])
        self.assertEqual((r['start'],r['end']), (m.VISITOR,m.VISITOR+495))
        self.assertEqual(m.v.sha(self.src),r['source_body_sha256'])
        self.assertEqual(m.v.sha(self.body),r['target_body_sha256'])
        self.assertEqual(self.node.unwind(m.VISITOR),r['unwind'])
        self.assertEqual(m.v.equal_code(self.src,self.body,r['relocations']), r['comparison'])
        self.assertEqual(r['comparison']['equal_non_relocation_bytes'],451)
        self.assertEqual(len(self.node.body(m.SEED)),833)
        seed = self.node.body(m.SEED)
        for o in (253,450):
            p = m.v.dest(seed,m.SEED,o)
            self.assertEqual(p,m.LABELS)
            self.assertEqual(m.labels(self.node,p),r['destinations'][0]['variants'][str(o)]['target'])
        self.assertTrue(self.doc['gov_choice']['comparison']['relocation_qualified'])
        self.assertEqual(self.doc['gov_choice']['seed_size'],975)

    def test_all_destinations(self):
        r = self.row
        m.check_fields(self.body,r['relocations'])
        m.check_fields(self.src,r['relocations'])
        self.assertEqual(len(r['destinations']),11)
        for item in r['destinations']:
            o = item['offset']
            t = m.v.dest(self.body,m.VISITOR,o)
            self.assertEqual(m.v.dest(self.src,r['source_va'],o),item['compiled'])
            self.assertEqual(t,item['target'])
            if o in m.BRANCHES:
                self.assertEqual(m.v.sha(self.node.body(t)),item['callee']['target_sha256'])
            elif o == 34:
                self.assertEqual(self.node.table(t,m.VISITOR,4),[47,215,125,196])
            else:
                self.assertEqual(t,m.VTABLE)
                fmt = self.node.got[t+24]
                self.assertEqual(fmt,item['formatter']['target'])
                text = m.v.dest(self.node.body(fmt),fmt,14)
                self.assertEqual(self.node.at(text,4,'.rodata'),b'unit')

    def test_corruption(self):
        fields = self.row['relocations']
        self.assertEqual(len(self.doc['controls']),14)
        with self.assertRaises(ValueError):
            m.check_fields(self.src,fields[1:])
        with self.assertRaises(ValueError):
            m.check_fields(self.src,[dict(fields[0],kind=2),*fields[1:]])
        with self.assertRaises(ValueError):
            m.check_fields(self.body[:-1],fields)
        with self.assertRaises(ValueError):
            m.v.equal_code(bytes([self.src[0]^1])+self.src[1:],self.body,fields)
