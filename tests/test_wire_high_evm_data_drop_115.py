"""Static checks for the four strings and owned bytes in the EVM send payload."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-005-node115-wire-high-evm-data-drop'
spec = importlib.util.spec_from_file_location('wire_high_evm_data', P/'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class EvmDataDrop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((P/'records.json').read_text())
        cls.temporary, cls.row = cls.doc['records']
        cls.src = (P/'bodies.bin').read_bytes()
        data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        if m.v.sha(data) != m.v.SHA or cls.doc['target_sha256'] != m.v.SHA:
            raise ValueError('wrong target')
        cls.node = m.v.Image(data,True)
        cls.body = cls.node.body(m.SEND)

    def test_action_and_owned_field(self):
        r = self.row
        self.assertEqual(m.arm(self.node),r['dispatch'])
        self.assertEqual(r['dispatch']['arm'],0x57a9e78)
        self.assertEqual((r['start'],r['end']),(m.SEND,m.SEND+113))
        self.assertEqual(m.v.sha(self.src),r['source_body_sha256'])
        self.assertEqual(m.v.sha(self.body),r['target_body_sha256'])
        self.assertEqual(self.node.unwind(m.SEND),r['unwind'])
        self.assertEqual(m.v.equal_code(self.src,self.body,r['relocations']),r['comparison'])
        self.assertEqual(r['comparison']['equal_non_relocation_bytes'],97)
        self.assertEqual(self.doc['wire']['size'],111)
        self.assertEqual(len(self.doc['wire']['fields']),5)
        self.assertEqual(len(self.doc['controls']),16)

    def test_receiver_copy(self):
        r = self.temporary
        self.assertEqual((r['start'],r['end']), (m.TEMPORARY,m.TEMPORARY+113))
        body = self.node.body(m.TEMPORARY)
        m.check(body,r['relocations'])
        self.assertEqual(self.node.unwind(m.TEMPORARY),r['unwind'])
        self.assertEqual(m.v.sha(body),r['target_body_sha256'])
        self.assertEqual(m.v.sha(self.src),r['source_body_sha256'])
        self.assertEqual(m.v.equal_code(self.src,body,r['relocations']),r['comparison'])
        self.assertEqual(len(r['controls']),16)
        self.assertEqual(r['destinations'],self.row['destinations'])
        for o in m.OFFSETS:
            self.assertEqual(m.v.dest(body,m.TEMPORARY,o),0x64df4a0)
        caller = self.node.body(r['caller'])
        for site in r['calls']:
            i = site - r['caller']
            self.assertEqual(caller[i],0xe8)
            self.assertEqual(m.v.dest(caller,r['caller'],i+1),m.TEMPORARY)

    def test_four_deallocations(self):
        r = self.row
        m.check(self.src,r['relocations'])
        m.check(self.body,r['relocations'])
        self.assertEqual(len(r['destinations']),4)
        for f, link in zip(r['relocations'],r['destinations']):
            o = f['offset']
            self.assertEqual(m.v.dest(self.src,r['source_va'],o),link['compiled'])
            self.assertEqual(link['compiled_relative'],f['value'])
            self.assertEqual(m.v.dest(self.body,m.SEND,o),link['target'])
            self.assertEqual(link['target'],0x64df4a0)
            self.assertEqual(self.node.got[link['target']],0x635de30)
        with self.assertRaises(ValueError):
            m.check(self.body,r['relocations'][:-1])
        with self.assertRaises(ValueError):
            m.check(self.src,[dict(r['relocations'][0],kind=4),*r['relocations'][1:]])
        for i in (90,98,106,112):
            with self.assertRaises(ValueError):
                m.check(self.src[:i]+bytes([self.src[i]^1])+self.src[i+1:],r['relocations'])
