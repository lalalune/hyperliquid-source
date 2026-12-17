"""Static controls for the four-CGU validator map key drop."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-wire-high-vote-map-drop'
spec = importlib.util.spec_from_file_location('wire_high_map', PACKET/'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
from elf_index import sections


class VoteMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_text())
        cls.row, = cls.doc['records']
        cls.src = (PACKET/'bodies.bin').read_bytes()
        data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        assert m.v.sha(data) == m.v.SHA == cls.doc['target_sha256']
        text, = [s for s in sections(data) if s['name'] == '.text']
        delta = text['offset']-text['address']
        cls.node = data[m.VOTE+delta:m.VOTE+delta+82]
        cls.frames = {f['start']: f['end'] for f in m.v.eh_frame_records(data)[1]
                      if f['start'] >= m.v.FLOOR}

    def test_vote_key(self):
        r = self.row
        self.assertEqual((r['start'],r['end']), (m.VOTE,self.frames[m.VOTE]))
        self.assertEqual(m.v.sha(self.src),r['source_body_sha256'])
        self.assertEqual(m.v.sha(self.node),r['target_body_sha256'])
        m.v.check_fields(self.node,r['relocations'])
        self.assertEqual(m.v.equal_code(self.src,self.node,r['relocations']),r['comparison'])
        for link in r['destinations']:
            o = link['offset']
            self.assertEqual(m.v.dest(self.src,r['source_va'],o),link['compiled'])
            self.assertEqual(m.v.dest(self.node,m.VOTE,o),link['target'])
        self.assertEqual(r['destinations'][0]['cases'],[55,76,55,55,55,77])
        self.assertEqual(r['destinations'][1]['target_relative'],0x635de30)
        self.assertEqual(r['destinations'][2]['target'],m.OUTCOME)
        self.assertEqual(self.frames[m.OUTCOME]-m.OUTCOME,990)
        self.assertEqual(self.doc['outcome']['comparison']['equal_non_relocation_bytes'],850)

    def test_reject_same_shape(self):
        self.assertTrue(self.doc['rejected']['comparison']['relocation_qualified'])
        self.assertEqual(self.doc['rejected']['outcome_size'],1077)
        self.assertEqual(len(self.doc['controls']),11)
        with self.assertRaises(ValueError):
            m.v.check_fields(self.src,self.row['relocations'][:-1])
        with self.assertRaises(ValueError):
            m.v.equal_code(bytes([self.src[0]^1])+self.src[1:],self.node,self.row['relocations'])
