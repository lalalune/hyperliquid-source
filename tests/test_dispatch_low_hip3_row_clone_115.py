"""RE-010 #3924: preserve the HIP3 clone mismatch, never credit it as a match."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-low-hip3-row-clone'

@unittest.skipUnless(importlib.util.find_spec('elftools') and
                     (ROOT / 'artifacts/node/115/hl-node').is_file(), 'requires pyelftools and #115')
class Hip3RowClone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('hip3_row_clone_115', PACKET / 'verify.py')
        cls.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.packet)
        cls.source = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())
        cls.record = json.loads((PACKET / 'records.json').read_text())
        cls.target = bytes.fromhex(cls.record['target_hex'])

    def test_partial_replay(self):
        subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py')], check=True)
        self.assertEqual((len(self.source),len(self.target)), (195,175))
        self.assertFalse(self.record['registered'])
        self.assertEqual(self.record['status'], 'partial-extent-mismatch')
        self.assertEqual(self.packet.controls(self.record,self.source,self.target), 7)

    def test_reject_field_substitutions(self):
        for side,body,base,fields in [
            ('compiled',self.source,self.record['compiled_start'],self.record['relocations']),
            ('target',self.target,self.record['start'],self.record['target_relocations'])]:
            for i,field in enumerate(fields):
                for change in (dict(kind=2),dict(symbol='memcpy'),dict(width=8),dict(addend=0),
                               dict(offset=field['offset']+1),dict(target_destination=0)):
                    bad=fields.copy();bad[i]=dict(field,**change)
                    with self.subTest(side=side,field=i,change=change),self.assertRaises(ValueError):
                        self.packet.validate(body,base,bad,side)

    def test_target_layout_markers(self):
        for marker in ('4d6bf738','418b742420','410fb77c2435','410f10442424',
                       '410fb6742434','b808000000'):
            with self.subTest(marker=marker):
                self.assertIn(bytes.fromhex(marker),self.target)
        self.assertEqual(self.record['caller'],0x2947b2b)
