import copy
import importlib.util
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
PACKET=ROOT/'research/work-items/RE-009-i3910-a-leaf-buffer'
spec=importlib.util.spec_from_file_location('buffer',PACKET/'verify.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class LeafBuffer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target=m.v.Image(ROOT/'artifacts/node/115/hl-node',target=True)
        cls.row=json.loads((PACKET/'records.json').read_text())['row']
        cls.source=bytes.fromhex((PACKET/'rebuilt.hex').read_text())
    def test_comparison(self):
        self.assertTrue(m.verify(self.target,self.row,self.source)['relocation_qualified'])
    def test_each_target_byte(self):
        original=self.target.read('.text',m.START,len(self.source))
        for i in range(len(original)):
            changed=bytearray(original); changed[i]^=1
            target=copy.copy(self.target)
            read=target.read
            target.read=lambda section,addr,size: bytes(changed) if section=='.text' else read(section,addr,size)
            with self.assertRaises(ValueError,msg=str(i)): m.verify(target,self.row,self.source)
    def test_wrong_got_callee(self):
        for slot in [0x64df480,0x64df498]:
            target=copy.copy(self.target); target.got=dict(target.got); target.got[slot]+=16
            with self.assertRaisesRegex(ValueError,'callee'): m.verify(target,self.row,self.source)
    def test_wrong_import(self):
        original=m.imports
        try:
            m.imports=lambda _: {0x64df508:'memmove'}
            with self.assertRaisesRegex(ValueError,'callee'): m.verify(self.target,self.row,self.source)
        finally: m.imports=original
    def test_callers(self):
        callers=json.loads((PACKET/'callers.json').read_text())
        self.assertEqual(m.verify_callers(self.target,callers),3)
        changed=copy.deepcopy(callers); changed[0]['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'caller digest'): m.verify_callers(self.target,changed)
        with self.assertRaisesRegex(ValueError,'caller set'): m.verify_callers(self.target,callers[:-1])
    def test_extra_mask_rejected(self):
        row=copy.deepcopy(self.row); row['relocations'][0]['size']=8
        with self.assertRaisesRegex(ValueError,'relocation fields'): m.verify(self.target,row,self.source)
    def test_bad_source_and_extent(self):
        with self.assertRaisesRegex(ValueError,'extent'): m.verify(self.target,self.row,self.source[:-1])
        changed=bytearray(self.source); changed[0]^=1
        with self.assertRaisesRegex(ValueError,'digest'): m.verify(self.target,self.row,changed)
if __name__=='__main__': unittest.main()
