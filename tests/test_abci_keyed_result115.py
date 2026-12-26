import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import abci_keyed_result115 as packet

class SectionTypeTests(unittest.TestCase):
    def row(self,name,typ): return {"name":name,"type":typ,"flags":2,"address":0x1000,"offset":0,"size":24}
    def test_wrong_type_rela_rejected(self):
        with self.assertRaises(Exception): packet.section_by_name([self.row(".rela.dyn",1)],".rela.dyn")
    def test_wrong_type_dynsym_rejected(self):
        with self.assertRaises(Exception): packet.section_by_name([self.row(".dynsym",1)],".dynsym")
    def test_wrong_type_dynstr_rejected(self):
        with self.assertRaises(Exception): packet.section_by_name([self.row(".dynstr",1)],".dynstr")
    def test_correct_types_accepted(self):
        for name,typ in ((".rela.dyn",4),(".dynsym",11),(".dynstr",3)):
            self.assertEqual(packet.section_by_name([self.row(name,typ)],name)["type"],typ)

if __name__ == '__main__':
    unittest.main()
