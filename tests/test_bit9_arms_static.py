import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import bit9_arms_static as packet

class RelaTests(unittest.TestCase):
    def row(self,typ,size): return {"name":".rela.dyn","type":typ,"flags":2,"address":0x1000,"offset":0,"size":size}
    def test_non_rela_type_rejected(self):
        with self.assertRaises(Exception): packet.relocations(struct.pack("<QQq",1,8,2),[self.row(1,24)])
    def test_partial_entry_rejected(self):
        with self.assertRaises(Exception): packet.relocations(struct.pack("<QQq",1,8,2)+b"12345678",[self.row(4,32)])
    def test_valid_rela_accepted(self):
        self.assertEqual(packet.relocations(struct.pack("<QQq",1,8,2),[self.row(4,24)]),[(1,8,2)])
    def test_wrong_type_text_rejected(self):
        secs=[{"name":".text","type":3,"flags":6,"address":0x1000,"offset":0,"size":16}]
        with self.assertRaises(Exception): packet.body_sha256(b"\x90"*16,secs,0x1000,0x1004)

if __name__ == '__main__':
    unittest.main()
