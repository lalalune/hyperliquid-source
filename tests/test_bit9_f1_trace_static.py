import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import bit9_f1_trace_static as packet

def make_elf(names_type):
    names=b"\0.text\0.shstrtab\0"; body=bytearray(64); body[:6]=b"\x7fELF\x02\x01"
    off=len(body); body+=b"\x90"*16; shstr=len(body); body+=names; shoff=len(body)
    for no,t,fl,a,o,size in [(0,0,0,0,0,0),(1,1,6,0x1000,off,16),(7,names_type,0,0,shstr,len(names))]:
        body+=struct.pack("<IIQQQQIIQQ",no,t,fl,a,o,size,0,0,1,0)
    struct.pack_into("<Q",body,40,shoff); struct.pack_into("<HHH",body,58,64,3,2)
    return bytes(body)
class ShstrtabTests(unittest.TestCase):
    def test_non_strtab_name_table_rejected(self):
        with self.assertRaises(Exception): packet.sections(make_elf(1))
    def test_strtab_name_table_accepted(self):
        self.assertEqual([s["name"] for s in packet.sections(make_elf(3))],["",".text",".shstrtab"])

if __name__ == '__main__':
    unittest.main()
