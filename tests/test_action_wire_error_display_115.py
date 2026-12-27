import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import action_wire_error_display_115 as packet

def make_elf(rela_type,blob):
    secs=[(".text",1,6,0x1000,b"\x90"*16),(".rela.dyn",rela_type,2,0x2000,blob)]
    names=b"\0"; offs=[]
    for s in secs: offs.append(len(names)); names+=s[0].encode()+b"\0"
    shstr_off=len(names); names+=b".shstrtab\0"
    body=bytearray(64); body[:6]=b"\x7fELF\x02\x01"; rows=[]
    for s,no in zip(secs,offs):
        off=len(body); body+=s[4]; rows.append((no,s[1],s[2],s[3],off,len(s[4])))
    shstr_file=len(body); body+=names; shoff=len(body)
    allrows=[(0,0,0,0,0,0)]+rows+[(shstr_off,3,0,0,shstr_file,len(names))]
    for no,t,fl,a,off,size in allrows: body+=struct.pack("<IIQQQQIIQQ",no,t,fl,a,off,size,0,0,1,0)
    struct.pack_into("<Q",body,40,shoff); struct.pack_into("<HHH",body,58,64,len(allrows),len(allrows)-1)
    return bytes(body)
RELA=struct.pack("<QQq",0x3000,8,0x4000)
class RelaTests(unittest.TestCase):
    def test_non_rela_type_rejected(self):
        with self.assertRaises(Exception): packet.Image(make_elf(1,RELA))
    def test_partial_entry_rejected(self):
        with self.assertRaises(Exception): packet.Image(make_elf(4,RELA+b"12345678"))
    def test_duplicate_slot_rejected(self):
        with self.assertRaises(Exception): packet.Image(make_elf(4,RELA+struct.pack("<QQq",0x3000,8,0x5000)))
    def test_valid_rela_accepted(self):
        self.assertEqual(packet.Image(make_elf(4,RELA)).rel,{0x3000:0x4000})

if __name__ == '__main__':
    unittest.main()
