import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import action_wire_vote_weight_writer_115 as packet

def make_elf(blob):
    secs=[(".text",1,6,0x1000,b"\x90"*16),(".rela.dyn",4,2,0x2000,blob)]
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
class RelaTailTests(unittest.TestCase):
    def test_partial_trailing_entry_rejected(self):
        img=packet.Image(make_elf(RELA+b"12345678"))
        with self.assertRaises(Exception): img.relative_addends({0x3000})
    def test_whole_entries_accepted(self):
        img=packet.Image(make_elf(RELA))
        self.assertEqual(list(img.relative_addends({0x3000}).values())[0][1],0x4000)
    
if __name__ == '__main__':
    unittest.main()
