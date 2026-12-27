import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import abci_state_export115 as packet

def make_elf(text_type):
    secs=[(".text",text_type,6,0x1000,b"\x90"*16),(".rodata",1,2,0x2000,b"DATA"),(".rela.dyn",4,2,0x3000,bytes(24)),(".eh_frame",1,2,0x4000,bytes(8)),(".eh_frame_hdr",1,2,0x5000,bytes(8)),(".dynsym",11,2,0x6000,bytes(24)),(".dynstr",3,2,0x7000,b"\0sym\0")]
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
class SectionTypeTests(unittest.TestCase):
    def test_wrong_type_text_rejected(self):
        with self.assertRaises(Exception): packet.unique_sections(make_elf(3))
    def test_correct_types_accepted(self):
        self.assertTrue(packet.unique_sections(make_elf(1)))

if __name__ == '__main__':
    unittest.main()
