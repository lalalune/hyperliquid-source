import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import action_prior_key_wrapper_115 as packet

def make_elf(text_type):
    names=b"\0.text\0.shstrtab\0"; body=bytearray(64); body[:6]=b"\x7fELF\x02\x01"
    off=len(body); body+=b"\x90"*16; shstr=len(body); body+=names; shoff=len(body)
    for no,t,fl,a,o,size in [(0,0,0,0,0,0),(1,text_type,6,0x1000,off,16),(7,3,0,0,shstr,len(names))]:
        body+=struct.pack("<IIQQQQIIQQ",no,t,fl,a,o,size,0,0,1,0)
    struct.pack_into("<Q",body,40,shoff); struct.pack_into("<HHH",body,58,64,3,2)
    return bytes(body)
class TextSectionTests(unittest.TestCase):
    def load(self,data):
        packet.SHA256=hashlib.sha256(data).hexdigest()
        import tempfile,os
        fd,path=tempfile.mkstemp(); os.write(fd,data); os.close(fd)
        try: return packet.load_binary(path)
        finally: os.unlink(path)
    def test_wrong_type_text_rejected(self):
        with self.assertRaises(Exception): self.load(make_elf(3))
    def test_progbits_text_accepted(self):
        data,text=self.load(make_elf(1)); self.assertEqual(text["type"],1)

if __name__ == '__main__':
    unittest.main()
