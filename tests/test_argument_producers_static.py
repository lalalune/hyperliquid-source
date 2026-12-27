import hashlib
import struct
import sys
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
import argument_producers_static as packet

def fixture(st_name=1,dynsym_size=24):
    data=bytearray(512)
    struct.pack_into("<Q",data,40,256); struct.pack_into("<H",data,58,64)
    struct.pack_into("<I",data,256+40,1)  # section 0 (.dynsym) sh_link -> 1 (.dynstr)
    struct.pack_into("<I",data,64,st_name)
    data[128:136]=b"\0sym\0abc"
    secs=[{"name":".dynsym","type":11,"flags":2,"address":0x1000,"offset":64,"size":dynsym_size},
          {"name":".dynstr","type":3,"flags":2,"address":0x2000,"offset":128,"size":8}]
    return bytes(data),secs
class DynsymNameTests(unittest.TestCase):
    def test_valid_name(self):
        data,secs=fixture(); self.assertEqual(packet._dynsym_name(data,secs,0),"sym")
    def test_index_past_dynsym_rejected(self):
        data,secs=fixture()
        with self.assertRaises(Exception): packet._dynsym_name(data,secs,5)
    def test_name_offset_past_dynstr_rejected(self):
        data,secs=fixture(st_name=100)
        with self.assertRaises(Exception): packet._dynsym_name(data,secs,0)
    def test_unterminated_name_rejected(self):
        data,secs=fixture(st_name=5)
        with self.assertRaises(Exception): packet._dynsym_name(data,secs,0)

if __name__ == '__main__':
    unittest.main()
