import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import chain_entry_insert_static as pkt

def make_elf(secs):
    names = b"\0"; offs = []
    for n, *_ in secs:
        offs.append(len(names)); names += n.encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for (n, t, f, a, blob, link), no in zip(secs, offs):
        off = len(body); body += blob; rows.append((no, t, f, a, off, len(blob), link))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)

def fixture(name=b"foo", terminated=True):
    dynsym = struct.pack("<I", 1) + b"\0" * 20
    dynstr = b"\0" + name + (b"\0" if terminated else b"")
    return make_elf([(".dynsym",11,2,0x1000,dynsym,2),(".dynstr",3,2,0x2000,dynstr,0),(".text",1,6,0x3000,b"BAR\0",0)])
class DynsymNameTests(unittest.TestCase):
    def test_valid_name(self):
        self.assertEqual(pkt.dynsym_name(fixture(), 0), "foo")
    def test_unterminated_name_does_not_cross_string_table(self):
        with self.assertRaises(ValueError):
            pkt.dynsym_name(fixture(terminated=False), 0)
    def test_out_of_range_index_raises_value_error(self):
        for idx in (5, -1):
            with self.assertRaises(ValueError):
                pkt.dynsym_name(fixture(), idx)
    def test_non_utf8_name_raises_value_error(self):
        with self.assertRaises(ValueError):
            pkt.dynsym_name(fixture(name=b"\xff\xfe"), 0)
if __name__ == "__main__":
    unittest.main()
