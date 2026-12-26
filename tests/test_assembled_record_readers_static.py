"""Native target evidence and assembled-record-reader counterfactuals."""
import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import assembled_record_readers_static as subject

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

class RelocationsTests(unittest.TestCase):
    def test_valid_table(self):
        rela = struct.pack("<QQq", 0x1000, 8, 1)
        data = make_elf([(".rela.dyn",4,2,0x1000,rela,0)])
        self.assertEqual(subject._relocations(data), {0x1000: {"type": 8, "symbol": 0, "addend": 1}})
    def test_truncated_tail_raises_instead_of_inventing_entry(self):
        rela = struct.pack("<QQq", 0x1000, 8, 1) + b"XX"
        data = make_elf([(".rela.dyn",4,2,0x1000,rela,0)])
        with self.assertRaises(ValueError):
            subject._relocations(data)
    def test_duplicate_slot_raises_instead_of_overwriting(self):
        rela = struct.pack("<QQq", 0x1000, 8, 1) + struct.pack("<QQq", 0x1000, 8, 2)
        data = make_elf([(".rela.dyn",4,2,0x1000,rela,0)])
        with self.assertRaises(ValueError):
            subject._relocations(data)
    def test_missing_section_raises_value_error(self):
        data = make_elf([(".text",1,6,0x1000,b"ABCD",0)])
        with self.assertRaises(ValueError):
            subject._relocations(data)
if __name__ == "__main__":
    unittest.main()
