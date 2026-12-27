import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import slow_abci_engine_115 as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        entsize = s[7] if len(s) > 7 else 0
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link, entsize))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0,0)]
    for no,t,f,a,off,size,link,entsize in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,entsize)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class GlobDatSymbolTests(unittest.TestCase):
    def _elf(self, rela_blob, dynsym_type=11, name_off=1, index=1):
        dynsym = bytes(24) + struct.pack("<I", name_off) + bytes(20)
        rela = struct.pack("<QQq", 0x3000, (index << 32) | 6, 0) + rela_blob
        return make_elf([(".rela.dyn",4,2,0x2000,rela,0),
                         (".dynsym",dynsym_type,2,0x2100,dynsym,0),
                         (".dynstr",3,2,0x2200,b"\0foo\0",0),
                         (".next",1,2,0x2300,b"bar\0",0)])
    def test_name_offset_past_dynstr_raises(self):
        # name_off == len(.dynstr) points at the following section's "bar".
        with self.assertRaises(ValueError):
            packet.glob_dat_symbol(self._elf(b"", name_off=5), 0x3000)
    def test_wrong_dynsym_type_raises(self):
        with self.assertRaises(ValueError):
            packet.glob_dat_symbol(self._elf(b"", dynsym_type=1), 0x3000)
    def test_partial_rela_entry_raises(self):
        with self.assertRaises(ValueError):
            packet.glob_dat_symbol(self._elf(b"12345678"), 0x3000)
    def test_valid_symbol_still_works(self):
        self.assertEqual(packet.glob_dat_symbol(self._elf(b""), 0x3000), "foo")

if __name__ == '__main__':
    unittest.main()
