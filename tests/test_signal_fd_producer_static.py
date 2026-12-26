import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import signal_fd_producer_static as packet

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


class RelaMapTests(unittest.TestCase):
    def _call(self, typ, blob, entsize):
        data = make_elf([(".rela.dyn",typ,2,0x2000,blob,0,len(blob),entsize)])
        return packet._rela_map(data)[0]
    def test_non_rela_section_type_raises(self):
        with self.assertRaises(ValueError):
            self._call(1, struct.pack("<QQq", 0x3000, 8, 0x4000), 24)
    def test_wrong_entsize_raises(self):
        with self.assertRaises(ValueError):
            self._call(4, struct.pack("<QQq", 0x3000, 8, 0x4000), 0)
        with self.assertRaises(ValueError):
            self._call(4, struct.pack("<QQq", 0x3000, 8, 0x4000), 12)
    def test_partial_entry_raises(self):
        with self.assertRaises(ValueError):
            self._call(4, struct.pack("<QQq", 0x3000, 8, 0x4000) + b"12345678", 24)
    def test_duplicate_offset_raises(self):
        blob = struct.pack("<QQq", 0x3000, 8, 0x4000) + struct.pack("<QQq", 0x3000, 8, 0x5000)
        with self.assertRaises(ValueError):
            self._call(4, blob, 24)
    def test_valid_rela_still_works(self):
        self.assertEqual(self._call(4, struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000), 24),
                         {0x3000: (5, 8, 0x4000)})

if __name__ == '__main__':
    unittest.main()
