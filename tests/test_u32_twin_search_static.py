import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import u32_twin_search_static as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class RelaCensusTests(unittest.TestCase):
    def test_non_rela_section_type_raises(self):
        blob = struct.pack("<QQq", 0x3000, 8, packet.U32TWIN_START)
        data = make_elf([(".rela.dyn",1,2,0x2000,blob,0)])
        with self.assertRaises(packet.PacketError):
            packet._rela_relative_hits(data, packet.sections(data),
                                       packet.U32TWIN_START)

    def test_partial_entry_raises(self):
        blob = struct.pack("<QQq", 0x3000, 8, packet.U32TWIN_START) + b"12345678"
        data = make_elf([(".rela.dyn",4,2,0x2000,blob,0)])
        with self.assertRaises(packet.PacketError):
            packet._rela_relative_hits(data, packet.sections(data),
                                       packet.U32TWIN_START)

    def test_valid_rela_still_works(self):
        blob = struct.pack("<QQq", 0x3000, 8, packet.U32TWIN_START)
        data = make_elf([(".rela.dyn",4,2,0x2000,blob,0)])
        self.assertEqual(packet._rela_relative_hits(
            data, packet.sections(data), packet.U32TWIN_START), 1)

if __name__ == '__main__':
    unittest.main()
