import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import timeout_cache_regcell_paths_static as packet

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


def elf_rela(blob, entsize=24):
    data = bytearray(make_elf([(".rela.dyn",4,2,0x2000,blob,0)]))
    # section header 1 is at e_shoff+64; sh_entsize is its last field
    shoff = struct.unpack_from("<Q", data, 40)[0]
    struct.pack_into("<Q", data, shoff + 64 + 56, entsize)
    return bytes(data)

class RelaMapTests(unittest.TestCase):
    def test_partial_entry_raises(self):
        with self.assertRaises(ValueError):
            packet.rela_map(elf_rela(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000) + b"12345678"), packet.sections(elf_rela(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000) + b"12345678")))

    def test_wrong_entsize_raises(self):
        with self.assertRaises(ValueError):
            packet.rela_map(elf_rela(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000), entsize=16), packet.sections(elf_rela(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000), entsize=16)))

    def test_duplicate_offset_raises(self):
        blob = struct.pack("<QQq", 0x3000, 8, 0x4000) + struct.pack("<QQq", 0x3000, 8, 0x5000)
        with self.assertRaises(ValueError):
            packet.rela_map(elf_rela(blob), packet.sections(elf_rela(blob)))

    def test_valid_rela_still_works(self):
        data = elf_rela(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000))
        self.assertEqual(packet.rela_map(data, packet.sections(data)), ({0x3000: 0x4000}, {}))

if __name__ == '__main__':
    unittest.main()
