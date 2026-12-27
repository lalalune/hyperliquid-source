import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import writable_file_writer_writebufferedwithchecksum115 as packet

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


class Crc32cMaskWidthTests(unittest.TestCase):
    def test_bits_above_32_do_not_participate(self):
        self.assertEqual(packet.crc32c_mask(1 << 32),
                         packet.crc32c_mask(0))
        self.assertEqual(packet.crc32c_mask(-(1 << 32)),
                         packet.crc32c_mask(0))

    def test_mask_unmask_roundtrip(self):
        for crc in (0, 1, 0x12345678, 0xFFFFFFFF):
            self.assertEqual(packet.crc32c_unmask(packet.crc32c_mask(crc)), crc)

if __name__ == '__main__':
    unittest.main()
